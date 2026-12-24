//! Blocking, iterative resolution. See specs/recursive-resolution.md.
use crate::routes::Routes;
use crate::{
    answer::own,
    cache::Cache,
    edns, minimise, policy,
    response::{classify, Decision},
    roots,
    special::{self, Local},
    transport::{DnsTransport, Exchange},
    Answer, Message, Name, Rdata, Status, Value,
};
use std::collections::{hash_map::Entry, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

const MAX_DEPTH: usize = 16;
const MAX_SERVERS: usize = 32;

#[derive(Debug, Clone)]
pub struct Config {
    pub roots: Vec<IpAddr>,
    pub port: u16,
    pub timeout: Duration,
    pub attempt_timeout: Duration,
    pub max_exchanges: u16,
    pub cache_capacity: usize,
    /// Permit learned non-public destinations only on trusted private DNS networks.
    pub allow_private: bool,
    /// Ask configured roots about .test and RFC 1918 reverse zones on private networks.
    pub forward_private_zones: bool,
    /// Discover delegation points with bounded, shorter A questions first.
    pub minimise_qname: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            roots: roots::hints(),
            port: 53,
            timeout: Duration::from_secs(8),
            attempt_timeout: Duration::from_millis(900),
            max_exchanges: 64,
            cache_capacity: 1024,
            allow_private: false,
            forward_private_zones: false,
            minimise_qname: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ResolveError {
    Timeout,
    Budget,
    Cycle,
    NoNameserver,
    AliasedNameserver,
    ZoneUnavailable,
    NameTooLong,
    UnsupportedType,
    InvalidConfig,
}
impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Timeout => "resolution timed out",
            Self::Budget => "resolution work limit reached",
            Self::Cycle => "circular DNS dependency",
            Self::NameTooLong => "DNAME substitution exceeds 255 bytes",
            Self::ZoneUnavailable => "delegated nameservers temporarily unreachable",
            Self::AliasedNameserver => "nameserver target is a CNAME",
            Self::NoNameserver => "no usable nameserver response",
            Self::UnsupportedType => "unsupported DNS question type",
            Self::InvalidConfig => "invalid resolver configuration",
        })
    }
}
impl std::error::Error for ResolveError {}

pub struct Resolver<T = DnsTransport> {
    config: Config,
    transport: T,
    cache: Cache<Arc<Answer>, ResolveError>,
    rotation: AtomicUsize,
    routes: Routes,
}

impl Default for Resolver<DnsTransport> {
    fn default() -> Self {
        Self::new(Config::default(), DnsTransport)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Client,
    Nameserver,
}

struct Work {
    deadline: Instant,
    remaining: u16,
    active: Vec<(Name, u16)>,
    // Failed attempts stay empty. Successful A probes can be replayed
    // within this resolution, but only under the same authority.
    attempts: HashMap<(Name, u16, IpAddr), Option<Box<ProbeResult>>>,
}

struct ProbeResult {
    zone: Name,
    step: Step,
}

#[derive(Clone)]
enum Step {
    Done(Arc<Answer>),
    Alias(Box<Name>, Instant),
    Dname(Box<Name>, Instant),
    TooLong,
    Delegate(Box<Delegation>),
}

#[derive(Clone)]
struct Delegation {
    zone: Name,
    servers: Vec<IpAddr>,
    external: Vec<(Name, u16)>,
    reachability: policy::Reachability,
    seen: usize,
    round: usize,
    expires: Option<Instant>,
}

impl<T: Exchange> Resolver<T> {
    pub fn new(config: Config, transport: T) -> Self {
        let cache = Cache::with_policy(
            config.cache_capacity,
            |answer: &Arc<Answer>| answer.status == Status::NxDomain && !answer.followed_alias,
            |error| match error {
                ResolveError::NoNameserver
                | ResolveError::AliasedNameserver
                | ResolveError::Cycle
                | ResolveError::Budget
                | ResolveError::Timeout => Duration::from_secs(1),
                _ => Duration::ZERO,
            },
        );
        let routes = Routes::new(config.cache_capacity);
        Self {
            config,
            transport,
            cache,
            routes,
            rotation: AtomicUsize::new(0),
        }
    }

    /// Resolve a single absolute IN question. NXDOMAIN and NODATA are DNS outcomes.
    pub fn resolve(&self, name: &Name, qtype: u16) -> Result<Arc<Answer>, ResolveError> {
        if matches!(qtype, 0 | 3 | 4 | 7..=9 | 14 | 41 | 249..=255 | 65535) {
            return Err(ResolveError::UnsupportedType);
        }
        let deadline = Instant::now()
            .checked_add(self.config.timeout)
            .ok_or(ResolveError::InvalidConfig)?;
        if self.config.roots.is_empty()
            || self.config.port == 0
            || self.config.attempt_timeout.is_zero()
        {
            return Err(ResolveError::InvalidConfig);
        }
        self.cache
            .get_or_resolve(name, qtype, deadline, ResolveError::Timeout, || {
                let mut work = Work {
                    deadline,
                    remaining: self.config.max_exchanges,
                    active: Vec::new(),
                    attempts: HashMap::new(),
                };
                let answer = self.search(name, qtype, Purpose::Client, &mut work)?;
                let expires = answer.expires;
                Ok((answer, expires))
            })
    }

    fn search(
        &self,
        name: &Name,
        qtype: u16,
        purpose: Purpose,
        work: &mut Work,
    ) -> Result<Arc<Answer>, ResolveError> {
        if let Some(local) = special::lookup(name, qtype, self.config.forward_private_zones) {
            let (status, records) = match local {
                Local::LoopbackV4 => (Status::Positive, vec![Value::A(Ipv4Addr::LOCALHOST)]),
                Local::LoopbackV6 => (Status::Positive, vec![Value::Aaaa(Ipv6Addr::LOCALHOST)]),
                Local::NoData => (Status::NoData, vec![]),
                Local::NxDomain => (Status::NxDomain, vec![]),
            };
            return Ok(Arc::new(Answer {
                canonical_name: name.clone(),
                status,
                records: records.into_boxed_slice(),
                expires: Instant::now(),
                followed_alias: false,
            }));
        }
        if work.active.iter().any(|(n, t)| *t == qtype && n == name) {
            return Err(ResolveError::Cycle);
        }
        if work.active.len() >= MAX_DEPTH {
            return Err(ResolveError::Budget);
        }
        let dependency = !work.active.is_empty() && self.config.cache_capacity != 0;
        if dependency {
            if let Some(result) = self.cache.ready(name, qtype, work.deadline) {
                let answer = result?;
                if purpose == Purpose::Nameserver && answer.followed_alias {
                    return Err(ResolveError::AliasedNameserver);
                }
                return Ok(answer);
            }
        }
        work.active.push((name.clone(), qtype));
        let result = self.walk(name, qtype, purpose, work);
        work.active.pop();
        let answer = result?;
        if dependency {
            self.cache.retain_dependency(
                name,
                qtype,
                answer.clone(),
                answer.expires,
                work.deadline,
            );
        }
        Ok(answer)
    }

    fn walk(
        &self,
        name: &Name,
        qtype: u16,
        purpose: Purpose,
        work: &mut Work,
    ) -> Result<Arc<Answer>, ResolveError> {
        let mut root = Delegation {
            zone: Name::ROOT,
            servers: self.config.roots.clone(),
            external: Vec::new(),
            reachability: policy::Reachability::default(),
            seen: 0,
            round: 0,
            expires: None,
        };
        let start = self.rotation.fetch_add(1, Ordering::Relaxed) % root.servers.len();
        root.servers.rotate_left(start);
        root.servers.reverse();
        let mut parents = Vec::new();
        let mut hint = self.routes.closest(name, qtype);
        let mut cut = if let Some(route) = &hint {
            parents.push(root);
            Delegation {
                zone: route.zone.clone(),
                servers: vec![route.server.ok_or(ResolveError::ZoneUnavailable)?],
                external: Vec::new(),
                reachability: policy::Reachability::default(),
                seen: 0,
                round: 0,
                expires: None,
            }
        } else {
            root
        };
        let mut last = ResolveError::NoNameserver;
        loop {
            let now = Instant::now();
            if now >= work.deadline {
                return Err(ResolveError::Timeout);
            }
            let Some(server) = cut.servers.pop() else {
                if let Some((ns, ty)) = cut.external.pop() {
                    match self.search(&ns, ty, Purpose::Nameserver, work) {
                        Ok(answer) => {
                            if ty == 1 && answer.status != Status::NxDomain {
                                cut.external.push((ns.clone(), 28));
                            }
                            for ip in answer.addresses() {
                                self.add_server(&mut cut.servers, ip);
                            }
                            if !cut.servers.is_empty() {
                                cut.expires = cut.expires.map(|end| end.min(answer.expires));
                            }
                        }
                        Err(e) => {
                            if ty == 1 && e != ResolveError::AliasedNameserver {
                                cut.external.push((ns, 28));
                            }
                            last = e
                        }
                    }
                    continue;
                }
                if let Some(parent) = parents.pop() {
                    cut = parent;
                    continue;
                }
                return Err(last);
            };
            let probe = if self.config.minimise_qname {
                minimise::probe(name, &cut.zone, cut.seen, cut.round)
            } else {
                None
            };
            let (asked, ty) = match &probe {
                Some((suffix, _)) => (suffix, 1),
                None => (name, qtype),
            };
            let step = match work.attempts.entry((asked.clone(), ty, server)) {
                Entry::Occupied(prior) => {
                    cut.reachability.record(false);
                    let Some(saved) = prior.get().as_ref().filter(|p| p.zone == cut.zone) else {
                        hint = None;
                        continue;
                    };
                    Some(saved.step.clone())
                }
                Entry::Vacant(entry) => {
                    if !policy::charge(&mut work.remaining) {
                        return Err(ResolveError::Budget);
                    }
                    let deadline = now + self.config.attempt_timeout.min(work.deadline - now);
                    let step = self.request(&mut cut, server, asked, ty, deadline, &mut last)?;
                    let saved = if probe.is_some() {
                        step.as_ref().map(|s| {
                            Box::new(ProbeResult {
                                zone: cut.zone.clone(),
                                step: s.clone(),
                            })
                        })
                    } else {
                        None
                    };
                    entry.insert(saved);
                    step
                }
            };
            // Only the initial candidate can be a cached hint. Retire it
            // even if there is no time or budget left to revisit the roots.
            if let Some(route) = hint.take() {
                if step.is_none() {
                    self.routes.forget(&route);
                }
            }
            if Instant::now() >= work.deadline {
                return Err(ResolveError::Timeout);
            }
            let Some(step) = step else { continue };
            if let Some((_, seen)) = probe {
                if matches!(step, Step::Done(_) | Step::Alias(..)) {
                    cut.round += 1;
                    // An intermediate answer says nothing about the final
                    // RRset. Never chase its CNAME or infer descendant NXDOMAIN.
                    cut.seen = seen;
                    cut.servers.push(server);
                    continue;
                }
            }
            // RFC 2181 §10.3. An NS target cannot be an alias. Do not
            // query its destination or use this reply to seed the route cache.
            if purpose == Purpose::Nameserver && matches!(step, Step::Alias(..) | Step::Dname(..)) {
                return Err(ResolveError::AliasedNameserver);
            }
            if let Some(end) = cut.expires {
                self.routes.remember(&cut.zone, server, end)
            }
            match step {
                Step::Done(answer) => return Ok(answer),
                Step::Dname(mut target, expires) => {
                    // A probe only substitutes its own suffix. Restore the
                    // hidden prefix before resuming the original lookup.
                    if let Some((suffix, _)) = probe {
                        *target = name
                            .substitute(&suffix, &target)
                            .map_err(|_| ResolveError::NameTooLong)?
                            .expect("probe uses a strict suffix");
                    }
                    if qtype == 5 {
                        return Ok(Arc::new(Answer {
                            canonical_name: name.clone(),
                            status: Status::Positive,
                            records: Box::new([Value::Cname(target)]),
                            expires,
                            followed_alias: false,
                        }));
                    }
                    return self.follow(&target, qtype, expires, work);
                }
                Step::TooLong => return Err(ResolveError::NameTooLong),
                Step::Alias(target, expires) => return self.follow(&target, qtype, expires, work),
                Step::Delegate(mut child) => {
                    // A fallback parent keeps its original disclosure level.
                    child.round = cut.round + usize::from(probe.is_some());
                    if !cut.servers.is_empty() || !cut.external.is_empty() {
                        parents.push(cut)
                    }
                    cut = *child;
                    last = ResolveError::NoNameserver;
                }
            }
        }
    }
    fn follow(
        &self,
        target: &Name,
        qtype: u16,
        expires: Instant,
        work: &mut Work,
    ) -> Result<Arc<Answer>, ResolveError> {
        let mut answer = self.search(target, qtype, Purpose::Client, work)?;
        // The target may also be cached under its own name and TTL.
        let alias = Arc::make_mut(&mut answer);
        alias.expires = alias.expires.min(expires);
        alias.followed_alias = true;
        Ok(answer)
    }

    fn request(
        &self,
        cut: &mut Delegation,
        server: IpAddr,
        asked: &Name,
        ty: u16,
        deadline: Instant,
        last: &mut ResolveError,
    ) -> Result<Option<Step>, ResolveError> {
        let address = SocketAddr::new(server, self.config.port);
        let exchange = self.transport.exchange(address, asked, ty, deadline);
        let unresponsive = matches!(&exchange, Err(e) if matches!(
            e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::ConnectionRefused
        ));
        if cut.reachability.record(unresponsive) {
            self.routes.unavailable(&cut.zone);
            return Err(ResolveError::ZoneUnavailable);
        }
        let step = match exchange {
            Ok(packet) => edns::parse(&packet).ok().and_then(|(message, metadata)| {
                if metadata.code(message.header().flags.response_code) > 15 {
                    return None;
                }
                self.interpret(&message, asked, ty, &cut.zone)
            }),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    *last = ResolveError::Timeout;
                }
                None
            }
        };
        Ok(step)
    }

    /// True when this address is present after admission, including duplicates.
    fn add_server(&self, servers: &mut Vec<IpAddr>, ip: IpAddr) -> bool {
        if !self.config.allow_private && !policy::public(ip) {
            return false;
        }
        if !servers.contains(&ip) {
            if servers.len() == MAX_SERVERS {
                return false;
            }
            servers.push(ip);
        }
        true
    }

    fn interpret(
        &self,
        message: &Message<'_>,
        name: &Name,
        qtype: u16,
        zone: &Name,
    ) -> Option<Step> {
        let now = Instant::now();
        let expires = |seconds: u32| now + Duration::from_secs(u64::from(seconds));
        match classify(
            message.header(),
            message.questions().next()?,
            message.answers(),
            message.authorities(),
            name,
            qtype,
            zone,
        )? {
            Decision::Complete(status, records, lifetime) => Some(Step::Done(Arc::new(Answer {
                canonical_name: name.clone(),
                status,
                records: records.into_boxed_slice(),
                expires: expires(lifetime),
                followed_alias: false,
            }))),
            Decision::Alias(target, lifetime) => Some(Step::Alias(target, expires(lifetime))),
            Decision::Dname(target, lifetime) => Some(Step::Dname(target, expires(lifetime))),
            Decision::TooLong => Some(Step::TooLong),
            Decision::Referral => self
                .referral(message, name, qtype, zone)
                .map(|d| Step::Delegate(Box::new(d))),
        }
    }

    fn referral(
        &self,
        message: &Message<'_>,
        name: &Name,
        qtype: u16,
        zone: &Name,
    ) -> Option<Delegation> {
        let mut child = None;
        let mut targets = Vec::new();
        let mut complete = true;
        let mut ttl = u32::MAX;
        for rr in message.authorities().filter(|rr| rr.class == 1) {
            let Rdata::Ns(ns) = rr.data else { continue };
            let owner = own(rr.owner);
            if !policy::closer(name, zone, &owner) || child.as_ref().is_some_and(|n| *n != owner) {
                return None;
            }
            ttl = ttl.min(policy::ttl(rr.ttl));
            child = Some(owner);
            let target = own(ns);
            // Never let an NS name bypass local policy via supplied glue.
            if targets.contains(&target) {
                continue;
            }
            if targets.len() >= MAX_SERVERS
                || special::lookup(&target, 1, self.config.forward_private_zones).is_some()
            {
                complete = false;
                continue;
            }
            targets.push(target);
        }
        let parent = zone;
        let zone = child?;
        if !policy::eligible_cut(qtype, name.as_wire().len(), zone.as_wire().len()) {
            return None;
        }
        let external: Vec<_> = targets
            .iter()
            .filter(|ns| !policy::within(ns, &zone))
            .map(|ns| (ns.clone(), 1))
            .collect();
        let mut servers = Vec::new();
        let mut covered = [false; MAX_SERVERS];
        for rr in message.additionals().filter(|rr| rr.class == 1) {
            let ip = match rr.data {
                Rdata::A(addr) => IpAddr::from(*addr),
                Rdata::Aaaa(addr) => IpAddr::from(*addr),
                _ => continue,
            };
            if let Some(index) = targets
                .iter()
                .position(|ns| policy::accept_glue(parent, ns, rr.owner))
            {
                ttl = ttl.min(policy::ttl(rr.ttl));
                if self.add_server(&mut servers, ip) {
                    covered[index] = true;
                } else {
                    complete = false;
                }
            }
        }
        if servers.is_empty() && external.is_empty() {
            return None;
        }
        complete &= external.is_empty() && covered[..targets.len()].iter().all(|&ok| ok);
        let reachability = policy::Reachability::new(complete, servers.len());
        servers.reverse();
        Some(Delegation {
            reachability,
            seen: 0,
            round: 0,
            zone,
            servers,
            external,
            expires: Some(Instant::now() + Duration::from_secs(u64::from(ttl))),
        })
    }
}
