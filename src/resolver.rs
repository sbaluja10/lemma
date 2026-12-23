//! Blocking, iterative resolution. See specs/recursive-resolution.md.
use crate::{
    answer::{matches, own},
    cache::Cache,
    parse_message,
    policy::{self, Action},
    roots,
    transport::{DnsTransport, Exchange},
    Answer, Message, Name, Rdata, Status,
};
use std::net::{IpAddr, SocketAddr};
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
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ResolveError {
    Timeout,
    Budget,
    Cycle,
    NoNameserver,
    UnsupportedType,
    InvalidConfig,
}
impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Timeout => "resolution timed out",
            Self::Budget => "resolution work limit reached",
            Self::Cycle => "circular DNS dependency",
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
}

impl Default for Resolver<DnsTransport> {
    fn default() -> Self {
        Self::new(Config::default(), DnsTransport)
    }
}

struct Work {
    deadline: Instant,
    remaining: u16,
    active: Vec<(Name, u16)>,
}

enum Step {
    Done(Box<Answer>),
    Alias(Box<Name>, Instant),
    Delegate(Box<Delegation>),
}

struct Delegation {
    zone: Name,
    servers: Vec<IpAddr>,
    external: Vec<Name>,
}

impl<T: Exchange> Resolver<T> {
    pub fn new(config: Config, transport: T) -> Self {
        let cache = Cache::new(config.cache_capacity);
        Self {
            config,
            transport,
            cache,
            rotation: AtomicUsize::new(0),
        }
    }

    /// Resolve a single absolute IN question. NXDOMAIN and NODATA are DNS outcomes.
    pub fn resolve(&self, name: &Name, qtype: u16) -> Result<Arc<Answer>, ResolveError> {
        if matches!(qtype,0|3|4|7..=9|14|41|249..=255|65535) {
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
                };
                let answer = self.search(name, qtype, &mut work)?;
                let expires = answer.expires;
                Ok((Arc::from(answer), expires))
            })
    }

    fn search(
        &self,
        name: &Name,
        qtype: u16,
        work: &mut Work,
    ) -> Result<Box<Answer>, ResolveError> {
        if work.active.iter().any(|(n, t)| *t == qtype && n == name) {
            return Err(ResolveError::Cycle);
        }
        if work.active.len() >= MAX_DEPTH {
            return Err(ResolveError::Budget);
        }
        work.active.push((name.clone(), qtype));
        let result = self.walk(name, qtype, work);
        work.active.pop();
        result
    }

    fn walk(&self, name: &Name, qtype: u16, work: &mut Work) -> Result<Box<Answer>, ResolveError> {
        let mut cut = Delegation {
            zone: Name::ROOT,
            servers: self.config.roots.clone(),
            external: Vec::new(),
        };
        let start = self.rotation.fetch_add(1, Ordering::Relaxed) % cut.servers.len();
        cut.servers.rotate_left(start);
        let mut last = ResolveError::NoNameserver;
        loop {
            let mut next = None;
            for &server in &cut.servers {
                let now = Instant::now();
                if now >= work.deadline {
                    return Err(ResolveError::Timeout);
                }
                if !policy::charge(&mut work.remaining) {
                    return Err(ResolveError::Budget);
                }
                let deadline = now + self.config.attempt_timeout.min(work.deadline - now);
                let address = SocketAddr::new(server, self.config.port);
                let packet = match self.transport.exchange(address, name, qtype, deadline) {
                    Ok(p) => p,
                    Err(e) => {
                        if e.kind() == std::io::ErrorKind::TimedOut {
                            last = ResolveError::Timeout
                        }
                        continue;
                    }
                };
                if Instant::now() >= work.deadline {
                    return Err(ResolveError::Timeout);
                }
                let Ok(message) = parse_message(&packet) else {
                    continue;
                };
                match self.interpret(&message, name, qtype, &cut.zone) {
                    Some(Step::Done(answer)) => return Ok(answer),
                    Some(Step::Alias(target, expires)) => {
                        let mut answer = self.search(&target, qtype, work)?;
                        answer.expires = answer.expires.min(expires);
                        return Ok(answer);
                    }
                    Some(Step::Delegate(child)) => {
                        next = Some(*child);
                        break;
                    }
                    None => continue,
                }
            }
            if let Some(child) = next {
                cut = child;
                last = ResolveError::NoNameserver;
                continue;
            }
            // Use alternate, independently resolved NS names only after glue fails.
            cut.servers.clear();
            let Some(ns) = cut.external.pop() else {
                return Err(last);
            };
            for ty in [1, 28] {
                match self.search(&ns, ty, work) {
                    Ok(answer) => {
                        if answer.status == Status::NxDomain {
                            break;
                        }
                        if answer.canonical_name == ns {
                            for ip in answer.addresses() {
                                self.add_server(&mut cut.servers, ip)
                            }
                        }
                    }
                    Err(e) => last = e,
                }
                if !cut.servers.is_empty() {
                    break;
                }
            }
        }
    }

    fn add_server(&self, servers: &mut Vec<IpAddr>, ip: IpAddr) {
        if servers.len() < MAX_SERVERS
            && (self.config.allow_private || public(ip))
            && !servers.contains(&ip)
        {
            servers.push(ip)
        }
    }
    fn interpret(
        &self,
        message: &Message<'_>,
        name: &Name,
        qtype: u16,
        zone: &Name,
    ) -> Option<Step> {
        let header = message.header();
        let flags = header.flags;
        if !flags.is_response
            || flags.truncated
            || flags.opcode.value() != 0
            || header.questions != 1
        {
            return None;
        }
        let q = message.questions().next()?;
        if q.qclass != 1 || q.qtype != qtype || !matches(q.name, name) {
            return None;
        }
        let now = Instant::now();
        let mut records = Vec::new();
        let mut lifetime = u32::MAX;
        let mut alias = None;
        for rr in message
            .answers()
            .filter(|rr| rr.class == 1 && matches(rr.owner, name))
        {
            if let Rdata::Cname(target) = rr.data {
                let target = own(target);
                if alias.as_ref().is_some_and(|prior| *prior != target) {
                    return None;
                }
                alias = Some(target);
            }
            if rr.data.kind() == qtype {
                records.push(rr.data.retained());
            } else if rr.data.kind() != 5 {
                continue;
            }
            lifetime = lifetime.min(policy::ttl(rr.ttl));
        }
        let mut negative = None;
        for rr in message.authorities().filter(|rr| rr.class == 1) {
            if let Rdata::Soa(soa) = rr.data {
                let owner = own(rr.owner);
                if !policy::within(&owner, zone)
                    || !policy::within(name, &owner)
                    || negative.is_some()
                {
                    return None;
                }
                negative = Some(policy::negative_ttl(rr.ttl, soa.minimum));
            }
        }
        let action = policy::decide(
            flags.response_code.value(),
            flags.authoritative,
            !records.is_empty(),
            alias.is_some() && qtype != 5,
            negative.is_some(),
        );
        let expires = |seconds: u32| now + Duration::from_secs(u64::from(seconds));
        let status = match action {
            Action::Answer => Status::Positive,
            Action::Alias => return Some(Step::Alias(Box::new(alias?), expires(lifetime))),
            Action::NoData => Status::NoData,
            Action::NameError => Status::NxDomain,
            Action::Referral => {
                return self
                    .referral(message, name, zone)
                    .map(|d| Step::Delegate(Box::new(d)))
            }
            Action::Retry => return None,
        };
        if status != Status::Positive {
            lifetime = negative.unwrap_or(0)
        }
        Some(Step::Done(Box::new(Answer {
            canonical_name: name.clone(),
            status,
            records: records.into_boxed_slice(),
            expires: expires(lifetime),
        })))
    }

    fn referral(&self, message: &Message<'_>, name: &Name, zone: &Name) -> Option<Delegation> {
        let mut child = None;
        let mut targets = Vec::new();
        for rr in message.authorities().filter(|rr| rr.class == 1) {
            let Rdata::Ns(ns) = rr.data else { continue };
            let owner = own(rr.owner);
            if !policy::closer(name, zone, &owner) || child.as_ref().is_some_and(|n| *n != owner) {
                return None;
            }
            child = Some(owner);
            let target = own(ns);
            if targets.len() < MAX_SERVERS && !targets.contains(&target) {
                targets.push(target)
            }
        }
        let parent = zone;
        let zone = child?;
        let external: Vec<_> = targets
            .iter()
            .filter(|ns| !policy::within(ns, &zone))
            .cloned()
            .collect();
        let mut servers = Vec::new();
        for rr in message.additionals().filter(|rr| rr.class == 1) {
            let ip = match rr.data {
                Rdata::A(addr) => IpAddr::from(*addr),
                Rdata::Aaaa(addr) => IpAddr::from(*addr),
                _ => continue,
            };
            if targets
                .iter()
                .any(|ns| policy::within(ns, parent) && matches(rr.owner, ns))
            {
                self.add_server(&mut servers, ip)
            }
        }
        if servers.is_empty() && external.is_empty() {
            return None;
        }
        Some(Delegation {
            zone,
            servers,
            external,
        })
    }
}

// Apply to learned destinations. Explicitly configured root addresses are trusted.
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a >= 224
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_documentation()
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..=19).contains(&b))
                || (a == 192 && b == 0 && c == 0))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b == 0xdb8 || b < 0x200))
        }
    }
}
