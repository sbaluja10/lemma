//! Blocking, iterative resolution. See specs/recursive-resolution.md.
use crate::routes::Routes;
use crate::{
    cache::Cache,
    edns,
    iteration::{self, Attempt, Next, ProbeResult, Purpose},
    minimise, policy,
    referral::{self, add_server},
    response::{classify, Decision},
    roots,
    special::{self, Local},
    transport::{DnsTransport, Exchange},
    Answer, Message, Name, ResolveError, Status, Value,
};
use std::collections::{hash_map::Entry, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

/// Upstream endpoints, work limits and local policy for one resolver.
/// Use a fresh resolver when changing policy so cached answers stay isolated.
#[derive(Debug, Clone)]
pub struct Config {
    /// Trusted starting addresses. The default contains IPv4 and IPv6 root hints.
    pub roots: Vec<IpAddr>,
    /// Destination port for every upstream server, normally 53.
    pub port: u16,
    /// Overall time limit, including waits for other callers and dependencies.
    pub timeout: Duration,
    /// Maximum time for one exchange, including any TCP fallback.
    pub attempt_timeout: Duration,
    /// Shared exchange budget for the question, aliases and NS address lookups.
    pub max_exchanges: u16,
    /// Slots shared by completed answers and active lookups. Route hints have
    /// a separate limit of the same size, as do minimisation hints when enabled.
    /// Zero disables all caches and coalescing.
    pub cache_capacity: usize,
    /// Permit learned non-public destinations only on trusted private DNS networks.
    pub allow_private: bool,
    /// Forward .test and local reverse zones only to trusted private roots.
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

/// A blocking iterative resolver for Internet-class DNS questions.
///
/// Share one instance across requests to reuse cached answers and routes.
/// The default transport uses classic DNS over UDP with TCP fallback.
/// Responses are checked for a matching question but are not DNSSEC validated.
///
/// This example runs locally without contacting the public DNS.
///
/// ```
/// use lemma::{Name, Resolver, Status};
/// use std::net::{IpAddr, Ipv4Addr};
///
/// let resolver = Resolver::default();
/// let name = Name::from_ascii("localhost.")?;
/// let answer = resolver.resolve(&name, 1)?;
/// assert_eq!(answer.status, Status::Positive);
/// assert_eq!(answer.addresses().next(), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Resolver<T = DnsTransport> {
    config: Config,
    transport: T,
    cache: Cache<Arc<Answer>, ResolveError>,
    rotation: AtomicUsize,
    routes: Routes,
    probes: Option<Box<minimise::ProbeCache>>,
}

impl Default for Resolver<DnsTransport> {
    fn default() -> Self {
        Self::new(Config::default(), DnsTransport)
    }
}

type Step = iteration::Step<Arc<Answer>, Box<Delegation>, Instant>;

type AttemptKey = (Name, u16, IpAddr);

type Replay = Option<Box<ProbeResult<Step>>>;

struct Work {
    deadline: Instant,
    remaining: u16,
    active: Vec<(Name, u16)>,
    // Failed attempts stay empty. Successful A probes can be replayed
    // within this resolution, but only under the same authority.
    first: Option<(AttemptKey, Replay)>,
    attempts: HashMap<AttemptKey, Replay>,
}

#[derive(Clone)]
struct Delegation {
    zone: Name,
    servers: Vec<IpAddr>,
    external: Vec<(Name, u16)>,
    attempted: bool,
    reachability: policy::Reachability,
    progress: minimise::Progress,
    expires: Option<Instant>,
}

impl<T: Exchange> Resolver<T> {
    /// Construct a resolver with empty caches. Configuration is checked on lookup.
    pub fn new(config: Config, transport: T) -> Self {
        let cache = Cache::with_policy(
            config.cache_capacity,
            |answer: &Arc<Answer>| iteration::name_wide(answer.status, answer.followed_alias),
            ResolveError::failure_ttl,
        );
        let routes = Routes::new(config.cache_capacity);
        let probes = (config.minimise_qname && config.cache_capacity > 0).then(Box::default);
        Self {
            probes,
            config,
            transport,
            cache,
            routes,
            rotation: AtomicUsize::new(0),
        }
    }

    /// Resolve one absolute IN question using its numeric type (A = 1, AAAA = 28).
    /// NXDOMAIN and NODATA are successful DNS outcomes. Inspect [Answer::status]
    /// before using the records. The result can outlive its cache entry.
    ///
    /// # Errors
    ///
    /// Returns [ResolveError] for unsupported question types, invalid configuration,
    /// unresolved dependencies, exhausted limits or unusable upstream responses.
    pub fn resolve(&self, name: &Name, qtype: u16) -> Result<Arc<Answer>, ResolveError> {
        if !iteration::supported(qtype) {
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
                    first: None,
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
                Local::ZoneNs => (Status::Positive, vec![Value::Ns(Box::new(name.clone()))]),
                Local::ZoneSoa => (
                    Status::Positive,
                    vec![Value::Soa(Box::new(crate::ZoneInfo {
                        mname: name.clone(),
                        rname: Name::from_ascii("nobody.invalid.").unwrap(),
                        serial: 1,
                        refresh: 3600,
                        retry: 1200,
                        expire: 604800,
                        minimum: 0,
                    }))],
                ),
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
        iteration::admit(&work.active, name, qtype)?;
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
            attempted: false,
            reachability: policy::Reachability::default(),
            progress: minimise::Progress::default(),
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
                attempted: false,
                reachability: policy::Reachability::default(),
                progress: minimise::Progress::default(),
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
                    let result = self.search(&ns, ty, Purpose::Nameserver, work);
                    let status = result.as_ref().map(|a| a.status).map_err(|e| *e);
                    if iteration::try_ipv6(ty, status) {
                        cut.external.push((ns, 28));
                    }
                    match result {
                        Ok(answer) => {
                            for ip in answer.addresses() {
                                add_server(self.config.allow_private, &mut cut.servers, ip);
                            }
                            if !cut.servers.is_empty() {
                                cut.expires = cut.expires.map(|end| end.min(answer.expires));
                            }
                        }
                        Err(e) => last = e,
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
                cut.progress.probe(name, &cut.zone)
            } else {
                None
            };
            let (asked, ty) = minimise::question(name, qtype, probe.as_ref());
            if let (Some(cache), Some((suffix, seen))) = (&self.probes, &probe) {
                if cache.known(suffix, &cut.zone, server) {
                    cut.progress = cut.progress.advance_here(*seen);
                    cut.servers.push(server);
                    continue;
                }
            }
            let alternative = !cut.attempted
                && cut.servers.iter().any(|&ip| {
                    let candidate = (asked.clone(), ty, ip);
                    ip != server
                        && !work
                            .first
                            .as_ref()
                            .is_some_and(|(key, _)| key == &candidate)
                        && !work.attempts.contains_key(&candidate)
                });
            let key = (asked.clone(), ty, server);
            let slot =
                iteration::claim(&mut work.first, key, |key| match work.attempts.entry(key) {
                    Entry::Occupied(entry) => Attempt::Repeated(entry.into_mut().as_ref()),
                    Entry::Vacant(entry) => Attempt::Fresh(entry.insert(None)),
                });
            let step = match slot {
                Attempt::Repeated(prior) => {
                    cut.reachability.record(false);
                    let Some(saved) = prior.and_then(|p| p.replay(&cut.zone)) else {
                        hint = None;
                        continue;
                    };
                    Some(saved)
                }
                Attempt::Fresh(entry) => {
                    let start = Instant::now();
                    let limit = iteration::attempt_limit(
                        self.config.attempt_timeout,
                        cut.attempted,
                        alternative,
                        work.remaining,
                    );
                    cut.attempted = true;
                    let step = iteration::dispatch(
                        &mut work.remaining,
                        work.deadline.saturating_duration_since(start),
                        limit,
                        |window| {
                            self.request(&mut cut, server, asked, ty, start + window, &mut last)
                        },
                    )?;
                    if let (Some(cache), Some((suffix, _)), Some(Step::Done(answer))) =
                        (&self.probes, &probe, &step)
                    {
                        if matches!(answer.status, Status::Positive | Status::NoData) {
                            cache.remember(
                                suffix,
                                minimise::Hint {
                                    zone: cut.zone.clone(),
                                    server,
                                    expires: answer.expires,
                                },
                                self.config.cache_capacity,
                            );
                        }
                    }
                    *entry = ProbeResult::save(probe.is_some(), &cut.zone, step.as_ref());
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
            let next = step.next(name, qtype, purpose, probe.as_ref())?;
            if let Some(end) = cut.expires.filter(|_| !matches!(next, Next::Advance(_))) {
                self.routes.remember(&cut.zone, server, end)
            }
            match next {
                Next::Advance(seen) => {
                    cut.progress = cut.progress.advance_here(seen);
                    cut.servers.push(server);
                }
                Next::Return(answer) => return Ok(answer),
                Next::Synthesize(target, expires) => {
                    return Ok(Arc::new(Answer {
                        canonical_name: name.clone(),
                        status: Status::Positive,
                        records: Box::new([Value::Cname(target)]),
                        expires,
                        followed_alias: false,
                    }));
                }
                Next::Follow(target, expires) => return self.follow(&target, qtype, expires, work),
                Next::Delegate(mut child) => {
                    // A fallback parent keeps its original disclosure level.
                    child.progress = cut.progress.delegated(probe.is_some());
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
            Ok(packet) => edns::parse_supported(&packet)
                .and_then(|message| self.interpret(&message, asked, ty, &cut.zone)),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::TimedOut {
                    *last = ResolveError::Timeout;
                }
                None
            }
        };
        Ok(step)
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
                records: crate::answer::rrset(records),
                expires: expires(lifetime),
                followed_alias: false,
            }))),
            Decision::Alias(target, lifetime) => Some(Step::Alias(target, expires(lifetime))),
            Decision::Dname(target, lifetime) => Some(Step::Dname(target, expires(lifetime))),
            Decision::TooLong => Some(Step::TooLong),
            Decision::Referral => {
                let next = referral::select(
                    message.authorities(),
                    message.additionals(),
                    name,
                    qtype,
                    zone,
                    self.config.allow_private,
                    self.config.forward_private_zones,
                )?;
                Some(Step::Delegate(Box::new(Delegation {
                    zone: next.zone,
                    servers: next.servers,
                    external: next.external,
                    attempted: false,
                    reachability: next.reachability,
                    progress: minimise::Progress::default(),
                    expires: Some(expires(next.ttl)),
                })))
            }
        }
    }
}
