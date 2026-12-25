//! Blocking, iterative resolution. See specs/recursive-resolution.md.
use crate::routes::Routes;
use crate::{
    cache::Cache,
    edns,
    iteration::{self, Attempt, Next, ProbeResult, Purpose},
    limits::{
        Deadline, Denied, Driver, ExchangeError, NetworkLimits, ResolutionLimits, SystemClock,
    },
    machine::{self, Action, Outcome, Path, Question, Waiting},
    minimise, referral,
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
    /// Maximum resolver iterations, including nested questions and cache-only steps.
    pub max_work: u16,
    /// Outbound DNS messages, including TCP and EDNS fallback.
    pub max_queries: u16,
    /// Additional attempts per question, IP and protocol (0 to 2).
    pub max_retries: u8,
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
            max_work: 256,
            max_queries: 64,
            max_retries: 2,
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
    limits: NetworkLimits<Instant>,
    // Failed attempts stay empty. Successful A probes can be replayed
    // within this resolution, but only under the same authority.
    first: Option<(AttemptKey, Replay)>,
    attempts: HashMap<AttemptKey, Replay>,
}

type Delegation = machine::Delegation<Instant>;
type Walk = machine::Walk<Instant>;
type ResultAnswer = Result<Arc<Answer>, ResolveError>;

impl From<Denied> for ResolveError {
    fn from(reason: Denied) -> Self {
        match reason {
            Denied::Timeout => Self::Timeout,
            Denied::Invalid => Self::InvalidConfig,
            Denied::Work | Denied::Queries => Self::Budget,
            Denied::Retries => Self::NoNameserver,
        }
    }
}

type Hint = Option<Arc<crate::routes::Route>>;

enum Exit {
    Poll(Box<Walk>, Hint),
    Answer(Arc<Answer>),
    Reuse(Arc<Answer>),
    Dependency(Box<Question>, Waiting<Instant>),
}

enum Phase {
    Enter,
    Poll(Box<Walk>, Hint),
    Resume(ResultAnswer),
}

struct Search<'a, T> {
    resolver: &'a Resolver<T>,
    work: Work,
    path: Path<Instant>,
    phase: Phase,
}

impl<T: Exchange> Driver for Search<'_, T> {
    type Output = ResultAnswer;

    fn expired(&self) -> bool {
        Instant::now() >= self.work.limits.end()
    }

    // A callback performs one entry, poll or parent restoration. Only the
    // verified driver can request another transition.
    fn advance(&mut self, _: crate::limits::StepPermit) -> Option<ResultAnswer> {
        let next = match std::mem::replace(&mut self.phase, Phase::Enter) {
            Phase::Enter => self.resolver.enter(&self.path, &mut self.work),
            Phase::Poll(walk, hint) => {
                self.resolver
                    .poll(&self.path.current, &mut self.work, walk, hint)
            }
            Phase::Resume(result) => self.resume(result),
        };
        let (result, publish) = match next {
            Ok(Exit::Poll(walk, hint)) => {
                self.phase = Phase::Poll(walk, hint);
                return None;
            }
            Ok(Exit::Dependency(child, waiting)) => {
                self.path.suspend(*child, waiting);
                return None;
            }
            Ok(Exit::Answer(answer)) => (Ok(answer), true),
            Ok(Exit::Reuse(answer)) => (Ok(answer), false),
            Err(error) => (Err(error), false),
        };
        if !self.path.nested() {
            return Some(result);
        }
        if publish && self.resolver.config.cache_capacity != 0 {
            if let Ok(answer) = &result {
                self.resolver.cache.retain_dependency(
                    &self.path.current.name,
                    self.path.current.ty,
                    answer.clone(),
                    answer.expires,
                    self.work.limits.end(),
                );
            }
        }
        self.phase = Phase::Resume(result);
        None
    }
}

impl<T> Search<'_, T> {
    fn resume(&mut self, result: ResultAnswer) -> Result<Exit, ResolveError> {
        let (child, waiting) = self.path.resume().expect("nested path has a parent");
        match waiting {
            Waiting::Alias(expires) => {
                let mut answer = result?;
                let alias = Arc::make_mut(&mut answer);
                alias.expires = alias.expires.min(expires);
                alias.followed_alias = true;
                Ok(Exit::Answer(answer))
            }
            Waiting::Address(mut walk) => {
                let status = result.as_ref().map(|a| a.status).map_err(|e| *e);
                walk.addresses(
                    child.name,
                    child.ty,
                    status,
                    result.iter().flat_map(|a| a.addresses()),
                    result.as_ref().ok().map(|a| a.expires),
                    self.resolver.config.allow_private,
                );
                Ok(Exit::Poll(walk, None))
            }
        }
    }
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
        let window = Deadline::new(
            &SystemClock,
            self.config.timeout,
            self.config.attempt_timeout,
        )?;
        let deadline = window.end();
        if self.config.roots.is_empty() || self.config.port == 0 || self.config.max_retries > 2 {
            return Err(ResolveError::InvalidConfig);
        }
        window.check(Instant::now())?;
        self.cache
            .get_or_resolve(name, qtype, deadline, ResolveError::Timeout, || {
                let mut limits = ResolutionLimits::new(
                    self.config.max_work,
                    self.config.max_queries,
                    self.config.max_retries,
                    window,
                )?;
                let mut search = Search {
                    resolver: self,
                    phase: Phase::Enter,
                    path: Path::new(name.clone(), qtype),
                    work: Work {
                        limits: limits.network,
                        first: None,
                        attempts: HashMap::new(),
                    },
                };
                let answer = limits.work.run(&mut search)??;
                let expires = answer.expires;
                Ok((answer, expires))
            })
    }

    fn enter(&self, path: &Path<Instant>, work: &mut Work) -> Result<Exit, ResolveError> {
        let question = &path.current;
        let name = &question.name;
        let qtype = question.ty;
        let purpose = question.purpose;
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
            return Ok(Exit::Reuse(Arc::new(Answer {
                canonical_name: name.clone(),
                status,
                records: records.into_boxed_slice(),
                expires: Instant::now(),
                followed_alias: false,
            })));
        }
        path.admit()?;
        let dependency = path.nested() && self.config.cache_capacity != 0;
        if dependency {
            if let Some(result) = self.cache.ready(name, qtype, work.limits.end()) {
                let answer = result?;
                if purpose == Purpose::Nameserver && answer.followed_alias {
                    return Err(ResolveError::AliasedNameserver);
                }
                return Ok(Exit::Reuse(answer));
            }
        }
        let hint = self.routes.closest(name, qtype);
        let walk = Walk::start(
            self.config.roots.clone(),
            self.rotation.fetch_add(1, Ordering::Relaxed),
            hint.as_ref().map(|route| (&route.zone, route.server)),
        )?;
        Ok(Exit::Poll(Box::new(walk), hint))
    }

    fn poll(
        &self,
        question: &Question,
        work: &mut Work,
        mut walk: Box<Walk>,
        mut hint: Option<Arc<crate::routes::Route>>,
    ) -> Result<Exit, ResolveError> {
        let name = &question.name;
        let qtype = question.ty;
        let now = Instant::now();
        let server = match walk.poll(now, work.limits.end())? {
            Action::Query(server) => server,
            Action::Address(child) => return Ok(Exit::Dependency(child, Waiting::Address(walk))),
        };
        let cut = walk.cut();
        let probe = if self.config.minimise_qname {
            cut.progress.probe(name, &cut.zone)
        } else {
            None
        };
        let (asked, ty) = minimise::question(name, qtype, probe.as_ref());
        if let (Some(cache), Some((suffix, seen))) = (&self.probes, &probe) {
            if cache.known(suffix, &cut.zone, server) {
                walk.advance(server, *seen);
                return Ok(Exit::Poll(walk, hint));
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
        let slot = iteration::claim(&mut work.first, key, |key| match work.attempts.entry(key) {
            Entry::Occupied(entry) => Attempt::Repeated(entry.into_mut().as_ref()),
            Entry::Vacant(entry) => Attempt::Fresh(entry.insert(None)),
        });
        let step = match slot {
            Attempt::Repeated(prior) => {
                walk.observe(false, false);
                let Some(saved) = prior.and_then(|p| p.replay(&walk.cut().zone)) else {
                    hint = None;
                    return Ok(Exit::Poll(walk, hint));
                };
                Some(saved)
            }
            Attempt::Fresh(entry) => {
                let step =
                    self.request(&mut walk, server, asked, ty, &mut work.limits, alternative)?;
                if let (Some(cache), Some((suffix, _)), Some(Step::Done(answer))) =
                    (&self.probes, &probe, &step)
                {
                    if matches!(answer.status, Status::Positive | Status::NoData) {
                        cache.remember(
                            suffix,
                            minimise::Hint {
                                zone: walk.cut().zone.clone(),
                                server,
                                expires: answer.expires,
                            },
                            self.config.cache_capacity,
                        );
                    }
                }
                *entry = ProbeResult::save(probe.is_some(), &walk.cut().zone, step.as_ref());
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
        if Instant::now() >= work.limits.end() {
            return Err(ResolveError::Timeout);
        }
        let Some(step) = step else {
            return Ok(Exit::Poll(walk, hint));
        };
        let next = step.next(name, qtype, question.purpose, probe.as_ref())?;
        let cut = walk.cut();
        if let Some(end) = cut.expires.filter(|_| !matches!(next, Next::Advance(_))) {
            self.routes.remember(&cut.zone, server, end)
        }
        match walk.transition(server, probe.is_some(), next) {
            Outcome::Continue => Ok(Exit::Poll(walk, hint)),
            Outcome::Answer(answer) => Ok(Exit::Answer(answer)),
            Outcome::Synthesize(target, expires) => Ok(Exit::Answer(Arc::new(Answer {
                canonical_name: name.clone(),
                status: Status::Positive,
                records: Box::new([Value::Cname(target)]),
                expires,
                followed_alias: false,
            }))),
            Outcome::Follow(target, expires) => Ok(Exit::Dependency(
                Box::new(Question::client(*target, qtype)),
                Waiting::Alias(expires),
            )),
        }
    }

    fn request(
        &self,
        walk: &mut Walk,
        server: IpAddr,
        asked: &Name,
        ty: u16,
        limits: &mut NetworkLimits<Instant>,
        alternative: bool,
    ) -> Result<Option<Step>, ResolveError> {
        let address = SocketAddr::new(server, self.config.port);
        let cap = iteration::attempt_limit(
            self.config.attempt_timeout,
            walk.cut().attempted,
            alternative,
            limits.remaining_queries(),
        );
        walk.mark_attempted();
        let start = Instant::now();
        let mut attempt =
            limits.begin(&SystemClock, self.transport.endpoint(address), asked, ty)?;
        if cap < self.config.attempt_timeout {
            attempt.cap(start.checked_add(cap).ok_or(ResolveError::Timeout)?);
        }
        let exchange = match self.transport.exchange(&mut attempt) {
            Ok(bytes) => Ok(bytes),
            Err(ExchangeError::Io(error)) if attempt.responded() => {
                if error.kind() == std::io::ErrorKind::TimedOut {
                    walk.local_timeout();
                } else {
                    walk.observe(false, false);
                }
                return Ok(None);
            }
            Err(ExchangeError::Io(error)) => Err(error),
            Err(ExchangeError::Denied(Denied::Retries)) => {
                walk.observe(false, false);
                return Ok(None);
            }
            Err(ExchangeError::Denied(Denied::Timeout)) if Instant::now() < limits.end() => {
                walk.local_timeout();
                return Ok(None);
            }
            Err(ExchangeError::Denied(reason)) => return Err(reason.into()),
        };
        let error = exchange.as_ref().err().map(std::io::Error::kind);
        if walk.observe(
            error == Some(std::io::ErrorKind::TimedOut),
            error == Some(std::io::ErrorKind::ConnectionRefused),
        ) {
            self.routes.unavailable(&walk.cut().zone);
            return Err(ResolveError::ZoneUnavailable);
        }
        Ok(exchange.ok().and_then(|packet| {
            let message = edns::parse_supported(&packet)?;
            self.interpret(&message, asked, ty, &walk.cut().zone)
        }))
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
