//! Decisions shared by client lookups and nameserver dependencies.
use crate::{Name, Status};
use std::time::Duration;

const MAX_DEPTH: usize = 16;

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
            Self::AliasedNameserver => "nameserver target is an alias",
            Self::NoNameserver => "no usable nameserver response",
            Self::UnsupportedType => "unsupported DNS question type",
            Self::InvalidConfig => "invalid resolver configuration",
        })
    }
}
impl std::error::Error for ResolveError {}

impl ResolveError {
    pub(crate) fn failure_ttl(&self) -> Duration {
        match self {
            Self::NoNameserver
            | Self::AliasedNameserver
            | Self::Cycle
            | Self::Budget
            | Self::Timeout => Duration::from_secs(1),
            Self::InvalidConfig
            | Self::UnsupportedType
            | Self::NameTooLong
            | Self::ZoneUnavailable => Duration::ZERO,
        }
    }
}

// Exclude reserved values, unsupported mailbox formats, OPT and meta-queries.
pub(crate) fn supported(ty: u16) -> bool {
    !matches!(ty, 0 | 3 | 4 | 7..=9 | 14 | 41 | 249..=255 | 65535)
}

/// RFC 2308 §5. A negative target says nothing about the existence of its alias.
pub(crate) fn name_wide(status: Status, followed_alias: bool) -> bool {
    status == Status::NxDomain && !followed_alias
}

/// One request, including nested searches. The clock and attempt storage
/// are parameters so the work accounting can be checked without OS services.
pub(crate) struct Work<D, F, A> {
    pub(crate) deadline: D,
    pub(crate) remaining: u16,
    pub(crate) active: Vec<(Name, u16)>,
    // Failed attempts stay empty. Successful A probes can be replayed
    // within this resolution, but only under the same authority.
    pub(crate) first: F,
    pub(crate) attempts: A,
}

impl<D, F: Default, A: Default> Work<D, F, A> {
    pub(crate) fn new(deadline: D, remaining: u16) -> Self {
        Self {
            deadline,
            remaining,
            active: Vec::new(),
            first: F::default(),
            attempts: A::default(),
        }
    }

    /// After admission and a cache miss, unwind only the active question.
    /// RFC 1035 §7.1 work charges survive even a failed dependency.
    pub(crate) fn with_question<T>(
        &mut self,
        name: &Name,
        ty: u16,
        walk: impl FnOnce(&mut Self) -> T,
    ) -> T {
        self.active.push((name.clone(), ty));
        let result = walk(self);
        self.active.pop();
        result
    }
}

/// Check the active path before entering a dependency.
/// Another question type for this name is a distinct dependency.
pub(crate) fn admit<N: Eq>(active: &[(N, u16)], name: &N, ty: u16) -> Result<(), ResolveError> {
    if active.iter().any(|(n, t)| *t == ty && n == name) {
        Err(ResolveError::Cycle)
    } else if active.len() >= MAX_DEPTH {
        Err(ResolveError::Budget)
    } else {
        Ok(())
    }
}

/// All fresh exchanges use the same budget, including NS dependencies.
/// The caller samples the remaining lifetime immediately before dispatch.
pub(crate) fn dispatch<T>(
    remaining: &mut u16,
    lifetime: Duration,
    attempt: Duration,
    request: impl FnOnce(Duration) -> Result<T, ResolveError>,
) -> Result<T, ResolveError> {
    let window = lifetime.min(attempt);
    if window.is_zero() {
        return Err(ResolveError::Timeout);
    }
    if !crate::policy::charge(remaining) {
        return Err(ResolveError::Budget);
    }
    request(window)
}

/// Preserve an IPv6 fallback after an A lookup, unless the name does not
/// exist or cannot be an NS target (RFC 2181 §10.3).
pub(crate) fn try_ipv6(ty: u16, result: Result<Status, ResolveError>) -> bool {
    ty == 1
        && !matches!(
            result,
            Ok(Status::NxDomain) | Err(ResolveError::AliasedNameserver)
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Client,
    Nameserver,
}

/// A classified response still refers to the question sent on the wire.
/// The resolver supplies owned answers, delegations and monotonic expiries.
#[derive(Clone)]
pub(crate) enum Step<A, D, T> {
    Done(A),
    Alias(Box<Name>, T),
    Dname(Box<Name>, T),
    TooLong,
    Delegate(D),
}

/// An action for the original caller after applying probe and alias rules.
pub(crate) enum Next<A, D, T> {
    Advance(usize),
    Return(A),
    Follow(Box<Name>, T),
    Synthesize(Box<Name>, T),
    Delegate(D),
}

impl<A, D, T> Step<A, D, T> {
    pub(crate) fn next(
        self,
        name: &Name,
        ty: u16,
        purpose: Purpose,
        probe: Option<&(Name, usize)>,
    ) -> Result<Next<A, D, T>, ResolveError> {
        // RFC 9156 §3. A probe's CNAME or NXDOMAIN says nothing about
        // the original question. DNAME instead redirects a whole subtree.
        if let Some((_, seen)) = probe {
            if matches!(self, Self::Done(_) | Self::Alias(..)) {
                return Ok(Next::Advance(*seen));
            }
        }
        if purpose == Purpose::Nameserver && matches!(self, Self::Alias(..) | Self::Dname(..)) {
            return Err(ResolveError::AliasedNameserver);
        }
        match self {
            Self::Done(answer) => Ok(Next::Return(answer)),
            Self::Delegate(child) => Ok(Next::Delegate(child)),
            Self::TooLong => Err(ResolveError::NameTooLong),
            Self::Alias(target, expires) => Ok(Next::Follow(target, expires)),
            Self::Dname(mut target, expires) => {
                if let Some((suffix, _)) = probe {
                    *target = name
                        .substitute(suffix, &target)
                        .map_err(|_| ResolveError::NameTooLong)?
                        .ok_or(ResolveError::NoNameserver)?;
                }
                if ty == 5 {
                    Ok(Next::Synthesize(target, expires))
                } else {
                    Ok(Next::Follow(target, expires))
                }
            }
        }
    }
}

/// One transaction's replay record. The enclosing map supplies the
/// question and destination key. Identical questions at different cuts
/// cannot share a result.
pub(crate) struct ProbeResult<S> {
    zone: Name,
    step: S,
}

impl<S: Clone> ProbeResult<S> {
    pub(crate) fn save(probe: bool, zone: &Name, step: Option<&S>) -> Option<Box<Self>> {
        if !probe {
            return None;
        }
        Some(Box::new(Self {
            zone: zone.clone(),
            step: step?.clone(),
        }))
    }

    pub(crate) fn replay(&self, zone: &Name) -> Option<S> {
        (self.zone == *zone).then(|| self.step.clone())
    }
}

/// Claim a unique (name, type, endpoint) before starting an exchange.
/// A repeated failure is distinct from a question never attempted.
pub(crate) enum Attempt<'a, V> {
    Fresh(&'a mut Option<V>),
    Repeated(Option<&'a V>),
}

/// Keep the first key inline. Only distinct later keys use the transaction map.
pub(crate) fn claim<'a, K: Eq, V>(
    first: &'a mut Option<(K, Option<V>)>,
    key: K,
    overflow: impl FnOnce(K) -> Attempt<'a, V>,
) -> Attempt<'a, V> {
    match first {
        None => Attempt::Fresh(&mut first.insert((key, None)).1),
        Some((stored, value)) if *stored == key => Attempt::Repeated(value.as_ref()),
        Some(_) => overflow(key),
    }
}

/// Give a queued alternative a chance before spending the full timeout.
pub(crate) fn attempt_limit(
    maximum: Duration,
    attempted: bool,
    alternative: bool,
    remaining: u16,
) -> Duration {
    if !attempted && alternative && remaining > 1 {
        maximum.min(Duration::from_millis(300))
    } else {
        maximum
    }
}
