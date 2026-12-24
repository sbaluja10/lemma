//! Decisions shared by client lookups and nameserver dependencies.
use crate::Status;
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

/// RFC 1035 §7.2. Check the active path before entering a dependency.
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

/// Preserve an IPv6 fallback after an A lookup, unless the name does not
/// exist or cannot be an NS target (RFC 2181 §10.3).
pub(crate) fn try_ipv6(ty: u16, result: Result<Status, ResolveError>) -> bool {
    ty == 1
        && !matches!(
            result,
            Ok(Status::NxDomain) | Err(ResolveError::AliasedNameserver)
        )
}
