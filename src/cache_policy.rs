// Shared by the runtime (Instant) and the standalone proof (integer ticks).
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Timeout,
    Hit,
    Miss,
}

pub fn lookup<T: Ord>(now: T, deadline: T, expiry: Option<T>) -> Decision {
    if now >= deadline {
        Decision::Timeout
    } else if expiry.is_some_and(|end| now < end) {
        Decision::Hit
    } else {
        Decision::Miss
    }
}

/// A joined lookup has its own deadline. A panic or late DNS answer
/// leaves no outcome. An uncached error is still shared with existing followers.
pub fn follower<T: Ord>(now: T, deadline: T, outcome: Option<Option<T>>) -> Decision {
    match outcome {
        Some(None) if now < deadline => Decision::Hit,
        _ => lookup(now, deadline, outcome.flatten()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission<F> {
    Join(F),
    Reclaim,
    Bypass,
    Insert,
    Replace,
    Wait,
}

// A matching leader takes priority even if an expired name-wide
// entry appeared while that leader was active.
pub fn admit<F>(
    flight: Option<F>,
    expired: bool,
    capacity: usize,
    occupied: usize,
    has_ready: bool,
) -> Admission<F> {
    if let Some(leader) = flight {
        Admission::Join(leader)
    } else if expired {
        Admission::Reclaim
    } else if capacity == 0 {
        Admission::Bypass
    } else if occupied < capacity {
        Admission::Insert
    } else if has_ready {
        Admission::Replace
    } else {
        Admission::Wait
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Name,
    Question,
    Failure,
}

/// A late leader still owes its caller a timeout. A live resolution
/// failure can suppress repeats even when the last exchange used all
/// remaining time (RFC 9520 §3.2). Never admit late DNS data.
pub fn share_completion(on_time: bool, scope: Scope, fresh: bool) -> bool {
    on_time || (scope == Scope::Failure && fresh)
}

// A failure says nothing about existence. Even a zero-TTL DNS response
// contradicts older data of the opposite scope.
pub fn publication(scope: Scope, has_nx: bool, fresh: bool) -> (bool, bool) {
    let invalidate = match scope {
        Scope::Name => true,
        Scope::Question => has_nx,
        Scope::Failure => false,
    };
    let store = fresh && !(scope == Scope::Failure && has_nx);
    (invalidate, store)
}

pub fn bounded_failure_ttl(ttl: std::time::Duration) -> std::time::Duration {
    ttl.min(std::time::Duration::from_secs(300))
}

/// A nested result can replace one expired match or use a vacant slot.
/// Name-wide publication must not clear a different ready question.
#[derive(Debug, PartialEq, Eq)]
pub enum Dependency {
    Skip,
    Insert,
    ReplaceExpired,
}

pub fn dependency(
    capacity: usize,
    occupied: usize,
    has_flight: bool,
    scope: Scope,
    same_name: usize,
    existing_fresh: Option<bool>,
) -> Dependency {
    use self::Dependency::*;
    if has_flight
        || scope == Scope::Failure
        || existing_fresh == Some(true)
        || (scope == Scope::Name && same_name > usize::from(existing_fresh.is_some()))
    {
        return Skip;
    }
    if existing_fresh.is_some() {
        ReplaceExpired
    } else if occupied < capacity {
        Insert
    } else {
        Skip
    }
}
