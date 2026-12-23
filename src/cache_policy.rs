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

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    Bypass,
    Insert,
    Replace,
    Wait,
}

// Called only on a miss, after removing any expired entry for this key.
pub fn admit(capacity: usize, occupied: usize, has_ready: bool) -> Admission {
    if capacity == 0 {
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
