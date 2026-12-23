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
