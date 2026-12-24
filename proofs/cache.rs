#[path = "../src/cache_policy.rs"]
mod policy;
use policy::{admit, lookup, Admission, Decision};

#[kani::proof]
fn freshness_and_deadline() {
    let now: u64 = kani::any();
    let deadline: u64 = kani::any();
    let expiry: Option<u64> = kani::any();
    let result = lookup(now, deadline, expiry);
    assert_eq!(result == Decision::Timeout, deadline <= now);
    assert_eq!(
        result == Decision::Hit,
        now < deadline && matches!(expiry, Some(end) if end > now)
    );
    assert_eq!(
        result == Decision::Miss,
        now < deadline && expiry.unwrap_or(0) <= now
    );
}

#[kani::proof]
fn bounded_admission() {
    let capacity: usize = kani::any();
    let flights: usize = kani::any();
    let ready: usize = kani::any();
    kani::assume(flights <= capacity);
    kani::assume(ready <= capacity - flights);
    let occupied = flights + ready;
    let leader: Option<u64> = kani::any();
    let expired: bool = kani::any();
    kani::assume(leader.is_none() || flights > 0);
    kani::assume(!expired || ready > 0);
    let action = admit(leader, expired, capacity, occupied, ready > 0);
    if let Some(id) = leader {
        assert_eq!(action, Admission::Join(id));
        return;
    }
    assert_eq!(action == Admission::Reclaim, expired);
    let (next_flights, next_ready) = match action {
        Admission::Join(_) => unreachable!(),
        Admission::Reclaim => (flights + 1, ready - 1),
        Admission::Bypass | Admission::Wait => (flights, ready),
        Admission::Insert => (flights + 1, ready),
        Admission::Replace => {
            assert_eq!(occupied, capacity);
            (flights + 1, ready - 1)
        }
    };
    assert!(next_flights + next_ready <= capacity);
    assert_eq!(action == Admission::Bypass, capacity == 0);
    assert_eq!(
        action == Admission::Wait,
        capacity > 0 && flights == capacity
    );
    assert_eq!(next_flights > flights, flights < capacity);
}

#[kani::proof]
fn consistent_publication() {
    use policy::Scope;
    let nx: bool = kani::any();
    let fresh: bool = kani::any();
    let scope = if kani::any() {
        Scope::Name
    } else if kani::any() {
        Scope::Question
    } else {
        Scope::Failure
    };
    let on_time: bool = kani::any();
    let share = policy::share_completion(on_time, scope, fresh);
    if on_time {
        assert!(share);
    } else {
        assert_eq!(share, fresh && scope == Scope::Failure);
    }
    let (clear, store) = policy::publication(scope, nx, fresh);
    if !on_time && share {
        assert!(!clear);
        assert_eq!(store, !nx);
    }
    assert!(!store || fresh);
    if scope == Scope::Failure {
        assert!(!clear);
        assert_eq!(store, fresh && !nx);
    } else {
        assert_eq!(store, fresh);
        assert!(clear || (!nx && scope == Scope::Question));
    }
    let capacity: usize = kani::any();
    let occupied: usize = kani::any();
    let removed: usize = kani::any();
    kani::assume(occupied > 0 && occupied <= capacity);
    kani::assume(removed < occupied);
    let remaining = occupied - 1 - if clear { removed } else { 0 };
    assert!(remaining + usize::from(store) <= capacity);
}

#[kani::proof]
fn finite_failure_lifetime() {
    use std::time::Duration;
    let secs: u64 = kani::any();
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let ttl = Duration::new(secs, nanos);
    let bounded = policy::bounded_failure_ttl(ttl);
    assert_eq!(bounded.is_zero(), ttl.is_zero());
    assert!(bounded <= Duration::from_secs(300));
    if ttl <= Duration::from_secs(300) {
        assert_eq!(bounded, ttl);
    }
}

#[kani::proof]
fn dependency_admission() {
    use policy::{dependency, Dependency::*, Scope};
    let capacity: usize = kani::any();
    let occupied: usize = kani::any();
    let same: usize = kani::any();
    let existing: Option<bool> = kani::any();
    let flight: bool = kani::any();
    kani::assume(same <= occupied && occupied <= capacity);
    kani::assume(existing.is_none() || same > 0);
    let name_wide: bool = kani::any();
    let scope = if name_wide {
        Scope::Name
    } else {
        Scope::Question
    };
    let decision = dependency(capacity, occupied, flight, scope, same, existing);
    let conflict = if existing.is_some() {
        same > 1
    } else {
        same > 0
    };
    let allowed = !flight && !(name_wide && conflict);
    assert_eq!(
        decision == ReplaceExpired,
        allowed && existing == Some(false)
    );
    assert_eq!(
        decision == Insert,
        allowed && existing.is_none() && occupied < capacity
    );
    if decision != Skip {
        assert!(existing != Some(true));
        let after = occupied - usize::from(decision == ReplaceExpired) + 1;
        assert!(after <= capacity);
    }
    assert_eq!(
        dependency(capacity, occupied, flight, Scope::Failure, same, existing),
        Skip
    );
}

#[kani::proof]
fn joined_lookup_deadline() {
    let now: u64 = kani::any();
    let deadline: u64 = kani::any();
    let completed: bool = kani::any();
    let expiry: Option<u64> = kani::any();
    let result = policy::follower(now, deadline, completed.then_some(expiry));
    let expired = matches!(expiry, Some(end) if now >= end);
    assert_eq!(result == Decision::Timeout, now >= deadline);
    assert_eq!(
        result == Decision::Hit,
        now < deadline && completed && !expired
    );
    assert_eq!(
        result == Decision::Miss,
        now < deadline && (!completed || expired)
    );
    // A completed uncacheable failure can be shared, but never a ready hit.
    if expiry.is_none() && now < deadline {
        assert_eq!(lookup(now, deadline, expiry), Decision::Miss);
        assert_eq!(result == Decision::Hit, completed);
    }
}
