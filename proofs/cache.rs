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
    let action = admit(capacity, occupied, ready > 0);
    let (next_flights, next_ready) = match action {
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
