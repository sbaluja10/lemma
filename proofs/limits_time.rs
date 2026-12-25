#[path = "../src/limits/types.rs"]
mod types;
use types::Denied;
#[path = "../src/limits/time.rs"]
mod time;

use std::cell::Cell;
use std::time::Duration;
use time::{Clock, Deadline};

// Model exact monotonic ticks over the full Duration range. Each decision
// gets one sample, so a second read fails even if it would return the same tick.
struct Sample(Cell<Option<Duration>>);

impl Sample {
    fn at(now: Duration) -> Self {
        Self(Cell::new(Some(now)))
    }
}

impl Clock for Sample {
    type Tick = Duration;

    fn now(&self) -> Duration {
        self.0.take().unwrap()
    }

    fn checked_add(at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn remaining(end: Duration, now: Duration) -> Duration {
        end.saturating_sub(now)
    }
}

fn duration() -> Duration {
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    Duration::new(kani::any(), nanos)
}

#[kani::proof]
fn absolute_deadline_and_validation() {
    let start = duration();
    let timeout = duration();
    let attempt = duration();
    let clock = Sample::at(start);
    let result = Deadline::new(&clock, timeout, attempt);
    if attempt.is_zero() || timeout > Duration::MAX - start {
        assert!(matches!(result, Err(Denied::Invalid)));
    } else {
        let deadline = result.unwrap();
        assert!(clock.0.get().is_none());
        assert_eq!(deadline.end(), start + timeout);
        assert_eq!(deadline.check(start).is_err(), timeout.is_zero());
    }
}

#[kani::proof]
fn exchange_preserves_deadline_and_enforces_expiry() {
    // Any absolute end is reachable from zero. The transition depends only
    // on that end, the configured attempt duration and the current sample.
    let end = duration();
    let attempt = duration();
    kani::assume(!attempt.is_zero());
    let deadline = Deadline::new(&Sample::at(Duration::ZERO), end, attempt).unwrap();
    let now = duration();
    let clock = Sample::at(now);
    let result = deadline.begin(&clock);
    assert!(clock.0.get().is_none());
    assert_eq!(deadline.end(), end);
    if now >= end {
        assert_eq!(deadline.check(now), Err(Denied::Timeout));
        assert_eq!(result, Err(Denied::Timeout));
    } else {
        assert_eq!(deadline.check(now), Ok(()));
        let until = result.unwrap();
        assert!(now < until && until <= end);
        if attempt >= end - now {
            assert_eq!(until, end);
        } else {
            assert_eq!(until - now, attempt);
        }
    }
}
