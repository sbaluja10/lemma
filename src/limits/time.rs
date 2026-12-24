use super::Denied;
use std::time::{Duration, Instant};

/// Monotonic time source for resolution and transport deadlines.
pub trait Clock {
    type Tick: Copy + Ord;

    fn now(&self) -> Self::Tick;
    fn checked_add(at: Self::Tick, by: Duration) -> Option<Self::Tick>;
    /// Time until `end`, or zero at and after expiry.
    fn remaining(end: Self::Tick, now: Self::Tick) -> Duration;
}

pub struct SystemClock;

impl Clock for SystemClock {
    type Tick = Instant;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn checked_add(at: Instant, by: Duration) -> Option<Instant> {
        at.checked_add(by)
    }

    fn remaining(end: Instant, now: Instant) -> Duration {
        end.saturating_duration_since(now)
    }
}

#[derive(Debug)]
pub(crate) struct Deadline<T> {
    end: T,
    attempt: Duration,
}

impl<T: Copy + Ord> Deadline<T> {
    pub(crate) fn new<C: Clock<Tick = T>>(
        clock: &C,
        timeout: Duration,
        attempt: Duration,
    ) -> Result<Self, Denied> {
        if attempt.is_zero() {
            return Err(Denied::Invalid);
        }
        let end = C::checked_add(clock.now(), timeout).ok_or(Denied::Invalid)?;
        Ok(Self { end, attempt })
    }

    pub(crate) fn end(&self) -> T {
        self.end
    }

    pub(crate) fn check(&self, now: T) -> Result<(), Denied> {
        if now >= self.end {
            Err(Denied::Timeout)
        } else {
            Ok(())
        }
    }

    pub(crate) fn begin<C: Clock<Tick = T>>(&self, clock: &C) -> Result<T, Denied> {
        let now = clock.now();
        self.check(now)?;
        let window = self.attempt.min(C::remaining(self.end, now));
        C::checked_add(now, window).ok_or(Denied::Invalid)
    }
}

/// Deterministic clock for traces expressed in whole milliseconds.
#[cfg(any(test, kani))]
pub(crate) struct TestClock(std::cell::Cell<u64>);

#[cfg(any(test, kani))]
impl TestClock {
    pub(crate) fn new(start: u64) -> Self {
        Self(std::cell::Cell::new(start))
    }

    pub(crate) fn set(&self, now: u64) {
        assert!(now >= self.0.get());
        self.0.set(now);
    }
}

#[cfg(any(test, kani))]
impl Clock for TestClock {
    type Tick = u64;

    fn now(&self) -> u64 {
        self.0.get()
    }

    fn checked_add(at: u64, by: Duration) -> Option<u64> {
        let millis = <u64 as std::convert::TryFrom<u128>>::try_from(by.as_millis()).ok()?;
        if Duration::from_millis(millis) != by {
            return None;
        }
        at.checked_add(millis)
    }

    fn remaining(end: u64, now: u64) -> Duration {
        Duration::from_millis(end.saturating_sub(now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_preserve_the_original_end() {
        let clock = TestClock::new(10);
        let deadline =
            Deadline::new(&clock, Duration::from_millis(5), Duration::from_millis(3)).unwrap();
        assert_eq!(deadline.begin(&clock), Ok(13));
        clock.set(13);
        assert_eq!(deadline.begin(&clock), Ok(15));
        assert_eq!(deadline.end(), 15);
        clock.set(15);
        assert_eq!(deadline.begin(&clock), Err(Denied::Timeout));
        clock.set(16);
        assert_eq!(
            TestClock::remaining(deadline.end(), clock.now()),
            Duration::ZERO
        );
    }

    #[test]
    fn clamp_before_addition_at_last_tick() {
        let clock = TestClock::new(u64::MAX - 1);
        let tick = Duration::from_millis(1);
        let deadline = Deadline::new(&clock, tick, Duration::MAX).unwrap();
        assert_eq!(deadline.begin(&clock), Ok(u64::MAX));
        assert!(matches!(
            Deadline::new(&clock, tick * 2, tick),
            Err(Denied::Invalid)
        ));
        assert!(matches!(
            Deadline::new(&clock, tick, Duration::ZERO),
            Err(Denied::Invalid)
        ));
        let expired = Deadline::new(&clock, Duration::ZERO, tick).unwrap();
        assert_eq!(expired.check(clock.now()), Err(Denied::Timeout));
    }
}
