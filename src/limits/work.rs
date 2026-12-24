use super::Denied;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Only a successful debit can issue this single-use transition permit.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct StepPermit(());

// The callback owns DNS state, never the work counter.
#[cfg(not(verus_keep_ghost))]
pub(crate) trait Driver {
    type Output;
    fn expired(&self) -> bool;
    fn advance(&mut self, permit: StepPermit) -> Option<Self::Output>;
}

#[cfg(verus_keep_ghost)]
verus! {
    pub(crate) trait Driver {
        type Output;
        spec fn calls(&self) -> nat;
        fn expired(&self) -> bool;
        fn advance(&mut self, permit: StepPermit) -> Option<Self::Output>
            ensures final(self).calls() == old(self).calls() + 1;
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct WorkBudget {
    remaining: u16,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl WorkBudget {
    #[cfg(verus_keep_ghost)]
    verus! { pub(crate) closed spec fn balance(&self) -> u16 { self.remaining } }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.balance() == units))]
    pub(crate) fn new(units: u16) -> Self {
        Self { remaining: units }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r.is_ok() == (old(self).balance() > 0),
            r.is_ok() ==> final(self).balance() + 1 == old(self).balance(),
            r.is_err() ==> final(self).balance() == 0,
    ))]
    pub(crate) fn step(&mut self) -> Result<StepPermit, Denied> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Denied::Work)?;
        Ok(StepPermit(()))
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(
        ensures
            final(self).balance() + final(driver).calls() == old(self).balance() + old(driver).calls(),
            final(driver).calls() <= old(driver).calls() + old(self).balance(),
    ))]
    pub(crate) fn run<D: Driver>(&mut self, driver: &mut D) -> Result<D::Output, Denied> {
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant self.balance() + driver.calls() == old(self).balance() + old(driver).calls(),
            decreases self.remaining,
        ))]
        loop {
            if driver.expired() {
                return Err(Denied::Timeout);
            }
            let permit = self.step()?;
            if let Some(result) = driver.advance(permit) {
                return Ok(result);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Repeating {
        calls: u32,
        finish: Option<u32>,
    }
    impl Driver for Repeating {
        type Output = u32;
        fn expired(&self) -> bool {
            false
        }
        fn advance(&mut self, _: StepPermit) -> Option<u32> {
            self.calls += 1;
            (self.finish == Some(self.calls)).then_some(self.calls)
        }
    }

    #[test]
    fn real_loop_stops_at_the_bound_or_returns_the_last_answer() {
        for units in [0, 1, 256, u16::MAX] {
            let mut driver = Repeating {
                calls: 0,
                finish: None,
            };
            let result = WorkBudget::new(units).run(&mut driver);
            assert_eq!(result, Err(Denied::Work));
            assert_eq!(driver.calls, u32::from(units));
            if units > 0 {
                driver.calls = 0;
                driver.finish = Some(u32::from(units));
                assert_eq!(
                    WorkBudget::new(units).run(&mut driver),
                    Ok(u32::from(units))
                );
            }
        }
    }
}
