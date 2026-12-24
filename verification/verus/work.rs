//! Verify the exact driver and counter compiled by Cargo.
#![feature(proc_macro_hygiene)]
#![allow(dead_code)]
#[path = "../../src/limits/types.rs"]
mod types;
use types::Denied;
#[path = "../../src/limits/work.rs"]
mod work;
fn main() {}

use vstd::prelude::*;
use work::{Driver, StepPermit, WorkBudget};
verus! {
    // A scheduler that always asks for another step, even at the last unit.
    struct Endless {
        transitions: Ghost<nat>,
    }

    impl Driver for Endless {
        type Output = ();
        closed spec fn calls(&self) -> nat { self.transitions@ }
        fn expired(&self) -> bool { false }
        fn advance(&mut self, _permit: StepPermit) -> Option<()> {
            self.transitions = Ghost(self.transitions@ + 1);
            None
        }
    }

    fn exercise(units: u16) {
        let mut driver = Endless { transitions: Ghost(0nat) };
        let mut budget = WorkBudget::new(units);
        let _ = budget.run(&mut driver);
        assert(driver.transitions@ <= units);
    }
}
