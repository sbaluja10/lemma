//! WRK counter obligations. The driver owns placement of checks and borrows.
#![allow(dead_code)]

#[path = "../src/limits/types.rs"]
mod types;
use types::Denied;

mod work {
    include!("../src/limits/work.rs");

    #[kani::proof]
    fn budget_is_monotone() {
        let before: u16 = kani::any();
        let mut budget = WorkBudget::new(before);
        assert_eq!(budget.step().is_ok(), before != 0);
        assert_eq!(budget.remaining, before.saturating_sub(1));
    }

    #[kani::proof]
    fn initial_allowance() {
        let units = kani::any();
        assert_eq!(WorkBudget::new(units).remaining, units);
    }

    #[kani::proof]
    fn step_preserves_accounting() {
        let initial: u16 = kani::any();
        let remaining: u16 = kani::any();
        kani::assume(remaining <= initial);
        // Widen the proof counts so even an incorrect extra debit cannot wrap them.
        let mut started = u32::from(initial) - u32::from(remaining);
        let mut budget = WorkBudget { remaining };
        let result = budget.step();
        if remaining == 0 {
            assert!(matches!(result, Err(Denied::Work)));
            assert_eq!(budget.remaining, 0);
        } else {
            assert!(result.is_ok());
            assert!(budget.remaining < remaining);
            started += 1;
        }
        assert_eq!(u32::from(budget.remaining) + started, u32::from(initial));
        assert!(started <= u32::from(initial));
    }

    #[kani::proof]
    fn child_can_spend_last_unit_before_parent_resumes() {
        let mut parent = WorkBudget::new(2);
        assert!(parent.step().is_ok());
        let child = &mut parent;
        assert!(child.step().is_ok());
        assert!(matches!(parent.step(), Err(Denied::Work)));
        assert!(matches!(parent.step(), Err(Denied::Work)));
        assert_eq!(parent.remaining, 0);
    }
}
