#[allow(dead_code)]
#[path = "../src/egress.rs"]
mod engine;
use engine::interval;
#[kani::proof]
fn egress_prefix_membership() {
    let width = if kani::any::<bool>() { 32u8 } else { 128 };
    let prefix: u8 = kani::any();
    let base: u128 = kani::any();
    let candidate: u128 = kani::any();
    kani::assume(prefix <= width);
    kani::assume(width == 128 || (base | candidate) <= u32::MAX as u128);
    let (low, high) = interval(base, prefix, width);
    assert!(low <= base && base <= high);
    let matches = (base ^ candidate).leading_zeros() >= u32::from(128 - width + prefix);
    assert_eq!(low <= candidate && candidate <= high, matches);
}
