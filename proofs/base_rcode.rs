//! Run from the repository root with `kani proofs/base_rcode.rs`.

#[path = "../src/base_rcode.rs"]
mod base_rcode;

use base_rcode::BaseRcode;

#[kani::proof]
fn base_rcode_constructor() {
    let input: u8 = kani::any();

    match BaseRcode::new(input) {
        Ok(rcode) => {
            let value = rcode.value();
            assert!(value < 16, "HDR-P07: result fits in four bits");
            assert!(value == input, "HDR-P08: preserve the input");
            assert!(input < 16, "HDR-P09: reject out-of-range inputs");
        }
        Err(error) => {
            assert!(input >= 16, "HDR-P08: accept every four-bit input");
            assert!(error.0 == input, "report the rejected byte");
        }
    }
}
