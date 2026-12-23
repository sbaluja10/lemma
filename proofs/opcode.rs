//! Run from the repository root with `kani proofs/opcode.rs`.

#[path = "../src/opcode.rs"]
mod opcode;

use opcode::Opcode;

#[kani::proof]
fn opcode_constructor() {
    let input: u8 = kani::any();

    match Opcode::new(input) {
        Ok(opcode) => {
            let value = opcode.value();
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
