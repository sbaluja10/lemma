use crate::{BaseRcode, Flags, Opcode};

/// Generate fields independently of the codec, including every four-bit code.
pub fn any_flags() -> Flags {
    Flags {
        is_response: kani::any(),
        opcode: Opcode::new(kani::any::<u8>() % 16).unwrap(),
        authoritative: kani::any(),
        truncated: kani::any(),
        recursion_desired: kani::any(),
        recursion_available: kani::any(),
        reserved: kani::any(),
        authentic_data: kani::any(),
        checking_disabled: kani::any(),
        response_code: BaseRcode::new(kani::any::<u8>() % 16).unwrap(),
    }
}
