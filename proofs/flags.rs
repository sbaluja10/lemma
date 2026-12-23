//! Run with `kani proofs/flags.rs` from the repository root.

include!("../src/lib.rs");
mod support;

#[kani::proof]
fn preserves_every_wire_word() {
    let bits: u16 = kani::any();
    assert_eq!(Flags::from_bits(bits).to_bits(), bits);
}

#[kani::proof]
fn preserves_every_field_combination() {
    let flags = support::any_flags();
    assert_eq!(Flags::from_bits(flags.to_bits()), flags);
}

// RFC 1035 §4.1.1 numbers bits left to right. Use the two wire octets
// independently so matching mistakes in the encoder and decoder cannot hide.
#[kani::proof]
fn matches_wire_positions() {
    let high: u8 = kani::any();
    let low: u8 = kani::any();
    let flags = Flags::from_bits(u16::from_be_bytes([high, low]));
    assert_eq!(flags.is_response, high >= 128);
    assert_eq!(flags.opcode.value(), (high / 8) % 16);
    assert_eq!(flags.authoritative, (high / 4) % 2 == 1);
    assert_eq!(flags.truncated, (high / 2) % 2 == 1);
    assert_eq!(flags.recursion_desired, high % 2 == 1);
    assert_eq!(flags.recursion_available, low >= 128);
    assert_eq!(flags.reserved, (low / 64) % 2 == 1);
    assert_eq!(flags.authentic_data, (low / 32) % 2 == 1);
    assert_eq!(flags.checking_disabled, (low / 16) % 2 == 1);
    assert_eq!(flags.response_code.value(), low % 16);
}

#[kani::proof]
fn reports_z_only_on_responses() {
    let bits: u16 = kani::any();
    let expected = if bits & 0x8040 == 0x8040 {
        Some(HeaderDiagnostic::ReservedBitInResponse)
    } else {
        None
    };
    assert_eq!(Flags::from_bits(bits).diagnostic(), expected);
}
