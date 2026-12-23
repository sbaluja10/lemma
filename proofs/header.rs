//! Run with `kani proofs/header.rs` from the repository root.

include!("../src/lib.rs");

#[kani::proof]
fn rejects_short_headers() {
    let bytes: [u8; 11] = kani::any();
    let len: usize = kani::any();
    kani::assume(len < 12);
    assert!(parse_header(&bytes[..len]).is_none());
}

// RFC 1035 §2.3.2, expressed independently of u16::from_be_bytes.
fn word(high: u8, low: u8) -> u16 {
    u16::from(high) * 256 + u16::from(low)
}

#[kani::proof]
fn reads_six_fields_in_network_order() {
    let b: [u8; 12] = kani::any();
    let header = parse_header(&b).unwrap();
    assert_eq!(header.id, word(b[0], b[1]));
    assert_eq!(header.flags, word(b[2], b[3]));
    assert_eq!(header.questions, word(b[4], b[5]));
    assert_eq!(header.answers, word(b[6], b[7]));
    assert_eq!(header.authorities, word(b[8], b[9]));
    assert_eq!(header.additionals, word(b[10], b[11]));
}

#[kani::proof]
fn ignores_bytes_after_the_header() {
    // Bound the message by the two-octet DNS over TCP length field.
    let bytes: [u8; 65535] = kani::any();
    let len: u16 = kani::any();
    kani::assume(len >= 12);
    assert_eq!(
        parse_header(&bytes[..usize::from(len)]),
        parse_header(&bytes[..12])
    );
}
