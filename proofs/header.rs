//! Run with `kani proofs/header.rs` from the repository root.

include!("../src/lib.rs");
mod support;

#[kani::proof]
fn rejects_short_headers() {
    let bytes: [u8; 11] = kani::any();
    let len: usize = kani::any();
    kani::assume(len < 12);
    assert_eq!(
        parse_header(&bytes[..len]),
        Err(HeaderError::HeaderTooShort {
            expected: 12,
            actual: len
        })
    );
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
    assert_eq!(header.flags.to_bits(), word(b[2], b[3]));
    assert_eq!(header.questions, word(b[4], b[5]));
    assert_eq!(header.answers, word(b[6], b[7]));
    assert_eq!(header.authorities, word(b[8], b[9]));
    assert_eq!(header.additionals, word(b[10], b[11]));
    assert_eq!(header.to_bytes(), b);
}

#[kani::proof]
fn ignores_bytes_after_the_header() {
    // Bound the message by the two-octet DNS over TCP length field.
    let bytes: [u8; 65535] = kani::any();
    let len: u16 = kani::any();
    kani::assume(len >= 12);
    let header = parse_header(&bytes[..usize::from(len)]).unwrap();
    assert_eq!(header, parse_header(&bytes[..12]).unwrap());
}

fn any_header() -> Header {
    Header {
        id: kani::any(),
        flags: support::any_flags(),
        questions: kani::any(),
        answers: kani::any(),
        authorities: kani::any(),
        additionals: kani::any(),
    }
}

#[kani::proof]
fn serializes_exactly_twelve_bytes() {
    let header = any_header();
    let bytes: [u8; 12] = header.to_bytes();
    assert_eq!(parse_header(&bytes), Ok(header));
}

#[kani::proof]
fn outgoing_clears_only_z() {
    let header = any_header();
    let mut expected = header.to_bytes();
    // Z is the second most significant bit in the fourth octet.
    expected[3] &= 0xbf;
    assert_eq!(header.to_outgoing_bytes(), expected);
}

#[kani::proof]
fn creates_standard_iterative_query() {
    let id = kani::any();
    let q = Header::query(id);
    assert_eq!(q.id, id);
    assert_eq!(q.flags.to_bits(), 0);
    assert_eq!(q.questions, 1);
    assert_eq!((q.answers, q.authorities, q.additionals), (0, 0, 0));
}

#[kani::proof]
fn reply_echoes_query_fields() {
    let mut query = any_header();
    query.flags.is_response = false;
    let reply = Header::response_to(&query);
    assert_eq!(reply.id, query.id);
    assert_eq!(reply.questions, query.questions);
    // Set QR and copy only OPCODE, RD and CD.
    assert_eq!(
        reply.flags.to_bits(),
        0x8000 | (query.flags.to_bits() & 0x7910)
    );
    assert_eq!(
        (reply.answers, reply.authorities, reply.additionals),
        (0, 0, 0)
    );
}
