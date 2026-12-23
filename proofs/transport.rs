//! Run with kani proofs/transport.rs.
include!("../src/lib.rs");

#[path = "../src/transport.rs"]
#[allow(dead_code, unused_imports)]
mod validation;

// Independently state the matching predicate in wire offsets for a root
// question. Vary all header and question bytes, including TC and the RCODE.
#[kani::proof]
#[kani::unwind(4)]
fn root_response_match() {
    let packet: [u8; 17] = kani::any();
    let id: u16 = kani::any();
    let qtype: u16 = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= packet.len());
    let matched = validation::matches_question(&packet[..length], id, &Name::ROOT, qtype);
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    assert_eq!(
        matched.is_some(),
        length == 17
            && word(0) == id
            && word(2) & 0xf910 == 0x8000
            && word(4) == 1
            && packet[12] == 0
            && word(13) == qtype
            && word(15) == 1
    );
    if let Some(header) = matched {
        assert_eq!(header.flags.truncated, packet[2] & 2 != 0);
    }
}
