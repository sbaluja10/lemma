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

// Every ID and dynamic port is reachable, with exactly four preimages.
#[kani::proof]
fn independent_id_and_port() {
    let draw: u32 = kani::any();
    let (id, port) = validation::id_and_port(draw);
    assert_eq!(id, draw as u16);
    assert!(port >= 49152);
    assert_eq!(u32::from(port - 49152), draw >> 18);
}

#[kani::proof]
#[kani::unwind(6)]
fn one_label_udp_action() {
    use validation::UdpAction;
    let label: [u8; 1] = kani::any();
    let name = Name::from_labels([&label[..]]).unwrap();
    let packet: [u8; 20] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= packet.len());
    let id: u16 = kani::any();
    let qtype: u16 = kani::any();
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    let fold = |b: u8| if b'A' <= b && b <= b'Z' { b + 32 } else { b };
    let matched = length >= 19
        && word(0) == id
        && word(2) & 0xf910 == 0x8000
        && word(4) == 1
        && packet[12] == 1
        && fold(packet[13]) == fold(label[0])
        && packet[14] == 0
        && word(15) == qtype
        && word(17) == 1;
    let action = validation::udp_action(&packet[..length], id, &name, qtype);
    assert_eq!(matches!(action, UdpAction::Ignore), !matched);
    assert_eq!(
        matches!(action, UdpAction::RetryTcp),
        matched && packet[2] & 2 != 0
    );
}
