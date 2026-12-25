//! Outbound query encoding and matching the echoed question.
include!("support/transport.rs");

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
    let action = validation::udp_action(&packet[..length], 512, id, &name, qtype);
    assert_eq!(matches!(action, UdpAction::Ignore), !matched);
    assert_eq!(
        matches!(action, UdpAction::RetryTcp),
        matched && packet[2] & 2 != 0
    );
}

#[kani::proof]
#[kani::unwind(2)]
fn upstream_wire_query() {
    let wire: [u8; 255] = kani::any();
    let n: usize = kani::any();
    kani::assume(n > 0 && n <= 255);
    let id: u16 = kani::any();
    let ty: u16 = kani::any();
    let opt: bool = kani::any();
    let mut storage = [0xa5; validation::FRAME_LEN];
    let frame = validation::query_frame(&mut storage, id, &wire[..n], ty, opt);
    let size = 16 + n + if opt { 11 } else { 0 };
    assert_eq!(frame.len(), size + 2);
    assert_eq!(usize::from(frame[0]) * 256 + usize::from(frame[1]), size);
    let [a, b] = id.to_be_bytes();
    let [x, y] = ty.to_be_bytes();
    let i: usize = kani::any();
    kani::assume(i < size);
    let expected = if i < 12 {
        [a, b, 0, 0, 0, 1, 0, 0, 0, 0, 0, u8::from(opt)][i]
    } else if i < 12 + n {
        wire[i - 12]
    } else if i < 16 + n {
        [x, y, 0, 1][i - 12 - n]
    } else {
        assert!(opt);
        [0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0][i - 16 - n]
    };
    assert_eq!(frame[2 + i], expected);
    if size + 2 < storage.len() {
        assert_eq!(storage[2 + size], 0xa5);
    }
}

// Every candidate question fits in the first 271 bytes, even at the
// maximum expanded name length. Vary the whole prefix and all truncations.
#[kani::proof]
#[kani::unwind(3)]
fn arbitrary_question_fields() {
    let n = usize::from(kani::any::<u8>());
    kani::assume(n > 0);
    let packet: [u8; 271] = kani::any();
    let length = usize::from(kani::any::<u16>());
    kani::assume(length <= packet.len());
    let id: u16 = kani::any();
    let ty: u16 = kani::any();
    let result = validation::question_fields(&packet[..length], id, n, ty);
    let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
    assert_eq!(
        result.is_some(),
        length >= 16 + n
            && word(0) == id
            && word(2) & 0xf910 == 0x8000
            && word(4) == 1
            && word(12 + n) == ty
            && word(14 + n) == 1
    );
    if let Some((header, wire)) = result {
        assert_eq!(header.flags.truncated, packet[2] & 2 != 0);
        assert_eq!(wire.len(), n);
        let i: usize = kani::any();
        kani::assume(i < n);
        assert_eq!(wire[i], packet[12 + i]);
    }
}

// Vary both the incoming and expected octets for a maximum DNS label.
// Use a length byte and root separately from the binary payload.
#[kani::proof]
#[kani::unwind(67)]
fn response_label_case() {
    let original: [u8; 63] = kani::any();
    let received: [u8; 63] = kani::any();
    let n = 63;
    let expected = Name::from_labels([&original[..n]]).unwrap();
    let mut reply = [0u8; 81];
    reply[2] = 0x80;
    reply[5] = 1;
    reply[12] = n as u8;
    reply[13..13 + n].copy_from_slice(&received[..n]);
    reply[15 + n] = 1;
    reply[17 + n] = 1;
    let actual = validation::matches_question(&reply[..18 + n], 0, &expected, 1);
    let fold = |v: u8| if v >= 65 && v <= 90 { v + 32 } else { v };
    let mut same = true;
    for i in 0..63 {
        same &= fold(original[i]) == fold(received[i]);
    }
    assert_eq!(actual.is_some(), same);
}
