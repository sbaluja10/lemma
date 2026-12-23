//! Run with kani proofs/message.rs.
include!("../src/lib.rs");

#[kani::proof]
fn field_boundaries() {
    let start: usize = kani::any();
    let length: u16 = kani::any();
    let limit: usize = kani::any();
    let result = message::field_end(start, length, limit);
    if start <= limit && usize::from(length) <= limit - start {
        let end = result.unwrap();
        assert!(end <= limit && end - start == usize::from(length));
    } else {
        assert_eq!(result, Err(MessageError::Truncated));
    }
}

#[kani::proof]
fn count_never_wraps() {
    let n: usize = kani::any();
    match writer::count(n) {
        Ok(value) => assert_eq!(usize::from(value), n),
        Err(MessageError::FieldOverflow) => assert!(n > 65535),
        _ => panic!(),
    }
}

#[kani::proof]
fn query_cardinality() {
    let mut header = Header::default();
    header.questions = kani::any();
    let opcode = kani::any::<u8>() & 15;
    header.flags.opcode = Opcode::new(opcode).unwrap();
    assert_eq!(
        message::check_questions(header).is_err(),
        opcode == 0 && header.questions >= 2
    );
}

#[kani::proof]
#[kani::unwind(2)]
fn root_question_round_trip() {
    let id = kani::any();
    let qtype = kani::any();
    let qclass = kani::any();
    let q = Question {
        name: (&Name::ROOT).into(),
        qtype,
        qclass,
    };
    let mut bytes = [0; 17];
    let length = write_message(&mut bytes, Header::query(id), &[q], &[], &[], &[]).unwrap();
    assert_eq!(length, 17);
    let i: usize = kani::any();
    kani::assume(i >= 4 && i < 13);
    assert_eq!(bytes[i], u8::from(i == 5));
    assert_eq!(u16::from_be_bytes([bytes[13], bytes[14]]), qtype);
    assert_eq!(u16::from_be_bytes([bytes[15], bytes[16]]), qclass);
    let parsed = parse_message(&bytes).unwrap();
    assert_eq!(parsed.header(), Header::query(id));
    let result = parsed.questions().next().unwrap();
    assert_eq!(result.qtype, qtype);
    assert_eq!(result.qclass, qclass);
    assert!(result.name.labels().next().is_none());
}

#[kani::proof]
fn ipv4_and_ipv6_lengths() {
    let packet: [u8; 17] = kani::any();
    let declared: u16 = kani::any();
    let v4 = message::field_end(0, declared, packet.len())
        .and_then(|end| message::address::<4>(&packet[..end]));
    let v6 = message::field_end(0, declared, packet.len())
        .and_then(|end| message::address::<16>(&packet[..end]));
    assert_eq!(v4.is_ok(), declared == 4);
    assert_eq!(v6.is_ok(), declared == 16);
    let i: usize = kani::any();
    if let Ok(ip) = v4 {
        if i < 4 {
            assert_eq!(ip[i], packet[i]);
        }
    }
    if let Ok(ip) = v6 {
        if i < 16 {
            assert_eq!(ip[i], packet[i]);
        }
    }
}
