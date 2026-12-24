//! Cross-section fixtures outside the bounded Kani harnesses.
use lemma::{
    parse_message, write_message, Header, MessageError, Name, NameError, Question, Rdata, Record,
    Soa,
};

#[test]
fn mixed_sections_round_trip_and_every_truncation() {
    let host = Name::from_ascii("www.example.org").unwrap();
    let zone = Name::from_ascii("example.org").unwrap();
    let mail = Name::from_ascii("mail.example.org").unwrap();
    let mixed = Name::from_ascii("WWW.Example.org").unwrap();
    let q = Question {
        name: (&host).into(),
        qtype: 1,
        qclass: 1,
    };
    let owner = (&zone).into();
    let exchange = (&mail).into();
    let rr = |data| Record {
        owner,
        class: 1,
        ttl: 600,
        data,
    };
    let answers = [
        Record {
            owner: q.name,
            ..rr(Rdata::Cname((&mixed).into()))
        },
        Record {
            owner: (&mixed).into(),
            ..rr(Rdata::A(&[192, 0, 2, 1]))
        },
        rr(Rdata::Mx {
            preference: 10,
            exchange,
        }),
        rr(Rdata::Txt(b"\x00\x03a\0b")),
        rr(Rdata::Unknown {
            kind: 65280,
            bytes: &[192, 12, 0, 255],
        }),
    ];
    let authorities = [
        rr(Rdata::Ns(exchange)),
        rr(Rdata::Soa(Soa {
            mname: exchange,
            rname: owner,
            serial: 9,
            refresh: 8,
            retry: 7,
            expire: 6,
            minimum: 5,
        })),
    ];
    let additionals = [Record {
        owner: exchange,
        ..rr(Rdata::Aaaa(&[1; 16]))
    }];
    let mut buf = [0; 512];
    let header = Header::response_to(&Header::query(42));
    let len = write_message(&mut buf, header, &[q], &answers, &authorities, &additionals).unwrap();
    for n in 0..len {
        assert!(parse_message(&buf[..n]).is_err());
        let mut short = [0; 512];
        assert_eq!(
            write_message(
                &mut short[..n],
                header,
                &[q],
                &answers,
                &authorities,
                &additionals
            ),
            Err(MessageError::BufferTooShort)
        );
    }
    let msg = parse_message(&buf[..len]).unwrap();
    assert_eq!(&buf[4..12], &[0, 1, 0, 5, 0, 2, 0, 1]);
    assert_eq!(&buf[33..35], &[192, 12]);
    let decoded: Vec<_> = msg.answers().collect();
    let Rdata::Cname(target) = decoded[0].data else {
        panic!()
    };
    assert!(target.labels().eq(mixed.labels()));
    assert!(matches!(
        decoded[4].data,
        Rdata::Unknown {
            kind: 65280,
            bytes: [192, 12, 0, 255]
        }
    ));
    let mut copy = [0; 512];
    let size = write_message(
        &mut copy,
        msg.header(),
        &msg.questions().collect::<Vec<_>>(),
        &decoded,
        &msg.authorities().collect::<Vec<_>>(),
        &msg.additionals().collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(&copy[..size], &buf[..len]);
}

#[test]
fn rejects_non_boundary_pointer_and_rdata_overrun() {
    // The zero octet inside the first label looks like a root but is not one.
    let mut wire = *b"\0\0\x80\0\0\x01\0\x01\0\0\0\0\x01\0\0\0\x05\0\x01\xc0\x0d\0\x05\0\x01\0\0\0\0\0\x02\xc0\x0c";
    assert!(matches!(
        parse_message(&wire),
        Err(MessageError::Name(NameError::InvalidPointer))
    ));
    wire[20] = 12;
    assert!(parse_message(&wire).is_ok());
    wire[30] = 1;
    assert!(matches!(
        parse_message(&wire),
        Err(MessageError::Name(NameError::Truncated))
    ));
}

#[test]
fn nested_pointer_to_an_earlier_rdata_name() {
    // example.org. CNAME www.example.org. followed by its address.
    let mut packet = Header {
        questions: 1,
        answers: 2,
        ..Header::default()
    }
    .to_bytes()
    .to_vec();
    packet.extend_from_slice(b"\x07example\x03org\0\0\x01\0\x01");
    packet.extend_from_slice(b"\xc0\x0c\0\x05\0\x01\0\0\0\x3c\0\x06");
    let target = packet.len() as u8;
    packet.extend_from_slice(b"\x03www\xc0\x0c");
    packet.extend_from_slice(&[192, target]);
    packet.extend_from_slice(b"\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01");
    let msg = parse_message(&packet).unwrap();
    let rr = msg.answers().nth(1).unwrap();
    assert!(rr.owner.labels().eq([&b"www"[..], b"example", b"org"]));
    assert!(matches!(rr.data, Rdata::A([192, 0, 2, 1])));
    packet.push(0);
    assert!(matches!(
        parse_message(&packet),
        Err(MessageError::TrailingBytes)
    ));
    packet[6..8].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(parse_message(&packet).is_err());
}

#[test]
fn additional_address_can_point_to_literal_srv_target() {
    let mut packet = Header {
        questions: 1,
        answers: 1,
        additionals: 1,
        ..Header::default()
    }
    .to_bytes()
    .to_vec();
    packet.extend_from_slice(b"\x04_sip\x04_tcp\x07example\0\0\x21\0\x01");
    packet.extend_from_slice(b"\xc0\x0c\0\x21\0\x01\0\0\0\x3c\0\x14");
    packet.extend_from_slice(b"\0\0\0\0\x13\xc4");
    let target = packet.len() as u8;
    packet.extend_from_slice(b"\x04host\x07example\0");
    packet.extend_from_slice(&[192, target]);
    packet.extend_from_slice(b"\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01");
    let message = parse_message(&packet).unwrap();
    let address = message.additionals().next().unwrap();
    assert!(address.owner.labels().eq([&b"host"[..], b"example"]));
    assert!(matches!(address.data, Rdata::A([192, 0, 2, 1])));
}
