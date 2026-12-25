//! Check the writer against explicit wire layouts, without using the decoder.
include!("../src/lib.rs");

#[kani::proof]
#[kani::unwind(2)]
fn owner_compression_is_byte_exact() {
    let first: [u8; 1] = kani::any();
    let second: [u8; 1] = kani::any();
    let host = Name::from_labels([first.as_slice()]).unwrap();
    let owner = Name::from_labels([second.as_slice()]).unwrap();
    let host_wire = [1, first[0], 0];
    let owner_wire = [1, second[0], 0];
    let q = Question {
        name: NameRef::from(&host).with_checked_wire(&host_wire),
        qtype: 1,
        qclass: 1,
    };
    let address: [u8; 4] = kani::any();
    let answer = Record {
        owner: NameRef::from(&owner).with_checked_wire(&owner_wire),
        class: 1,
        ttl: 60,
        data: Rdata::A(&address),
    };
    let mut packet = [0u8; 36];
    let size = write_message(&mut packet, Header::default(), &[q], &[answer], &[], &[]).unwrap();
    assert_eq!(packet[12], 1);
    assert_eq!(packet[13], first[0]);
    assert_eq!(packet[14], 0);
    if first[0] == second[0] {
        assert_eq!(size, 35);
        assert_eq!(packet[19], 192);
        assert_eq!(packet[20], 12);
    } else {
        assert_eq!(size, 36);
        assert_eq!(packet[19], 1);
        assert_eq!(packet[20], second[0]);
        assert_eq!(packet[21], 0);
    }
    assert_eq!(packet[size - 6], 0);
    assert_eq!(packet[size - 5], 4);
    let i: usize = kani::any();
    kani::assume(i < 4);
    assert_eq!(packet[size - 4 + i], address[i]);
}

// Different payloads identify the section order independently of the parser.
#[kani::proof]
#[kani::unwind(2)]
fn section_counts_and_opaque_bytes() {
    let mut header = Header::default();
    header.questions = kani::any();
    header.answers = kani::any();
    header.authorities = kani::any();
    header.additionals = kani::any();
    header.flags.reserved = true;
    let bytes: [u8; 3] = kani::any();
    let ttl: u32 = kani::any();
    let rr = Record {
        owner: (&Name::ROOT).into(),
        class: 1,
        ttl,
        data: Rdata::Unknown {
            kind: 65280,
            bytes: &bytes,
        },
    };
    let ns = Record {
        data: Rdata::Ns((&Name::ROOT).into()),
        ..rr
    };
    let glue = Record {
        data: Rdata::A(&[192, 0, 2, 1]),
        ..rr
    };
    let mut output = [0xff; 53];
    let written = write_message(&mut output, header, &[], &[rr], &[ns], &[glue]).unwrap();
    assert_eq!(written, 53);
    assert_eq!(output[3] & 0x40, 0);
    let i: usize = kani::any();
    kani::assume(i < 8);
    assert_eq!(output[4 + i], [0, 0, 0, 1, 0, 1, 0, 1][i]);
    assert_eq!(output[13], 255);
    assert_eq!(output[14], 0);
    assert_eq!(output[21], 0);
    assert_eq!(output[22], 3);
    if i < 4 {
        assert_eq!(output[17 + i], ttl.to_be_bytes()[i]);
    }
    if i < 3 {
        assert_eq!(output[23 + i], bytes[i]);
    }
    assert_eq!(output[28], 2);
    assert_eq!(output[36], 1);
    assert_eq!(output[37], 0);
    assert_eq!(output[40], 1);
    assert_eq!(output[48], 4);
    if i < 4 {
        assert_eq!(output[49 + i], [192, 0, 2, 1][i]);
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn short_output_never_succeeds() {
    let addr: [u8; 16] = kani::any();
    let rr = Record {
        owner: (&Name::ROOT).into(),
        class: 1,
        ttl: 0,
        data: Rdata::Aaaa(&addr),
    };
    let mut output = [0xa5; 40];
    let capacity: usize = kani::any();
    kani::assume(capacity <= 40);
    let result = write_message(
        &mut output[..capacity],
        Header::default(),
        &[],
        &[rr],
        &[],
        &[],
    );
    if capacity < 39 {
        assert_eq!(result, Err(MessageError::BufferTooShort));
    } else {
        assert_eq!(result, Ok(39));
        assert_eq!(output[14], 28);
        assert_eq!(output[22], 16);
        let i: usize = kani::any();
        kani::assume(i < 16);
        assert_eq!(output[23 + i], addr[i]);
    }
    assert_eq!(output[39], 0xa5);
}
