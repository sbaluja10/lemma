//! RFC 2782. Numeric fields, target encoding and retention.
include!("../src/lib.rs");
#[allow(dead_code)]
#[path = "../src/answer.rs"]
mod answer;

#[allow(dead_code)]
mod input {
    include!("../src/message.rs");

    #[kani::proof]
    #[kani::unwind(3)]
    fn reject_compressed_suffix() {
        let label: u8 = kani::any();
        let hi: u8 = kani::any();
        let lo: u8 = kani::any();
        let packet = [0, 1, label, hi | 0xc0, lo];
        let mut cursor = Cursor {
            packet: &packet,
            pos: 1,
        };
        assert!(cursor.literal_name(&mut None).is_err());
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn srv_wire_fields() {
        let [a, b, c, d, e, f, x, y, z]: [u8; 9] = kani::any();
        let [hi, lo]: [u8; 2] = kani::any();
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 33, 0, 1, 0, 0, 0, 0, hi, lo, a, b, c, d, e,
            f, x, y, z,
        ];
        let mut reader = Cursor {
            packet: &packet,
            pos: 12,
        };
        let result = reader.record(&mut Some(&mut [0u64; 256]));
        let valid = hi == 0 && ((lo == 7 && x == 0) || (lo == 9 && x == 1 && z == 0));
        assert_eq!(result.is_ok(), valid);
        if let Ok(rr) = result {
            assert_eq!(reader.pos, 23 + usize::from(lo));
            assert_eq!(rr.class, 1);
            let Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } = rr.data
            else {
                unreachable!()
            };
            let word = |h: u8, l: u8| 256 * u16::from(h) + u16::from(l);
            assert_eq!(priority, word(a, b));
            assert_eq!(weight, word(c, d));
            assert_eq!(port, word(e, f));
            let mut labels = target.labels();
            if x == 1 {
                assert!(matches!(labels.next(), Some([t]) if *t == y));
            }
            assert!(labels.next().is_none());
        }
    }
}

#[kani::proof]
#[kani::unwind(2)]
fn retained_srv() {
    let [p, w, n]: [u16; 3] = kani::any();
    let byte: u8 = kani::any();
    let name = Name::from_labels([&[byte][..]]).unwrap();
    let wire = [1, byte, 0];
    let data = Rdata::Srv {
        priority: p,
        weight: w,
        port: n,
        target: NameRef::from(&name).with_checked_wire(&wire),
    };
    assert_eq!(data.kind(), 33);
    let answer::Value::Srv {
        priority,
        weight,
        port,
        target,
    } = data.retained()
    else {
        unreachable!()
    };
    assert_eq!((priority, weight, port), (p, w, n));
    assert!(matches!(target.as_wire(), [1,b,0] if *b == byte));
}

// The target is identical to the first literal owner at offset 12.
// Even this exact match must not be encoded as a compression pointer.
#[kani::proof]
#[kani::unwind(2)]
fn literal_srv_output() {
    let label: u8 = kani::any();
    let name = Name::from_labels([&[label][..]]).unwrap();
    let [priority, weight, port]: [u16; 3] = kani::any();
    let wire = [1, label, 0];
    let n = NameRef::from(&name).with_checked_wire(&wire);
    let record = Record {
        owner: n,
        class: 1,
        ttl: 60,
        data: Rdata::Srv {
            priority,
            weight,
            port,
            target: n,
        },
    };
    let mut out = [0xa5; 35];
    let size = write_message(&mut out, Header::default(), &[], &[record], &[], &[]).unwrap();
    assert_eq!(size, 34);
    assert_eq!(out[34], 0xa5);
    assert_eq!((out[15], out[16]), (0, 33));
    assert_eq!((out[23], out[24]), (0, 9));
    assert_eq!(u16::from_be_bytes([out[25], out[26]]), priority);
    assert_eq!(u16::from_be_bytes([out[27], out[28]]), weight);
    assert_eq!(u16::from_be_bytes([out[29], out[30]]), port);
    assert_eq!((out[31], out[32], out[33]), (1, label, 0));
}
