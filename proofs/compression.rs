//! Exercise private cursor operations without widening the library API.
include!("../src/lib.rs");

#[allow(dead_code)]
mod cursor {
    include!("../src/message.rs");

    #[kani::proof]
    #[kani::unwind(4)]
    fn pointer_after_literal_target() {
        let byte: u8 = kani::any();
        let target: u16 = kani::any();
        kani::assume(target < 16384);
        let [hi, lo] = (0xc000 | target).to_be_bytes();
        // Root-owned DNAME with a one-octet target label. The next
        // owner can refer to the first owner or either target token.
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 39, 0, 1, 0, 0, 0, 0, 0, 3, 1, byte, 0, hi,
            lo,
        ];
        let mut marks = Some(&mut [0u64; 256]);
        let mut cursor = Cursor {
            packet: &packet,
            pos: 12,
        };
        cursor.record(&mut marks).unwrap();
        assert_eq!(cursor.pos, 26);
        let owner = cursor.name(&mut marks);
        assert_eq!(owner.is_ok(), matches!(target, 12 | 23 | 25));
        if let Ok(owner) = owner {
            let mut labels = owner.labels();
            if target == 23 {
                assert!(matches!(labels.next(), Some([v]) if *v == byte));
            }
            assert!(labels.next().is_none());
            assert_eq!(cursor.pos, 28);
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn only_previous_boundaries() {
        // A one-byte label starts at 12. Its payload at 13 is never a target.
        let byte: u8 = kani::any();
        let target: u16 = kani::any();
        kani::assume(target < 16384);
        let [hi, lo] = (0xc000 | target).to_be_bytes();
        let packet = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, byte, 0, hi, lo];
        let mut marks = Some(&mut [0u64; 256]);
        let mut cursor = Cursor {
            packet: &packet,
            pos: 12,
        };
        cursor.name(&mut marks).unwrap();
        assert_eq!(cursor.pos, 15);
        let result = cursor.name(&mut marks);
        match target {
            12 | 14 => {
                let name = result.unwrap();
                assert_eq!(cursor.pos, 17);
                let mut labels = name.labels();
                if target == 12 {
                    let label = labels.next().unwrap();
                    assert_eq!(label.len(), 1);
                    assert_eq!(label[0], byte);
                }
                assert!(labels.next().is_none());
            }
            _ => assert!(matches!(
                result,
                Err(MessageError::Name(NameError::InvalidPointer))
            )),
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn cname_respects_encoded_length() {
        // The final byte belongs to a following field when RDLENGTH = 2.
        let [hi, lo]: [u8; 2] = kani::any();
        let next: u8 = kani::any();
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 0, 0, 0, hi, lo, 192, 12, next,
        ];
        let mut cursor = Cursor {
            packet: &packet,
            pos: 12,
        };
        let mut marks = Some(&mut [0u64; 256]);
        let result = cursor.record(&mut marks);
        assert_eq!(result.is_ok(), hi == 0 && lo == 2);
        if let Ok(rr) = result {
            assert_eq!(cursor.pos, 25);
            let Rdata::Cname(name) = rr.data else {
                panic!()
            };
            assert!(name.labels().next().is_none());
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn literal_dname_record() {
        // Type 39 is no longer opaque. Keep the same 0–4 octet domain,
        // including a following field outside the declared length.
        let [a, b, c, d]: [u8; 4] = kani::any();
        let class: u16 = kani::any();
        let [x, y] = class.to_be_bytes();
        let len: u8 = kani::any();
        kani::assume(len <= 4);
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 39, x, y, 0, 0, 0, 0, 0, len, a, b, c, d,
        ];
        let mut cursor = Cursor {
            packet: &packet,
            pos: 12,
        };
        let mut marks = Some(&mut [0u64; 256]);
        let result = cursor.record(&mut marks);
        let valid = (len == 1 && a == 0)
            || (len == 3 && a == 1 && c == 0)
            || (len == 4 && a == 2 && d == 0);
        assert_eq!(result.is_ok(), valid);
        if let Ok(rr) = result {
            assert_eq!(cursor.pos, 23 + usize::from(len));
            assert_eq!(rr.class, class);
            let Rdata::Dname(name) = rr.data else {
                unreachable!()
            };
            let mut labels = name.labels();
            if a != 0 {
                let label = labels.next().unwrap();
                assert_eq!(label.len(), usize::from(a));
                assert_eq!(label[0], b);
                if a == 2 {
                    assert_eq!(label[1], c);
                }
            }
            assert!(labels.next().is_none());
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn opaque_record_is_not_interpreted_as_a_name() {
        let [a, b, c, d]: [u8; 4] = kani::any();
        let kind: u16 = kani::any();
        kani::assume(kind >= 29 && kind != 39);
        let [hi, lo] = kind.to_be_bytes();
        let class: u16 = kani::any();
        kani::assume(kind != 33 || class != 1);
        let [x, y] = class.to_be_bytes();
        let len: u8 = kani::any();
        kani::assume(len <= 4);
        let next: u8 = kani::any();
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hi, lo, x, y, 0, 0, 0, 0, 0, len, a, b, c, d,
        ];
        let mut cursor = Cursor {
            packet: &packet,
            pos: 12,
        };
        let mut marks = Some(&mut [0u64; 256]);
        let rr = cursor.record(&mut marks).unwrap();
        assert_eq!(rr.class, class);
        let Rdata::Unknown {
            kind: decoded,
            bytes,
        } = rr.data
        else {
            panic!()
        };
        assert_eq!(decoded, kind);
        assert_eq!(cursor.pos, 23 + usize::from(len));
        assert_eq!(bytes.len(), usize::from(len));
        let i: usize = kani::any();
        if i < bytes.len() {
            assert_eq!(bytes[i], packet[23 + i]);
        }
    }

    // Begin at the last bit of the first boundary word and cross into the
    // next word. The third name is a pointer to a compressed second name.
    #[kani::proof]
    #[kani::unwind(5)]
    fn nested_replay_matches_validation() {
        let suffix: u8 = kani::any();
        let prefix: u8 = kani::any();
        let mut packet = [0u8; 72];
        packet[63..].copy_from_slice(&[1, suffix, 0, 1, prefix, 192, 63, 192, 66]);
        let mut marks = Some(&mut [0u64; 256]);
        let mut reader = Cursor {
            packet: &packet,
            pos: 63,
        };
        reader.name(&mut marks).unwrap();
        assert_eq!(reader.pos, 66);
        reader.name(&mut marks).unwrap();
        assert_eq!(reader.pos, 70);
        let mut replay = reader;
        let checked = reader.name(&mut marks).unwrap();
        let borrowed = replay.name(&mut None).unwrap();
        assert_eq!(reader.pos, 72);
        assert_eq!(replay.pos, reader.pos);
        for name in [checked, borrowed] {
            let mut labels = name.labels();
            let first = labels.next().unwrap();
            assert_eq!(first.len(), 1);
            assert_eq!(first[0], prefix);
            let second = labels.next().unwrap();
            assert_eq!(second.len(), 1);
            assert_eq!(second[0], suffix);
            assert!(labels.next().is_none());
        }
    }
}
