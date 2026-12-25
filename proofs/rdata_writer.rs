//! RFC 1035 §§3.3.9, 3.3.13 and 4.1.3. Compare encoded bytes directly.
include!("../src/lib.rs");

#[allow(dead_code)]
mod output {
    include!("../src/writer.rs");
    use crate::{Name, Rdata, Soa};

    // A literal owner at 12 is also the compression target for the RDATA.
    fn encode(label: u8, data: Rdata<'_>, kind: u8, length: u8) -> [u8; 49] {
        let name = Name::from_labels([[label].as_slice()]).unwrap();
        let wire = [1, label, 0];
        let rr = Record {
            owner: NameRef::from(&name).with_checked_wire(&wire),
            class: 1,
            ttl: 0,
            data,
        };
        let mut packet = [0xa5; 49];
        let mut writer = Writer {
            bytes: &mut packet,
            pos: 12,
            first_end: 0,
        };
        writer.record(&rr).unwrap();
        let end = writer.pos;
        assert_eq!(end, 25 + usize::from(length));
        assert_eq!(packet[end], 0xa5);
        assert_eq!(packet[12], 1);
        assert_eq!(packet[13], label);
        assert_eq!(packet[14], 0);
        assert_eq!(packet[15], 0);
        assert_eq!(packet[16], kind);
        assert_eq!(packet[23], 0);
        assert_eq!(packet[24], length);
        packet
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn mx_wire_order() {
        let label: u8 = kani::any();
        let name = Name::from_labels([[label].as_slice()]).unwrap();
        let wire = [1, label, 0];
        let preference: u16 = kani::any();
        let data = Rdata::Mx {
            preference,
            exchange: NameRef::from(&name).with_checked_wire(&wire),
        };
        let packet = encode(label, data, 15, 4);
        assert_eq!(packet[25], (preference >> 8) as u8);
        assert_eq!(packet[26], preference as u8);
        assert_eq!(packet[27], 192);
        assert_eq!(packet[28], 12);
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn soa_wire_order() {
        let label: u8 = kani::any();
        let name = Name::from_labels([[label].as_slice()]).unwrap();
        let wire = [1, label, 0];
        let fields: [u32; 5] = kani::any();
        let data = Rdata::Soa(Soa {
            mname: NameRef::from(&name).with_checked_wire(&wire),
            rname: NameRef::from(&Name::ROOT).with_checked_wire(&[0]),
            serial: fields[0],
            refresh: fields[1],
            retry: fields[2],
            expire: fields[3],
            minimum: fields[4],
        });
        let packet = encode(label, data, 6, 23);
        assert_eq!(packet[25], 192);
        assert_eq!(packet[26], 12);
        assert_eq!(packet[27], 0);
        let i: usize = kani::any();
        kani::assume(i < 20);
        assert_eq!(packet[28 + i], fields[i / 4].to_be_bytes()[i % 4]);
    }
}
