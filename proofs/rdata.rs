//! RFC 1035 §§3.3.9, 3.3.13 and 4.1.3. Read independent wire fixtures.
include!("../src/lib.rs");

#[allow(dead_code)]
mod input {
    include!("../src/message.rs");

    // Both records have a single-label owner and are followed by one more
    // octet. It must never be consumed to satisfy a malformed RDLENGTH.
    fn record(packet: &[u8], expected: u16) -> Option<Rdata<'_>> {
        let mut reader = Cursor { packet, pos: 12 };
        let mut marks = Some(&mut [0u64; 256]);
        let result = reader.record(&mut marks);
        let length = u16::from_be_bytes([packet[23], packet[24]]);
        assert_eq!(result.is_ok(), length == expected);
        result.ok().map(|rr| {
            assert_eq!(reader.pos, packet.len() - 1);
            rr.data
        })
    }

    fn one_label(name: NameRef<'_>, value: u8) {
        let mut labels = name.labels();
        let label = labels.next().unwrap();
        assert_eq!(label.len(), 1);
        assert_eq!(label[0], value);
        assert!(labels.next().is_none());
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn compressed_mx() {
        let label: u8 = kani::any();
        let [hi, lo]: [u8; 2] = kani::any();
        let [p, q]: [u8; 2] = kani::any();
        let tail: u8 = kani::any();
        let packet = [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, label, 0, 0, 15, 0, 1, 0, 0, 0, 0, hi, lo, p, q,
            192, 12, tail,
        ];
        if let Some(data) = record(&packet, 4) {
            let Rdata::Mx {
                preference,
                exchange,
            } = data
            else {
                panic!()
            };
            assert_eq!(preference, u16::from(p) * 256 + u16::from(q));
            one_label(exchange, label);
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn compressed_soa() {
        let label: u8 = kani::any();
        let [hi, lo]: [u8; 2] = kani::any();
        let mut packet = [0u8; 49];
        packet[12..28].copy_from_slice(&[1, label, 0, 0, 6, 0, 1, 0, 0, 0, 0, hi, lo, 192, 12, 0]);
        let words: [u8; 20] = kani::any();
        packet[28..48].copy_from_slice(&words);
        packet[48] = kani::any();
        if let Some(data) = record(&packet, 23) {
            let Rdata::Soa(soa) = data else { panic!() };
            one_label(soa.mname, label);
            assert!(soa.rname.labels().next().is_none());
            let i: usize = kani::any();
            kani::assume(i < 20);
            let fields = [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum];
            assert_eq!(fields[i / 4].to_be_bytes()[i % 4], words[i]);
        }
    }
}
