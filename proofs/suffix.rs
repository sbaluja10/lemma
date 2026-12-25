//! Check the production suffix search against independently specified bytes.
include!("../src/lib.rs");

#[allow(dead_code)]
mod output {
    include!("../src/writer.rs");

    #[kani::proof]
    #[kani::unwind(3)]
    fn longest_exact_suffix() {
        let [a, b, c, d]: [u8; 4] = kani::any();
        let mut packet = [0u8; 22];
        packet[12..17].copy_from_slice(&[1, a, 1, b, 0]);
        // State immediately after writing the first literal name.
        let mut writer = Writer {
            bytes: &mut packet,
            pos: 17,
            first_end: 17,
        };
        let name = crate::Name::from_labels([[c].as_slice(), [d].as_slice()]).unwrap();
        let wire = [1, c, 1, d, 0];
        writer
            .name(NameRef::from(&name).with_checked_wire(&wire))
            .unwrap();
        let end = writer.pos;
        if a == c && b == d {
            assert_eq!(end, 19);
            assert_eq!(packet[17], 192);
            assert_eq!(packet[18], 12);
        } else {
            assert_eq!(packet[17], 1);
            assert_eq!(packet[18], c);
            if b == d {
                assert_eq!(end, 21);
                assert_eq!(packet[19], 192);
                assert_eq!(packet[20], 14);
            } else {
                assert_eq!(end, 22);
                assert_eq!(packet[19], 1);
                assert_eq!(packet[20], d);
                assert_eq!(packet[21], 0);
            }
        }
    }
}
