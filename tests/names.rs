use lemma::{parse_name, Name, NameError, HEADER_LEN};

#[test]
fn nested_pointers_at_the_14_bit_limit() {
    let mut packet = vec![0; HEADER_LEN + 1];
    let mut target = HEADER_LEN;
    while target <= 0x3fff {
        let position = packet.len();
        packet.extend_from_slice(&(0xc000 | target as u16).to_be_bytes());
        target = position;
    }
    // The outer pointer is beyond the target range and points to offset 0x3fff.
    assert_eq!(&packet[target..], &[0xff, 0xff]);
    assert_eq!(parse_name(&packet, target), Ok((Name::ROOT, 2)));

    // Close a cycle at the far end of the chain: 15 -> 13 -> 15.
    packet[14] = 15;
    assert_eq!(parse_name(&packet, target), Err(NameError::InvalidPointer));
}
