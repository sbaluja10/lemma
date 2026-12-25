//! Run with `kani proofs/name.rs`.
include!("../src/lib.rs");

// A length byte plus 63 octets covers the largest possible token.
// More trailing data cannot affect the bytes used by this step.
#[kani::proof]
fn every_name_token() {
    use name::Token;
    let bytes: [u8; 64] = kani::any();
    let length: usize = kani::any();
    let segment: usize = kani::any();
    kani::assume(length <= 64);
    let input = &bytes[..length];
    let result = name::token(input, segment);
    let size = usize::from(bytes[0]);
    match result {
        Ok(Token::Root) => assert!(length >= 1 && size == 0),
        Ok(Token::Label(label)) => {
            assert!(size > 0 && size <= 63 && size < length);
            assert_eq!(label.len(), size);
            let i: usize = kani::any();
            if i < size {
                assert_eq!(label[i], bytes[i + 1]);
            }
        }
        Ok(Token::Pointer(target)) => {
            assert!(length >= 2 && size >= 192);
            assert_eq!(target, (size - 192) * 256 + usize::from(bytes[1]));
            assert!(target >= 12 && target < segment);
        }
        Err(NameError::Truncated) => {
            assert!(length == 0 || (size <= 63 && length <= size) || (size >= 192 && length < 2))
        }
        Err(NameError::UnsupportedLabelType(tag)) => {
            assert!(length > 0 && size >= 64 && size < 192 && tag == bytes[0]);
        }
        Err(NameError::InvalidPointer) => {
            assert!(length >= 2 && size >= 192);
            let target = (size - 192) * 256 + usize::from(bytes[1]);
            assert!(target < 12 || target >= segment);
        }
        Err(_) => panic!("unexpected token error"),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn expands_binary_suffix() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let mut packet = [0; 19];
    packet[12..].copy_from_slice(&[1, b, 0, 1, a, 0xc0, 12]);
    let (name, used) = parse_name(&packet, 15).unwrap();
    assert_eq!(used, 4);
    let wire = name.as_wire();
    assert_eq!(wire.len(), 5);
    assert_eq!(
        (wire[0], wire[1], wire[2], wire[3], wire[4]),
        (1, a, 1, b, 0)
    );
}

#[kani::proof]
#[kani::unwind(3)]
fn rejects_a_label_pointer_cycle() {
    let mut packet = [0; 16];
    packet[12..].copy_from_slice(&[1, kani::any(), 0xc0, 12]);
    assert!(matches!(
        parse_name(&packet, 12),
        Err(NameError::InvalidPointer)
    ));
}

#[kani::proof]
#[kani::unwind(4)]
fn encodes_maximum_label() {
    let label: [u8; 63] = kani::any();
    let name = Name::from_labels(std::iter::once(label.as_slice())).unwrap();
    let wire = name.as_wire();
    assert_eq!(wire.len(), 65);
    assert_eq!(wire[0], 63);
    assert_eq!(wire[64], 0);
    let index: usize = kani::any();
    kani::assume(index < 63);
    assert_eq!(wire[index + 1], label[index]);
}

#[kani::proof]
#[kani::unwind(3)]
fn decodes_maximum_label() {
    let mut wire: [u8; 65] = kani::any();
    wire[0] = 63;
    wire[64] = 0;
    let (name, used) = parse_name(&wire, 0).unwrap();
    assert_eq!(used, 65);
    assert_eq!(name.as_wire().len(), 65);
    let index: usize = kani::any();
    kani::assume(index < 65);
    assert_eq!(name.as_wire()[index], wire[index]);
}

#[kani::proof]
#[kani::unwind(4)]
fn compresses_an_entire_name() {
    let byte: u8 = kani::any();
    let mut packet = [0; 17];
    packet[12..15].copy_from_slice(&[1, byte, 0]);
    let name = Name::from_labels(std::iter::once([byte].as_slice())).unwrap();
    assert_eq!(name.write_compressed(&mut packet, 15, 12), Ok(2));
    assert_eq!(packet[15], 192);
    assert_eq!(packet[16], 12);
}

#[kani::proof]
#[kani::unwind(5)]
fn nested_pointers_terminate() {
    let target: u16 = kani::any();
    kani::assume(target < 0x4000);
    let [hi, lo] = (0xc000 | target).to_be_bytes();
    let mut packet = [0; 20];
    // Follow 18 -> 16 -> 14. At 13 the second pointer byte would overlap 14.
    packet[12..].copy_from_slice(&[0, 0xc0, hi, lo, 0xc0, 14, 0xc0, 16]);
    let result = parse_name(&packet, 18);
    if target == 12 {
        let (name, used) = result.unwrap();
        assert_eq!(name.as_wire(), &[0]);
        assert_eq!(used, 2);
    } else {
        assert!(matches!(result, Err(NameError::InvalidPointer)));
    }
}
