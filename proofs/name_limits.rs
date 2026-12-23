//! Check length and offset arithmetic without bounding the packet size.
include!("../src/lib.rs");

#[kani::proof]
fn label_and_name_limits() {
    let current: u8 = kani::any();
    kani::assume(current > 0); // The root already occupies one octet.
    let size: usize = kani::any();
    let actual = name::extended_len(current, size);
    if size == 0 {
        assert_eq!(actual, Err(NameError::EmptyLabel));
    } else if size > 63 {
        assert_eq!(actual, Err(NameError::LabelTooLong));
    } else {
        let expanded = usize::from(current) + 1 + size;
        if expanded > 255 {
            assert_eq!(actual, Err(NameError::NameTooLong));
        } else {
            assert_eq!(actual, Ok(expanded as u8));
        }
    }
}

#[kani::proof]
fn pointer_targets_strictly_decrease() {
    let segment: usize = kani::any();
    let high: u8 = kani::any();
    let low: u8 = kani::any();
    kani::assume(high >= 192);
    let target = usize::from(high - 192) * 256 + usize::from(low);
    let next = name::follow_pointer(segment, high, low);
    if target >= 12 && target < segment {
        assert_eq!(next, Ok(target));
        assert!(next.unwrap() < segment);
    } else {
        assert_eq!(next, Err(NameError::InvalidPointer));
    }
}

#[kani::proof]
fn pointer_encoding_is_lossless() {
    let target: usize = kani::any();
    let position: usize = kani::any();
    let result = name::encode_pointer(target, position);
    if (12..16384).contains(&target) && target < position {
        let [a, b] = result.unwrap();
        assert!(a >= 192);
        assert_eq!(name::follow_pointer(position, a, b), Ok(target));
    } else {
        assert_eq!(result, Err(NameError::InvalidPointer));
    }
}
