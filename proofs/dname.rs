//! RFC 6672 §2. Strict label substitution and literal targets.
include!("../src/lib.rs");

#[kani::proof]
#[kani::unwind(4)]
fn strict_label_substitution() {
    let [a, b, c, d, e]: [u8; 5] = kani::any();
    let q = Name::from_labels([&[a, b][..], &[c][..]]).unwrap();
    let owner = Name::from_labels([&[d][..]]).unwrap();
    let target = Name::from_labels([&[e][..]]).unwrap();
    let answer = q.substitute(&owner, &target).unwrap();
    assert_eq!(
        answer.is_some(),
        c.to_ascii_lowercase() == d.to_ascii_lowercase()
    );
    if let Some(name) = answer {
        assert!(matches!(name.as_wire(),[2,w,x,1,y,0] if *w==a && *x==b && *y==e));
    }
    assert!(owner.substitute(&owner, &target).unwrap().is_none());
}

#[kani::proof]
#[kani::unwind(4)]
fn binary_suffix_is_not_an_owner() {
    let a: u8 = kani::any();
    let q = Name::from_labels([&[1, a][..]]).unwrap();
    let owner = Name::from_labels([&[a][..]]).unwrap();
    assert!(q.substitute(&owner, &Name::ROOT).unwrap().is_none());
}

#[kani::proof]
#[kani::unwind(3)]
fn literal_target_only() {
    let [a, b]: [u8; 2] = kani::any();
    let wire = [
        0, 0, 128, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 39, 0, 1, 0, 0, 0, 0, 0, 2, a, b,
    ];
    // Two octets cannot encode a whole literal absolute name.
    // In particular the pointer 0xc00c would point at a valid root owner.
    assert!(parse_message(&wire).is_err());
}
