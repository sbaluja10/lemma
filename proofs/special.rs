//! Local DNS decisions before a query reaches the transport.
include!("../src/lib.rs");
#[path = "../src/special.rs"]
mod special;
use special::{lookup, Local};

#[kani::proof]
#[kani::unwind(11)]
fn loopback_by_type() {
    let host: [u8; 2] = kani::any();
    let mut suffix = *b"localhost";
    for byte in &mut suffix {
        if kani::any() {
            *byte -= 32;
        }
    }
    let name = Name::from_labels([&host[..], &suffix[..]]).unwrap();
    let ty: u16 = kani::any();
    let result = lookup(&name, ty, kani::any());
    assert_eq!(result == Some(Local::LoopbackV4), ty == 1);
    assert_eq!(result == Some(Local::LoopbackV6), ty == 28);
    assert_eq!(result == Some(Local::NoData), ty != 1 && ty != 28);
}

#[kani::proof]
#[kani::unwind(9)]
fn no_public_resolution() {
    let prefix: [u8; 2] = kani::any();
    let ty: u16 = kani::any();
    let forward: bool = kani::any();
    for label in [&b"ONioN"[..], &b"inVALID"[..], &b"tESt"[..]] {
        let name = Name::from_labels([&prefix[..], label]).unwrap();
        let result = lookup(&name, ty, forward);
        if label.len() == 4 && forward {
            assert_eq!(result, None);
        } else {
            assert_eq!(result, Some(Local::NxDomain));
        }
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn private_subnet_boundaries() {
    let [a, b]: [u8; 2] = kani::any();
    let numeric = a.is_ascii_digit() && b.is_ascii_digit();
    let number = 10 * u16::from(a & 15) + u16::from(b & 15);
    assert_eq!(
        special::private_reverse(&[a, b], b"172"),
        numeric && (16..=31).contains(&number)
    );
    let subnet: [u8; 3] = kani::any();
    assert_eq!(special::private_reverse(&subnet, b"192"), subnet == *b"168");
    assert!(special::private_reverse(&subnet, b"10"));
}
