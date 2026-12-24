//! Route candidates, RFC 4035 §3.1.4.1.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/routes.rs"]
mod routes;

#[kani::proof]
#[kani::unwind(3)]
fn ordered_label_boundaries() {
    let ty: u16 = kani::any();
    let [a, b, c]: [u8; 3] = kani::any();
    let wire = [2, a, b, 1, c, 0];
    let mut items = routes::ancestors(&wire, ty);
    if ty != 43 {
        let child = items.next().unwrap();
        assert_eq!(child.len(), 6);
        assert_eq!(child.as_ptr(), wire.as_ptr());
    }
    let parent = items.next().unwrap();
    assert_eq!(parent.len(), 3);
    assert_eq!(parent.as_ptr(), wire[3..].as_ptr());
    assert!(items.next().is_none());
    assert!(routes::ancestors(&[0], ty).next().is_none());
}

// One call can inspect at most two labels (DS skips the child). Leave
// everything beyond those boundaries unconstrained, including payloads.
#[kani::proof]
#[kani::unwind(3)]
fn first_eligible_suffix() {
    let buf: [u8; 255] = kani::any();
    let len: u8 = kani::any();
    kani::assume(len > 0);
    let wire = &buf[..usize::from(len)];
    let first = usize::from(wire[0]);
    kani::assume(first <= 63 && first < wire.len());
    let skip = first + 1;
    if first > 0 {
        kani::assume(skip < wire.len());
        let second = usize::from(wire[skip]);
        kani::assume(second <= 63 && skip + second < wire.len());
    }
    let ty: u16 = kani::any();
    let result = routes::ancestors(wire, ty).next();
    if first == 0 || (ty == 43 && wire[skip] == 0) {
        assert!(result.is_none());
    } else {
        let start = if ty == 43 { skip } else { 0 };
        let actual = result.unwrap();
        assert_eq!(actual.as_ptr(), wire[start..].as_ptr());
        assert_eq!(actual.len(), wire.len() - start);
    }
}
