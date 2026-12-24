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

#[kani::proof]
fn route_publication() {
    use routes::Update::*;
    let now: u64 = kani::any();
    let expires: u64 = kani::any();
    let outage: bool = kani::any();
    let existing: Option<u64> = kani::any();
    let count: usize = kani::any();
    let capacity: usize = kani::any();
    kani::assume(count <= capacity && (existing.is_none() || count > 0));

    let action = routes::update(now, expires, outage, existing, count, capacity);
    let live = matches!(existing, Some(end) if now < end);
    let allowed = capacity > 0 && now < expires && (!outage || !live);
    assert_eq!(action != Skip, allowed);
    assert_eq!(
        action == EvictAndStore,
        allowed && existing.is_none() && count == capacity
    );
    let after = match action {
        Skip => count,
        Store => count + usize::from(existing.is_none()),
        EvictAndStore => (count - 1) + 1,
    };
    assert!(after <= capacity);
    if live && outage {
        assert_eq!(action, Skip);
    }
}
