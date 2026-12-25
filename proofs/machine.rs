//! Exercise the production walk with integer ticks and opaque answer IDs.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
mod answer;
#[path = "../src/iteration.rs"]
mod iteration;
#[path = "../src/machine.rs"]
mod machine;
#[path = "../src/minimise.rs"]
mod minimise;
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/referral.rs"]
mod referral;
#[path = "../src/special.rs"]
mod special;

use answer::Status;
use iteration::{Next, Purpose, ResolveError};
use machine::{Action, Delegation, Outcome, Walk};
use std::net::IpAddr;

fn ip(n: u8) -> IpAddr {
    [192, 0, 2, n].into()
}
fn is_server(addr: IpAddr, n: u8) -> bool {
    matches!(addr, IpAddr::V4(ip) if ip.to_bits() == 0xc0000200 + u32::from(n))
}
fn expect_server(walk: &mut Walk<u64>, n: u8) {
    assert!(matches!(walk.poll(0, 1), Ok(Action::Query(actual)) if is_server(actual,n)));
}

#[kani::proof]
#[kani::unwind(3)]
fn root_order_and_deadline() {
    let rotation = 3;
    let now: u64 = kani::any();
    let deadline: u64 = kani::any();
    assert!(matches!(
        Walk::<u64>::start(vec![], rotation, None),
        Err(ResolveError::InvalidConfig)
    ));
    let mut walk = Walk::start(vec![ip(1), ip(2)], rotation, None).unwrap();
    let first = walk.poll(now, deadline);
    if now >= deadline {
        assert!(matches!(first, Err(ResolveError::Timeout)));
        expect_server(&mut walk, 2);
    } else {
        assert!(matches!(first, Ok(Action::Query(addr)) if is_server(addr,2)));
    }
    expect_server(&mut walk, 1);
    assert!(matches!(walk.poll(0, 1), Err(ResolveError::NoNameserver)));
}

#[kani::proof]
#[kani::unwind(3)]
fn route_then_roots() {
    let outage: bool = kani::any();
    let zone = Name::from_labels([&[kani::any::<u8>()][..]]).unwrap();
    let hint = Some((&zone, (!outage).then(|| ip(2))));
    let result = Walk::<u64>::start(vec![ip(1)], 0, hint);
    if outage {
        assert!(matches!(result, Err(ResolveError::ZoneUnavailable)));
        return;
    }
    let mut walk = result.unwrap();
    assert!(matches!(walk.cut().zone.as_wire(), [1, b, 0] if *b == zone.as_wire()[1]));
    expect_server(&mut walk, 2);
    assert!(!walk.observe(true, false));
    expect_server(&mut walk, 1);
    assert_eq!(walk.cut().zone.as_wire(), &[0]);
    assert!(matches!(walk.poll(0, 1), Err(ResolveError::Timeout)));
}

fn child(expiry: u64, complete: bool) -> Box<Delegation<u64>> {
    Box::new(Delegation {
        zone: Name::from_labels([&b"x"[..]]).unwrap(),
        servers: vec![ip(3)],
        external: vec![],
        attempted: false,
        reachability: policy::Reachability::new(complete, 1),
        progress: minimise::Progress::default(),
        expires: Some(expiry),
    })
}

#[kani::proof]
#[kani::unwind(3)]
fn referral_preserves_parent() {
    let seen: usize = kani::any();
    let probe: bool = kani::any();
    let expires: u64 = kani::any();
    let complete: bool = kani::any();
    let timeout: bool = kani::any();
    let refused: bool = kani::any();
    let mut walk = Walk::start(vec![ip(1), ip(2)], 0, None).unwrap();
    expect_server(&mut walk, 1);
    assert!(matches!(
        walk.transition::<u8>(ip(1), true, Next::Advance(seen)),
        Outcome::Continue
    ));
    expect_server(&mut walk, 1);
    let next = Next::Delegate(child(expires, complete));
    assert!(matches!(
        walk.transition::<u8>(ip(1), probe, next),
        Outcome::Continue
    ));
    assert_eq!(walk.cut().progress.seen, 0);
    assert_eq!(walk.cut().progress.round, if probe { 2 } else { 1 });
    assert_eq!(walk.cut().expires, Some(expires));
    expect_server(&mut walk, 3);
    let unavailable = walk.observe(timeout, refused);
    assert_eq!(unavailable, complete && (timeout || refused));
    if !unavailable {
        expect_server(&mut walk, 2);
        assert_eq!(walk.cut().progress.seen, seen);
        assert_eq!(walk.cut().progress.round, 1);
        assert!(walk.cut().expires.is_none());
        assert_eq!(walk.cut().zone.as_wire(), &[0]);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn address_expiry_and_fallback() {
    let ns_ttl: u64 = kani::any();
    let address_ttl: u64 = kani::any();
    let mut walk = Walk::from_cut(Delegation {
        zone: Name::ROOT,
        servers: Vec::with_capacity(1),
        external: Vec::with_capacity(1),
        attempted: false,
        reachability: policy::Reachability::default(),
        progress: minimise::Progress::default(),
        expires: Some(ns_ttl),
    });
    let allow: bool = kani::any();
    let q = machine::Question::address(Name::ROOT, 1);
    walk.addresses(
        q.name,
        q.ty,
        Ok(Status::Positive),
        std::iter::once(ip(4)),
        Some(address_ttl),
        allow,
    );
    assert_eq!(walk.cut().servers.len(), usize::from(allow));
    if allow {
        assert!(is_server(walk.cut().servers[0], 4));
        assert_eq!(walk.cut().expires, Some(ns_ttl.min(address_ttl)));
    } else {
        assert_eq!(walk.cut().expires, Some(ns_ttl));
    }
    assert_eq!(walk.cut().external.len(), 1);
    assert_eq!(walk.cut().external[0].1, 28);
}

#[kani::proof]
#[kani::unwind(3)]
fn address_error_exhausts_cut() {
    let mut walk = Walk::<u64>::start(vec![ip(1)], 0, None).unwrap();
    expect_server(&mut walk, 1);
    let mut delegation = child(1, false);
    delegation.servers = Vec::new();
    delegation.external = vec![(Name::ROOT, 28)];
    walk.transition::<u8>(ip(1), false, Next::Delegate(delegation));
    let Ok(Action::Address(v6)) = walk.poll(0, 1) else {
        unreachable!()
    };
    assert!(v6.purpose == Purpose::Nameserver && v6.ty == 28);
    assert_eq!(v6.name.as_wire(), &[0]);
    walk.addresses(
        v6.name,
        v6.ty,
        Err(ResolveError::Cycle),
        std::iter::empty(),
        None,
        true,
    );
    assert!(matches!(walk.poll(0, 1), Err(ResolveError::Cycle)));
}

#[kani::proof]
#[kani::unwind(4)]
fn finish_or_redirect() {
    let mut walk = Walk::<u64>::start(vec![ip(1)], 0, None).unwrap();
    let ty = kani::any();
    let request = machine::Question::client(Name::ROOT, ty);
    assert!(request.purpose == Purpose::Client && request.ty == ty);
    let value: u32 = kani::any();
    let expiry: u64 = kani::any();
    let target = Name::from_labels([&[kani::any::<u8>()][..]]).unwrap();
    expect_server(&mut walk, 1);
    let kind: u8 = kani::any();
    let next = match kind {
        0 => Next::Return(value),
        1 => Next::Follow(Box::new(target.clone()), expiry),
        _ => Next::Synthesize(Box::new(target.clone()), expiry),
    };
    match walk.transition(ip(1), false, next) {
        Outcome::Continue => unreachable!(),
        Outcome::Answer(v) => assert!(kind == 0 && v == value),
        Outcome::Follow(n, t) => {
            assert!(kind == 1 && n.as_wire() == target.as_wire() && t == expiry)
        }
        Outcome::Synthesize(n, t) => {
            assert!(kind >= 2 && n.as_wire() == target.as_wire() && t == expiry)
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn dependency_round_trip() {
    let ty: u16 = kani::any();
    let child_ty: u16 = kani::any();
    let expiry: u64 = kani::any();
    let mut path = machine::Path::new(Name::ROOT, ty);
    assert!(!path.nested());
    assert!(path.admit().is_ok());
    let next = machine::Question::client(Name::ROOT, child_ty);
    path.suspend(next, machine::Waiting::Alias(expiry));
    assert!(path.nested());
    assert_eq!(
        path.admit(),
        if ty == child_ty {
            Err(ResolveError::Cycle)
        } else {
            Ok(())
        }
    );
    let Some((child, machine::Waiting::Alias(saved))) = path.resume() else {
        unreachable!()
    };
    assert_eq!(saved, expiry);
    assert_eq!(child.ty, child_ty);
    assert_eq!(path.current.ty, ty);
    assert!(!path.nested());
    assert!(path.resume().is_none());
    assert!(path.admit().is_ok());
}

#[kani::proof]
#[kani::unwind(4)]
fn nested_address_restores_alias() {
    use machine::{Path, Question, Waiting};
    let expiry: u64 = kani::any();
    let ty: u16 = kani::any();
    let target = Name::from_labels([&b"x"[..]]).unwrap();
    let mut path = Path::new(Name::ROOT, ty);
    path.suspend(Question::client(target, ty), Waiting::Alias(expiry));
    let walk = Walk::start(vec![ip(1)], 0, None).unwrap();
    path.suspend(
        Question::address(Name::ROOT, 1),
        Waiting::Address(Box::new(walk)),
    );
    assert_eq!(
        path.admit(),
        if ty == 1 {
            Err(ResolveError::Cycle)
        } else {
            Ok(())
        }
    );
    let Some((ns, Waiting::Address(mut saved))) = path.resume() else {
        unreachable!()
    };
    assert!(ns.purpose == Purpose::Nameserver && ns.ty == 1);
    expect_server(&mut saved, 1);
    assert_eq!(path.current.name.as_wire(), &[1, b'x', 0]);
    assert!(path.current.purpose == Purpose::Client && path.current.ty == ty);
    let Some((_, Waiting::Alias(end))) = path.resume() else {
        unreachable!()
    };
    assert_eq!(end, expiry);
    assert_eq!(path.current.name.as_wire(), &[0]);
    assert_eq!(path.current.ty, ty);
    assert!(!path.nested());
}
