//! Admission of learned nameserver addresses after owner matching.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
mod answer;
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/referral.rs"]
mod referral;
#[path = "../src/special.rs"]
mod special;
use std::net::IpAddr;

#[kani::proof]
#[kani::unwind(17)]
fn learned_address_admission() {
    let bytes: [u8; 4] = kani::any();
    let ip = IpAddr::from(bytes);
    let private: bool = kani::any();
    let mut servers = Vec::new();
    let allowed = private || policy::public(ip);
    assert_eq!(referral::add_server(private, &mut servers, ip), allowed);
    assert_eq!(referral::add_server(private, &mut servers, ip), allowed);
    assert_eq!(servers.len(), usize::from(allowed));
    if allowed {
        assert_eq!(servers[0], ip);
    }
}

#[kani::proof]
#[kani::unwind(17)]
fn distinct_servers_keep_their_order() {
    let first = IpAddr::from(kani::any::<[u8; 16]>());
    let second = IpAddr::from(kani::any::<[u8; 4]>());
    let mut servers = vec![first];
    let allowed = policy::public(second);
    assert_eq!(referral::add_server(false, &mut servers, second), allowed);
    assert_eq!(servers[0], first);
    assert_eq!(servers.len(), 1 + usize::from(allowed));
    if allowed {
        assert_eq!(servers[1], second);
    }
}

// Root referral to a one-label apex that is itself the NS target.
// Start after NS selection. Check the connection between admission,
// lifetime and the evidence used to infer a zone outage.
#[kani::proof]
#[kani::unwind(4)]
fn apex_glue_selection() {
    let zone_label: u8 = kani::any();
    let glue_label: u8 = kani::any();
    let zone = Name::from_labels([[zone_label].as_slice()]).unwrap();
    let owner = Name::from_labels([[glue_label].as_slice()]).unwrap();
    let address: [u8; 4] = kani::any();
    let ip = IpAddr::from(address);
    let ns_ttl: u32 = kani::any();
    let complete: bool = kani::any();
    let glue = Record {
        owner: (&owner).into(),
        class: kani::any(),
        ttl: kani::any(),
        data: Rdata::A(&address),
    };
    let allow: bool = kani::any();
    let cut = referral::Authority {
        zone: zone.clone(),
        targets: vec![zone.clone()],
        ttl: policy::ttl(ns_ttl),
        complete,
    };
    let result = referral::destinations(cut, std::iter::once(glue), &Name::ROOT, allow);
    let eligible = glue.class == 1
        && zone_label.eq_ignore_ascii_case(&glue_label)
        && (allow || policy::public(ip));
    assert_eq!(result.is_some(), eligible);
    if let Some(mut selected) = result {
        assert_eq!(selected.zone, zone);
        assert!(selected.external.is_empty());
        assert_eq!(selected.servers.len(), 1);
        let IpAddr::V4(actual) = selected.servers[0] else {
            unreachable!()
        };
        assert_eq!(actual.to_bits(), u32::from_be_bytes(address));
        let expected = if (ns_ttl | glue.ttl) >> 31 != 0 {
            0
        } else {
            ns_ttl.min(glue.ttl)
        };
        assert_eq!(selected.ttl, expected);
        let timeout: bool = kani::any();
        assert_eq!(selected.reachability.record(timeout), complete && timeout);
        assert!(!selected.reachability.record(true));
    }
}

// Every one-octet name is outside the local special-use suffixes.
#[kani::proof]
#[kani::unwind(2)]
fn apex_authority_selection() {
    let label: u8 = kani::any();
    let zone = Name::from_labels([[label].as_slice()]).unwrap();
    let ns = Record {
        owner: (&zone).into(),
        class: kani::any(),
        ttl: kani::any(),
        data: Rdata::Ns((&zone).into()),
    };
    let ty: u16 = kani::any();
    let result = referral::authority(std::iter::once(ns), &zone, ty, &Name::ROOT, true);
    assert_eq!(result.is_some(), ty != 43 && ns.class == 1);
    if let Some(cut) = result {
        assert!(matches!(cut.zone.as_wire(), [1, b, 0] if *b == label));
        assert_eq!(cut.targets.len(), 1);
        assert!(matches!(cut.targets[0].as_wire(), [1, b, 0] if *b == label));
        assert!(cut.complete);
        assert_eq!(cut.ttl, if ns.ttl >> 31 == 0 { ns.ttl } else { 0 });
    }
}

// A repeated address still covers a second NS at capacity. A new
// address that cannot fit must prevent an all-servers outage inference.
#[kani::proof]
#[kani::unwind(33)]
fn full_address_set() {
    let mut servers = Vec::with_capacity(32);
    for i in 0..32 {
        servers.push(IpAddr::from([8, 8, 8, i]));
    }
    let last: u8 = kani::any();
    let ip = IpAddr::from([8, 8, 8, last]);
    assert_eq!(referral::add_server(false, &mut servers, ip), last < 32);
    assert_eq!(servers.len(), 32);
    let index: usize = kani::any();
    kani::assume(index < 32);
    assert_eq!(servers[index], IpAddr::from([8, 8, 8, index as u8]));
}
