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
