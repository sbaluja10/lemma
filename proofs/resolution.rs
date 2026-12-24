//! RFC 1034 §5.3.3, RFC 2181 §8, RFC 2308 §5.
include!("../src/lib.rs");
#[path = "../src/policy.rs"]
mod policy;

#[kani::proof]
fn lifetime_limits() {
    let value: u32 = kani::any();
    let minimum: u32 = kani::any();
    let effective = if value & 0x8000_0000 != 0 { 0 } else { value };
    assert_eq!(policy::ttl(value), effective);
    let negative = policy::negative_ttl(value, minimum);
    assert!(negative <= effective && negative <= minimum);
    assert!(negative == minimum || negative == effective);
}

#[kani::proof]
fn budget_is_monotone() {
    let before: u16 = kani::any();
    let mut left = before;
    assert_eq!(policy::charge(&mut left), before != 0);
    assert_eq!(left, before.saturating_sub(1));
}

#[kani::proof]
fn authority_and_error_rules() {
    use policy::Action::*;
    let code: u8 = kani::any();
    let aa = kani::any();
    let rr = kani::any();
    let alias = kani::any();
    let soa = kani::any();
    let ns = kani::any();
    let empty = kani::any();
    let choice = policy::decide(code, aa, rr, alias, soa, ns, empty);
    assert_eq!(choice == Answer, aa && code == 0 && rr && !alias);
    assert_eq!(
        choice == Alias,
        aa && (code == 0 || code == 3) && !rr && alias
    );
    assert_eq!(choice == NameError, aa && code == 3 && !rr && !alias);
    assert_eq!(
        choice == NoData,
        aa && code == 0 && !rr && !alias && (soa || (empty && !ns))
    );
    assert_eq!(
        choice == Referral,
        !aa && code == 0 && !rr && !alias && !soa && ns
    );
    if code != 0 && code != 3 {
        assert_eq!(choice, Retry);
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn strictly_closer_cut() {
    let [a, b, c, d, e]: [u8; 5] = kani::any();
    let host = Name::from_labels([[a].as_slice(), [b].as_slice(), [c].as_slice()]).unwrap();
    let child = Name::from_labels([[d].as_slice(), [e].as_slice()]).unwrap();
    let zone = Name::from_labels([[c].as_slice()]).unwrap();
    assert_eq!(
        policy::closer(&host, &zone, &child),
        b.to_ascii_lowercase() == d.to_ascii_lowercase()
            && c.to_ascii_lowercase() == e.to_ascii_lowercase()
    );
    assert!(!policy::closer(&host, &zone, &zone));
    assert!(!policy::closer(&host, &child, &zone));
}

#[kani::proof]
#[kani::unwind(5)]
fn suffix_inside_binary_label_is_not_a_zone() {
    let byte: u8 = kani::any();
    let host = Name::from_labels([[1, byte].as_slice()]).unwrap();
    let zone = Name::from_labels([[byte].as_slice()]).unwrap();
    assert!(!policy::within(&host, &zone));
    assert!(policy::within(&host, &Name::ROOT));
}

#[kani::proof]
fn learned_ipv4_excludes_special_ranges() {
    let octets: [u8; 4] = kani::any();
    let [a, b, c, _] = octets;
    let allowed = policy::public(std::net::IpAddr::from(octets));
    let special = matches!(a, 0 | 10 | 127 | 224..=255)
        || matches!(
            (a, b),
            (100, 64..=127) | (169, 254) | (172, 16..=31) | (192, 168) | (198, 18..=19)
        )
        || matches!(
            (a, b, c),
            (192, 0, 0 | 2) | (192, 88, 99) | (198, 51, 100) | (203, 0, 113)
        );
    assert_eq!(allowed, !special);
}

#[kani::proof]
fn learned_ipv6_is_global_unicast_only() {
    let ip: [u8; 16] = kani::any();
    let allowed = policy::public(std::net::IpAddr::from(ip));
    let prefix = u128::from_be_bytes(ip);
    let unicast = prefix >> 125 == 1;
    let assignments = prefix >> 105 == 0x100080; // 2001::/23
    let transition = prefix >> 112 == 0x2002;
    let documentation = prefix >> 96 == 0x20010db8 || prefix >> 108 == 0x3fff0;
    assert_eq!(
        allowed,
        unicast && !assignments && !transition && !documentation
    );
}

#[kani::proof]
#[kani::unwind(6)]
fn exact_glue_for_a_sibling() {
    let [a, b, c, d, e]: [u8; 5] = kani::any();
    let parent = Name::from_labels([[a].as_slice()]).unwrap();
    let target = Name::from_labels([[b].as_slice(), [c].as_slice()]).unwrap();
    let owner = Name::from_labels([[d].as_slice(), [e].as_slice()]).unwrap();
    let eq = |x: u8, y: u8| x.to_ascii_uppercase() == y.to_ascii_uppercase();
    assert_eq!(
        policy::accept_glue(&parent, &target, (&owner).into()),
        eq(a, c) && eq(b, d) && eq(c, e)
    );
}

#[kani::proof]
fn ds_stays_on_parent_side() {
    let ty: u16 = kani::any();
    let q: usize = kani::any();
    let cut: usize = kani::any();
    let ok = policy::eligible_cut(ty, q, cut);
    if ty == 43 {
        assert_eq!(ok, cut < q);
    } else {
        assert_eq!(ok, cut <= q);
    }
}

// A response, skipped endpoint or incomplete set must never create an outage.
#[kani::proof]
#[kani::unwind(34)]
fn zone_outage_requires_all_failures() {
    let complete: bool = kani::any();
    let count: usize = kani::any();
    let failures: [bool; 33] = kani::any();
    let mut all = complete;
    let mut evidence = policy::Reachability::new(complete, count);
    for (index, failed) in failures.iter().copied().enumerate() {
        all &= failed;
        assert_eq!(evidence.record(failed), all && count == index + 1);
    }
}
