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
    let choice = policy::decide(code, aa, rr, alias, soa);
    assert_eq!(choice == Answer, aa && code == 0 && rr && !alias);
    assert_eq!(
        choice == Alias,
        aa && (code == 0 || code == 3) && !rr && alias
    );
    assert_eq!(choice == NameError, aa && code == 3 && !rr && !alias);
    assert_eq!(choice == NoData, aa && code == 0 && !rr && !alias && soa);
    assert_eq!(
        choice == Referral,
        !aa && code == 0 && !rr && !alias && !soa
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
