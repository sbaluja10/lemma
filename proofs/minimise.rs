//! RFC 9156 §2.3. Scheduling a bounded sequence of suffix queries.
include!("../src/lib.rs");
#[path = "../src/minimise.rs"]
mod minimise;

#[kani::proof]
fn progress_and_bounds() {
    let total: usize = kani::any();
    let known: usize = kani::any();
    let round: usize = kani::any();
    let next = minimise::advance(total, known, round);
    assert!(next <= total);
    if known < total {
        assert!(next > known);
        if round < 4 {
            assert_eq!(next - known, 1);
        }
    } else {
        assert_eq!(next, total);
    }
    if round >= 9 {
        assert_eq!(next, total);
    }
}

#[kani::proof]
#[kani::unwind(11)]
fn ten_round_limit() {
    let total = usize::from(kani::any::<u8>());
    let mut seen = 0;
    for round in 0..10 {
        seen = minimise::advance(total, seen, round);
    }
    assert_eq!(seen, total);
}

#[kani::proof]
#[kani::unwind(4)]
fn binary_labels_are_indivisible() {
    let [a, b, c, d]: [u8; 4] = kani::any();
    let full = Name::from_labels([&[a][..], &[b, c][..], &[d][..]]).unwrap();
    let parent = Name::from_labels([&[d][..]]).unwrap();
    let (asked, count) = minimise::Progress::default().probe(&full, &parent).unwrap();
    assert_eq!(count, 2);
    assert!(matches!(asked.as_wire(), [2,x,y,1,z,0] if *x==b && *y==c && *z==d));
    assert!(minimise::Progress::default()
        .advance_here(2)
        .probe(&full, &parent)
        .is_none());
}

// A 255-octet name has at most 127 nonempty labels. Check every
// reachable progress counter and every candidate authority depth.
#[kani::proof]
fn per_authority_disclosure() {
    let total = usize::from(kani::any::<u8>());
    let zone = usize::from(kani::any::<u8>());
    let seen = usize::from(kani::any::<u8>());
    let round = usize::from(kani::any::<u8>());
    kani::assume(total <= 127 && seen <= total && zone <= total && round <= 9);
    let parent = minimise::Progress { seen, round };
    let next = parent.next(total, zone);
    let known = seen.max(zone);
    let hidden = total - known;
    let step = next - known;
    assert!(next <= total);
    let slots = 10 - round;
    if hidden == 0 {
        assert_eq!(step, 0);
    } else if round < 4 || hidden < slots {
        assert_eq!(step, 1);
    } else {
        // The integer quotient is unique. Leave any larger groups for later.
        assert!(step * slots <= hidden && hidden < (step + 1) * slots);
    }
    let child = parent.delegated(next < total);
    assert_eq!(child.seen, 0);
    assert_eq!(child.round, if next < total { round + 1 } else { round });
    assert!(child.round <= 9);
    if next < total {
        let same = parent.advance_here(next);
        assert!(same.next(total, zone) > next);
        assert_eq!(same.round, child.round);
        assert_eq!(same.seen, next);
    }
    assert_eq!(parent.next(total, zone), next);
}

#[kani::proof]
fn original_or_probe_question() {
    let full = Name::ROOT;
    let suffix = (Name::ROOT, kani::any());
    let ty: u16 = kani::any();
    let short: bool = kani::any();
    let (name, kind) = minimise::question(&full, ty, short.then_some(&suffix));
    assert_eq!(kind, if short { 1 } else { ty });
    assert!(std::ptr::eq(name, if short { &suffix.0 } else { &full }));
}

// The enclosing map supplies the exact A probe name. A hit can advance
// disclosure only under the same authority and endpoint before expiry.
#[kani::proof]
#[kani::unwind(18)]
fn probe_hint_scope() {
    use std::net::IpAddr;
    fn ip() -> IpAddr {
        if kani::any() {
            IpAddr::from(kani::any::<[u8; 4]>())
        } else {
            IpAddr::from(kani::any::<[u8; 16]>())
        }
    }
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let first = Name::from_labels([[a].as_slice()]).unwrap();
    let second = Name::from_labels([[b].as_slice()]).unwrap();
    let server = ip();
    let candidate = ip();
    let expires: u64 = kani::any();
    let now: u64 = kani::any();
    let hint = minimise::Hint {
        zone: first,
        server,
        expires,
    };
    let same = match (server, candidate) {
        (IpAddr::V4(x), IpAddr::V4(y)) => u32::from(x) == u32::from(y),
        (IpAddr::V6(x), IpAddr::V6(y)) => u128::from(x) == u128::from(y),
        _ => false,
    };
    assert_eq!(
        hint.usable(&second, candidate, now),
        same && now < expires && a.to_ascii_uppercase() == b.to_ascii_uppercase()
    );
}
