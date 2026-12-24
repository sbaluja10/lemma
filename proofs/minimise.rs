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
    let (asked, count) = minimise::probe(&full, &parent, 0, 0).unwrap();
    assert_eq!(count, 2);
    assert!(matches!(asked.as_wire(), [2,x,y,1,z,0] if *x==b && *y==c && *z==d));
    assert!(minimise::probe(&full, &parent, 2, 1).is_none());
}
