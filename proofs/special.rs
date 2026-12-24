//! Local DNS decisions before a query reaches the transport.
include!("../src/lib.rs");
#[path = "../src/special.rs"]
mod special;
use special::Local;

// A non-ARPA question must never enter reverse-zone processing.
fn lookup(name: &Name, ty: u16, forward: bool) -> Option<Local> {
    special::lookup_with(name, ty, forward, |_, _, _| unreachable!())
}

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

#[kani::proof]
fn empty_zone_answers() {
    let ty: u16 = kani::any();
    let apex: bool = kani::any();
    let result = special::reverse::answer(apex, ty);
    assert_eq!(result == Local::NxDomain, !apex);
    assert_eq!(result == Local::NoData, apex && ty != 2 && ty != 6);
    assert_eq!(result == Local::ZoneNs, apex && ty == 2);
    assert_eq!(result == Local::ZoneSoa, apex && ty == 6);
}

#[kani::proof]
fn shared_address_space() {
    let [a, b, c]: [u8; 3] = kani::any();
    let pair = u16::from(a & 15) * 10 + u16::from(b & 15);
    let triple = pair * 10 + u16::from(c & 15);
    let numeric = a.is_ascii_digit() && b.is_ascii_digit();
    assert_eq!(
        special::reverse::shared_subnet(&[a, b]),
        numeric && pair >= 64
    );
    assert_eq!(
        special::reverse::shared_subnet(&[a, b, c]),
        numeric && c.is_ascii_digit() && (100..=127).contains(&triple)
    );
}

#[kani::proof]
#[kani::unwind(4)]
fn ipv6_local_prefixes() {
    let [a, b, c]: [u8; 3] = kani::any();
    let labels = [&[a][..], &[b][..], &[c][..]];
    let depth = special::reverse::ipv6(&labels);
    let first = a.to_ascii_lowercase() == b'f';
    let link = first
        && b.to_ascii_lowercase() == b'e'
        && matches!(c.to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b');
    assert_eq!(depth == Some(3), link);
    assert_eq!(depth == Some(2), first && b.to_ascii_lowercase() == b'd');
    assert!(matches!(depth, None | Some(2 | 3)));
}

// Arbitrary binary labels including the empty root. Compare with a
// separate ASCII fold rather than repeating the production comparisons.
#[kani::proof]
#[kani::unwind(10)]
fn final_label_partition() {
    let bytes: [u8; 63] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= bytes.len());
    let ty: u16 = kani::any();
    let forward: bool = kani::any();
    let mut reverse = false;
    let actual = special::classify_last(&bytes[..length], ty, forward, || {
        reverse = true;
        Some(Local::ZoneNs)
    });
    let mut folded = [0; 9];
    for i in 0..9 {
        let b = bytes[i];
        folded[i] = if b'A' <= b && b <= b'Z' { b + 32 } else { b };
    }
    let expected = match folded.get(..length) {
        Some(b"localhost") if ty == 1 => Some(Local::LoopbackV4),
        Some(b"localhost") if ty == 28 => Some(Local::LoopbackV6),
        Some(b"localhost") => Some(Local::NoData),
        Some(b"onion" | b"invalid") => Some(Local::NxDomain),
        Some(b"test") if !forward => Some(Local::NxDomain),
        Some(b"arpa") if !forward => Some(Local::ZoneNs),
        _ => None,
    };
    assert_eq!(reverse, expected == Some(Local::ZoneNs));
    assert_eq!(actual, expected);
}

#[kani::proof]
#[kani::unwind(6)]
fn documentation_reverse_prefix() {
    let [a, b, c, d, e]: [u8; 5] = kani::any();
    let parts = [&[a][..], &[b][..], &[c][..], &[d][..], &[e][..]];
    let is_f = |x| x == b'f' || x == b'F';
    let matches = a == b'3' && is_f(b) && is_f(c) && is_f(d) && e == b'0';
    assert_eq!(special::reverse::ipv6(&parts) == Some(5), matches);
}
