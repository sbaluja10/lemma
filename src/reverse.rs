//! RFC 6303 §4 and RFC 6598 §4. Labels are in network order here,
//! so 7.16.172.in-addr.arpa. arrives as ["172", "16", "7"].
use super::{private_reverse, Local};
use crate::Name;

pub(super) fn lookup(name: &Name, family: &[u8], ty: u16) -> Option<Local> {
    let v4 = family.eq_ignore_ascii_case(b"in-addr");
    if !v4 && !family.eq_ignore_ascii_case(b"ip6") {
        return None;
    }
    let mut parts: Vec<_> = name.labels().collect();
    parts.truncate(parts.len() - 2);
    parts.reverse();
    let depth = if v4 { ipv4(&parts) } else { ipv6(&parts) }?;
    Some(answer(parts.len() == depth, ty))
}

pub(crate) fn answer(apex: bool, ty: u16) -> Local {
    match (apex, ty) {
        (false, _) => Local::NxDomain,
        (true, 2) => Local::ZoneNs,
        (true, 6) => Local::ZoneSoa,
        (true, _) => Local::NoData,
    }
}

pub(crate) fn shared_subnet(label: &[u8]) -> bool {
    matches!(
        label,
        [b'6', b'4'..=b'9']
            | [b'7'..=b'9', b'0'..=b'9']
            | [b'1', b'0'..=b'1', b'0'..=b'9']
            | [b'1', b'2', b'0'..=b'7']
    )
}

fn ipv4(parts: &[&[u8]]) -> Option<usize> {
    match parts {
        [b"0" | b"10" | b"127", ..] => Some(1),
        [b"169", b"254", ..] => Some(2),
        [b"100", subnet, ..] if shared_subnet(subnet) => Some(2),
        [network, subnet, ..] if private_reverse(subnet, network) => Some(2),
        [b"192", b"0", b"2", ..] | [b"198", b"51", b"100", ..] | [b"203", b"0", b"113", ..] => {
            Some(3)
        }
        [b"255", b"255", b"255", b"255", ..] => Some(4),
        _ => None,
    }
}

pub(crate) fn ipv6(parts: &[&[u8]]) -> Option<usize> {
    let prefix = |digits: &[u8]| {
        parts.len() >= digits.len()
            && parts
                .iter()
                .zip(digits)
                .all(|(label, digit)| label.eq_ignore_ascii_case(&[*digit]))
    };
    if prefix(b"fd") {
        Some(2)
    } else if prefix(b"fe")
        && matches!(
            parts.get(2),
            Some([b'8' | b'9' | b'a' | b'A' | b'b' | b'B'])
        )
    {
        Some(3)
    } else if prefix(b"3fff0") {
        // Local empty zone for the RFC 9637 documentation block.
        Some(5)
    } else if prefix(b"20010db8") {
        Some(8)
    } else if parts.len() >= 32
        && parts[..31].iter().all(|d| *d == b"0")
        && matches!(parts[31], b"0" | b"1")
    {
        Some(32)
    } else {
        None
    }
}
