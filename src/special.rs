//! Local answers for RFC 6761 §§6.1–6.4 and RFC 7686 §2.
use crate::Name;

#[path = "reverse.rs"]
pub(crate) mod reverse;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Local {
    LoopbackV4,
    LoopbackV6,
    ZoneNs,
    ZoneSoa,
    NoData,
    NxDomain,
}

/// Match only at label boundaries. A payload can contain dots and zero octets.
pub(crate) fn lookup(name: &Name, qtype: u16, forward_private_zones: bool) -> Option<Local> {
    lookup_with(name, qtype, forward_private_zones, reverse::lookup)
}

// Only the ARPA path needs to inspect labels beyond the final two.
pub(crate) fn lookup_with(
    name: &Name,
    qtype: u16,
    forward_private_zones: bool,
    reverse_lookup: impl FnOnce(&Name, &[u8], u16) -> Option<Local>,
) -> Option<Local> {
    let mut suffix = [&[][..]; 2];
    for label in name.labels() {
        suffix = [suffix[1], label];
    }
    let [second, last] = suffix;
    classify_last(last, qtype, forward_private_zones, || {
        reverse_lookup(name, second, qtype)
    })
}

pub(crate) fn classify_last(
    last: &[u8],
    qtype: u16,
    forward_private_zones: bool,
    reverse_lookup: impl FnOnce() -> Option<Local>,
) -> Option<Local> {
    if last.eq_ignore_ascii_case(b"localhost") {
        return Some(match qtype {
            1 => Local::LoopbackV4,
            28 => Local::LoopbackV6,
            _ => Local::NoData,
        });
    }
    if last.eq_ignore_ascii_case(b"invalid") || last.eq_ignore_ascii_case(b"onion") {
        return Some(Local::NxDomain);
    }
    if !forward_private_zones {
        if last.eq_ignore_ascii_case(b"test") {
            return Some(Local::NxDomain);
        }
        if last.eq_ignore_ascii_case(b"arpa") {
            return reverse_lookup();
        }
    }
    None
}

pub(crate) fn private_reverse(subnet: &[u8], network: &[u8]) -> bool {
    network == b"10"
        || (network == b"192" && subnet == b"168")
        || (network == b"172"
            && matches!(
                subnet,
                [b'1', b'6'..=b'9'] | [b'2', b'0'..=b'9'] | [b'3', b'0'..=b'1']
            ))
}
