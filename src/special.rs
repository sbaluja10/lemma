//! Local answers for RFC 6761 §§6.1–6.4 and RFC 7686 §2.
use crate::Name;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Local {
    LoopbackV4,
    LoopbackV6,
    NoData,
    NxDomain,
}

/// Match only at label boundaries. A payload can contain dots and zero octets.
pub(crate) fn lookup(name: &Name, qtype: u16, forward_private_zones: bool) -> Option<Local> {
    let mut suffix = [&[][..]; 4];
    for label in name.labels() {
        suffix = [suffix[1], suffix[2], suffix[3], label];
    }
    let [fourth, third, second, last] = suffix;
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
    if !forward_private_zones
        && (last.eq_ignore_ascii_case(b"test")
            || (last.eq_ignore_ascii_case(b"arpa")
                && second.eq_ignore_ascii_case(b"in-addr")
                && private_reverse(fourth, third)))
    {
        return Some(Local::NxDomain);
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
