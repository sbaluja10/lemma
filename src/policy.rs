//! Pure decisions shared by iterative resolution and the Kani harnesses.
use crate::{Name, NameRef};
use std::net::IpAddr;

pub fn ttl(seconds: u32) -> u32 {
    if seconds > i32::MAX as u32 {
        0
    } else {
        seconds
    }
}

pub fn negative_ttl(soa_ttl: u32, minimum: u32) -> u32 {
    ttl(soa_ttl).min(minimum)
}

/// Both arguments are validated expanded names. Only label boundaries count.
pub fn within(name: &Name, zone: &Name) -> bool {
    let mut wire = name.as_wire();
    let suffix = zone.as_wire();
    if suffix.len() == 1 {
        return true; // Every validated absolute name is inside the root.
    }
    while wire.len() > suffix.len() {
        wire = &wire[1 + usize::from(wire[0])..];
    }
    // The first length must match exactly. Both names already have
    // the root terminator, so only fold the intervening octets.
    let end = suffix.len() - 1;
    wire.len() == suffix.len()
        && wire[0] == suffix[0]
        && wire[1..end].eq_ignore_ascii_case(&suffix[1..end])
}

pub fn closer(query: &Name, current: &Name, child: &Name) -> bool {
    child.as_wire().len() > current.as_wire().len()
        && within(child, current)
        && within(query, child)
}

pub fn charge(remaining: &mut u16) -> bool {
    if let Some(left) = remaining.checked_sub(1) {
        *remaining = left;
        true
    } else {
        false
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Answer,
    Alias,
    NameError,
    NoData,
    Referral,
    Retry,
}

/// Candidates have already been filtered by name, class, and zone.
pub fn decide(
    rcode: u8,
    authoritative: bool,
    answer: bool,
    alias: bool,
    soa: bool,
    has_ns: bool,
    empty_answer: bool,
) -> Action {
    use self::Action::*;
    match (rcode, authoritative, answer, alias, soa) {
        (0, true, true, false, _) => Answer,
        (0 | 3, true, false, true, _) => Alias,
        (3, true, false, false, _) => NameError,
        (0, true, false, false, _) if soa || (empty_answer && !has_ns) => NoData,
        (0, false, false, false, false) if has_ns => Referral,
        _ => Retry,
    }
}

pub(crate) fn matches(name: NameRef<'_>, expected: &Name) -> bool {
    let mut labels = expected.labels();
    for part in name.labels() {
        if !labels
            .next()
            .is_some_and(|other| part.eq_ignore_ascii_case(other))
        {
            return false;
        }
    }
    labels.next().is_none()
}

pub fn accept_glue(parent: &Name, target: &Name, owner: NameRef<'_>) -> bool {
    within(target, parent) && matches(owner, target)
}

// Apply to learned destinations. Explicitly configured root addresses are trusted.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a >= 224
                || v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_documentation()
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (18..=19).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 88 && c == 99))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x3fff && b < 0x1000) // RFC 9637 §6 documentation prefix
                && !(a == 0x2001 && (b == 0xdb8 || b < 0x200))
        }
    }
}

/// RFC 4035 §3.1.4.1. A DS RRset belongs to the parent side of the cut.
/// The caller has already established the candidate is an ancestor.
pub fn eligible_cut(qtype: u16, query_len: usize, zone_len: usize) -> bool {
    zone_len < query_len || (qtype != 43 && zone_len == query_len)
}

/// Evidence for a short zone outage (RFC 9520 §3.3). Only a complete,
/// fresh address set can establish that *all* servers failed to respond.
#[derive(Clone, Copy, Debug, Default)]
pub struct Reachability {
    remaining: usize,
}

impl Reachability {
    pub fn new(complete: bool, count: usize) -> Self {
        Self {
            remaining: if complete { count } else { 0 },
        }
    }

    /// Record exactly one distinct candidate. A response, skipped address or
    /// local error rules out a zone-wide conclusion for this set.
    pub fn record(&mut self, unresponsive: bool) -> bool {
        if !unresponsive || self.remaining == 0 {
            self.remaining = 0;
            return false;
        }
        self.remaining -= 1;
        self.remaining == 0
    }
}
