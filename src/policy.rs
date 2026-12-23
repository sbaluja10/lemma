//! Pure decisions shared by iterative resolution and the Kani harnesses.
use crate::Name;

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
    while wire.len() > suffix.len() {
        wire = &wire[1 + usize::from(wire[0])..];
    }
    wire.eq_ignore_ascii_case(suffix)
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
pub fn decide(rcode: u8, authoritative: bool, answer: bool, alias: bool, soa: bool) -> Action {
    use self::Action::*;
    match (rcode, authoritative, answer, alias, soa) {
        (0, true, true, false, _) => Answer,
        (0 | 3, true, false, true, _) => Alias,
        (3, true, false, false, _) => NameError,
        (0, true, false, false, true) => NoData,
        (0, false, false, false, false) => Referral,
        _ => Retry,
    }
}
