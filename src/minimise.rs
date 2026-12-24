//! Bounded query-name minimisation using RFC 9156 §§2.1–2.3.
use crate::Name;

const SINGLE: usize = 4;
const LIMIT: usize = 10;

/// The first four rounds expose one label each. Thereafter divide hidden
/// labels across the remaining rounds, leaving the larger groups until last.
pub(crate) fn advance(total: usize, known: usize, round: usize) -> usize {
    if known >= total || round >= LIMIT {
        return total;
    }
    let step = if round < SINGLE {
        1
    } else {
        ((total - known) / (LIMIT - round)).max(1)
    };
    known + step
}

/// Only strict suffixes are probes. The final query always uses the
/// caller's name and type, including a DS query to the parent.
pub(crate) fn probe(name: &Name, zone: &Name, seen: usize, round: usize) -> Option<(Name, usize)> {
    let total = name.labels().count();
    let known = seen.max(zone.labels().count());
    let next = advance(total, known, round);
    if next == total {
        return None;
    }
    let suffix =
        Name::from_labels(name.labels().skip(total - next)).expect("suffix of a validated name");
    Some((suffix, next))
}
