//! Bounded query-name minimisation using RFC 9156 §§2–3.
use crate::Name;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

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

/// Disclosure belongs to a particular authority. Alternative parents
/// keep their own state when a child receives a referral.
#[derive(Clone, Copy, Default)]
pub(crate) struct Progress {
    pub seen: usize,
    pub round: usize,
}

impl Progress {
    pub(crate) fn next(self, total: usize, zone: usize) -> usize {
        advance(total, self.seen.max(zone), self.round)
    }

    // Called only after a strict suffix probe (rounds 0 through 8).
    pub(crate) fn advance_here(self, seen: usize) -> Self {
        Self {
            seen,
            round: self.round + 1,
        }
    }

    pub(crate) fn delegated(self, probed: bool) -> Self {
        Self {
            seen: 0,
            round: self.round + usize::from(probed),
        }
    }

    /// Only strict suffixes are probes. The final query always uses the
    /// caller's name and type, including a DS query to the parent.
    pub(crate) fn probe(self, name: &Name, zone: &Name) -> Option<(Name, usize)> {
        let total = name.labels().count();
        let next = self.next(total, zone.labels().count());
        if next == total {
            return None;
        }
        let suffix = Name::from_labels(name.labels().skip(total - next))
            .expect("suffix of a validated name");
        Some((suffix, next))
    }
}

/// Only an intermediate question hides the requested type.
pub(crate) fn question<'a>(
    name: &'a Name,
    qtype: u16,
    probe: Option<&'a (Name, usize)>,
) -> (&'a Name, u16) {
    match probe {
        Some((suffix, _)) => (suffix, 1),
        None => (name, qtype),
    }
}

// RFC 9156 §3 steps 5 and 6c. A previous authoritative NOERROR probe
// lets the same authority advance one step. It never answers a lookup.
pub(crate) struct Hint<T> {
    pub zone: Name,
    pub server: IpAddr,
    pub expires: T,
}

impl<T: Ord> Hint<T> {
    pub(crate) fn usable(&self, zone: &Name, server: IpAddr, now: T) -> bool {
        now < self.expires && server == self.server && self.zone == *zone
    }
}

#[derive(Default)]
pub(crate) struct ProbeCache(Mutex<HashMap<Name, Hint<Instant>>>);

impl ProbeCache {
    pub(crate) fn known(&self, suffix: &Name, zone: &Name, server: IpAddr) -> bool {
        let cache = self.0.lock().unwrap();
        cache
            .get(suffix)
            .is_some_and(|hint| hint.usable(zone, server, Instant::now()))
    }

    pub(crate) fn remember(&self, suffix: &Name, hint: Hint<Instant>, capacity: usize) {
        let mut cache = self.0.lock().unwrap();
        if capacity == 0 || hint.expires <= Instant::now() {
            return;
        }
        if cache.len() >= capacity && !cache.contains_key(suffix) {
            let victim = cache.keys().next().unwrap().clone();
            cache.remove(&victim);
        }
        cache.insert(suffix.clone(), hint);
    }
}
