//! Bounded hints for finding an authority. Never serve these as answers.
use crate::{policy, Name};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) struct Route {
    pub zone: Name,
    /// None records a short outage, never a negative DNS answer.
    pub server: Option<IpAddr>,
    expires: Instant,
}

pub(crate) struct Routes {
    capacity: usize,
    entries: Mutex<HashMap<Box<[u8]>, Arc<Route>>>,
}

/// Candidates for an already folded, expanded wire name. Each item
/// begins at a label boundary. Root hints are managed separately.
pub(crate) fn ancestors(mut suffix: &[u8], qtype: u16) -> impl Iterator<Item = &[u8]> {
    let full_len = suffix.len();
    std::iter::from_fn(move || {
        while suffix[0] != 0 {
            let candidate = suffix;
            suffix = &suffix[1 + usize::from(suffix[0])..];
            if policy::eligible_cut(qtype, full_len, candidate.len()) {
                return Some(candidate);
            }
        }
        None
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Update {
    Skip,
    Store,
    EvictAndStore,
}

// Evaluate freshness under the map lock. A failure must neither displace
// a live successful route nor prolong an outage that is already visible.
pub(crate) fn update<T: Ord>(
    now: T,
    expires: T,
    outage: bool,
    existing: Option<T>,
    occupied: usize,
    capacity: usize,
) -> Update {
    if capacity == 0 || expires <= now || (outage && existing.as_ref().is_some_and(|e| e > &now)) {
        Update::Skip
    } else if occupied >= capacity && existing.is_none() {
        Update::EvictAndStore
    } else {
        Update::Store
    }
}

impl Routes {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// The first match is the longest ancestor. Length octets are at most 63
    /// so ASCII folding changes only label payloads.
    pub fn closest(&self, name: &Name, qtype: u16) -> Option<Arc<Route>> {
        if self.capacity == 0 {
            return None;
        }
        let mut key = [0; 255];
        let wire = name.as_wire();
        key[..wire.len()].copy_from_slice(wire);
        key[..wire.len()].make_ascii_lowercase();
        let mut entries = self.entries.lock().unwrap();
        let now = Instant::now();
        for suffix in ancestors(&key[..wire.len()], qtype) {
            if let Some(route) = entries.get(suffix) {
                if now < route.expires {
                    return Some(Arc::clone(route));
                }
                entries.remove(suffix);
            }
        }
        None
    }

    /// An older lookup must not discard a concurrently refreshed route.
    pub fn forget(&self, failed: &Arc<Route>) {
        let key = failed.zone.as_wire().to_ascii_lowercase();
        let mut entries = self.entries.lock().unwrap();
        if entries
            .get(key.as_slice())
            .is_some_and(|route| Arc::ptr_eq(route, failed))
        {
            entries.remove(key.as_slice());
        }
    }

    /// Publish only after this endpoint supplied a usable answer or a closer cut.
    pub fn remember(&self, zone: &Name, server: IpAddr, expires: Instant) {
        self.store(zone, Some(server), expires);
    }

    pub fn unavailable(&self, zone: &Name) {
        self.store(zone, None, Instant::now() + Duration::from_secs(1));
    }

    fn store(&self, zone: &Name, server: Option<IpAddr>, expires: Instant) {
        if self.capacity == 0 {
            return;
        }
        let key = zone.as_wire().to_ascii_lowercase().into_boxed_slice();
        let mut entries = self.entries.lock().unwrap();
        match update(
            Instant::now(),
            expires,
            server.is_none(),
            entries.get(&key).map(|r| r.expires),
            entries.len(),
            self.capacity,
        ) {
            Update::Skip => return,
            Update::Store => {}
            Update::EvictAndStore => {
                let victim = entries.keys().next().unwrap().clone();
                entries.remove(&victim);
            }
        }
        entries.insert(
            key,
            Arc::new(Route {
                zone: zone.clone(),
                server,
                expires,
            }),
        );
    }
}
