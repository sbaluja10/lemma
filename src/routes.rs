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
        if self.capacity == 0 || expires <= Instant::now() {
            return;
        }
        let key = zone.as_wire().to_ascii_lowercase().into_boxed_slice();
        let mut entries = self.entries.lock().unwrap();
        // An older failed lookup cannot displace a fresh success, or
        // extend an already published failure while it is still active.
        if server.is_none()
            && entries
                .get(&key)
                .is_some_and(|r| Instant::now() < r.expires)
        {
            return;
        }
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            let victim = entries.keys().next().unwrap().clone();
            entries.remove(&victim);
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
