//! Bounded hints for finding an authority. Never serve these as answers.
use crate::Name;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

struct Route {
    zone: Name,
    server: IpAddr,
    expires: Instant,
}

pub(crate) struct Routes {
    capacity: usize,
    entries: Mutex<HashMap<Box<[u8]>, Route>>,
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
    pub fn closest(&self, name: &Name) -> Option<(Name, IpAddr)> {
        if self.capacity == 0 {
            return None;
        }
        let mut key = [0; 255];
        let wire = name.as_wire();
        key[..wire.len()].copy_from_slice(wire);
        key[..wire.len()].make_ascii_lowercase();
        let mut suffix = &key[..wire.len()];
        let mut entries = self.entries.lock().unwrap();
        let now = Instant::now();
        while suffix[0] != 0 {
            if let Some(route) = entries.get(suffix) {
                if now < route.expires {
                    return Some((route.zone.clone(), route.server));
                }
                entries.remove(suffix);
            }
            suffix = &suffix[1 + usize::from(suffix[0])..];
        }
        None
    }

    /// Publish only after this endpoint supplied a usable answer or a closer cut.
    pub fn remember(&self, zone: &Name, server: IpAddr, expires: Instant) {
        if self.capacity == 0 || expires <= Instant::now() {
            return;
        }
        let key = zone.as_wire().to_ascii_lowercase().into_boxed_slice();
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= self.capacity && !entries.contains_key(&key) {
            let victim = entries.keys().next().unwrap().clone();
            entries.remove(&victim);
        }
        entries.insert(
            key,
            Route {
                zone: zone.clone(),
                server,
                expires,
            },
        );
    }
}
