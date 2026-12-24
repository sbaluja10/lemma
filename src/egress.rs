//! Local, default-deny authorization for sandbox destinations.
//! The caller authenticates identities and enforces decisions outside the guest.
//! Name permission alone never authorizes a supplied IP or an established flow.
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, RwLock},
};

/// An invalid entry rejects the entire new policy.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidRule(pub usize);

impl std::fmt::Display for InvalidRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid egress rule at index {}", self.0)
    }
}
impl std::error::Error for InvalidRule {}

#[derive(Default)]
struct Ranges(Vec<(u128, u128)>);

pub(crate) fn interval(ip: u128, prefix: u8, width: u8) -> (u128, u128) {
    let host = u128::MAX
        .checked_shr(128 - u32::from(width - prefix))
        .unwrap_or(0);
    (ip & !host, ip | host)
}

impl Ranges {
    // Merge overlaps so only the last start at or before the address can match.
    fn finish(&mut self) {
        self.0.sort_unstable();
        self.0.dedup_by(|next, prev| {
            if next.0 <= prev.1 {
                prev.1 = prev.1.max(next.1);
                true
            } else {
                false
            }
        });
    }

    fn contains(&self, ip: u128) -> bool {
        let i = self.0.partition_point(|&(start, _)| start <= ip);
        i > 0 && ip <= self.0[i - 1].1
    }
}

// ASCII hostnames only. Numeric final labels (including legacy hexadecimal
// IPv4 forms) must never grant raw IP access through a wildcard.
fn hostname(raw: &str) -> Option<&str> {
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.len() > 253 {
        return None;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    let last = host.rsplit('.').next()?;
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(host)
}

/// Immutable allowlist. Share a compiled policy across identities using Arc.
#[derive(Default)]
pub struct Policy {
    exact: HashSet<String>,
    suffixes: HashSet<String>,
    v4: Ranges,
    v6: Ranges,
}
impl Policy {
    /// Accept ASCII hosts, leading `*.` (including the apex), IPs and CIDRs.
    /// CIDR host bits are masked. Mapped IPv6 literals use IPv4 rules.
    pub fn compile(rules: &[&str]) -> Result<Self, InvalidRule> {
        let mut policy = Self::default();
        for (index, &rule) in rules.iter().enumerate() {
            let bad = || InvalidRule(index);
            let (addr, bits) = rule
                .split_once('/')
                .map_or((rule, None), |(a, b)| (a, Some(b)));
            if let Ok(ip) = addr.parse::<IpAddr>() {
                let (ranges, value, width) = match ip {
                    IpAddr::V4(a) => (&mut policy.v4, u32::from(a) as u128, 32),
                    IpAddr::V6(a) if a.to_ipv4_mapped().is_some() => {
                        if bits.is_some() {
                            return Err(bad());
                        }
                        (
                            &mut policy.v4,
                            u32::from(a.to_ipv4_mapped().unwrap()) as u128,
                            32,
                        )
                    }
                    IpAddr::V6(a) => (&mut policy.v6, u128::from(a), 128),
                };
                let prefix = match bits {
                    None => width,
                    Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
                        s.parse::<u8>().map_err(|_| bad())?
                    }
                    _ => return Err(bad()),
                };
                if prefix > width {
                    return Err(bad());
                }
                ranges.0.push(interval(value, prefix, width));
            } else {
                let (set, h) = match rule.strip_prefix("*.") {
                    Some(h) => (&mut policy.suffixes, h),
                    None => (&mut policy.exact, rule),
                };
                set.insert(hostname(h).ok_or_else(bad)?.to_ascii_lowercase());
            }
        }
        policy.v4.finish();
        policy.v6.finish();
        Ok(policy)
    }

    /// Pure name decision. No DNS, I/O or heap allocation.
    pub fn allows_domain(&self, host: &str) -> bool {
        let Some(host) = hostname(host) else {
            return false;
        };
        let mut buf = [0; 253];
        let bytes = &mut buf[..host.len()];
        bytes.copy_from_slice(host.as_bytes());
        bytes.make_ascii_lowercase();
        let mut name = std::str::from_utf8(bytes).expect("validated ASCII");
        if self.exact.contains(name) {
            return true;
        }
        while !self.suffixes.is_empty() {
            if self.suffixes.contains(name) {
                return true;
            }
            let Some((_, rest)) = name.split_once('.') else {
                break;
            };
            name = rest;
        }
        false
    }

    /// Pure address decision, independent of domain rules.
    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => self.v4.contains(u32::from(a) as u128),
            IpAddr::V6(a) => self.v6.contains(u128::from(a)),
        }
    }
}

type Shard = RwLock<HashMap<u64, Arc<Policy>>>;
/// Thread-safe mapping from trusted sandbox IDs to policies. Missing IDs deny.
/// Updates affect subsequent checks. Revoking existing sockets is up to the host.
pub struct Egress {
    shards: [Shard; 64],
}
impl Default for Egress {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
        }
    }
}
impl Egress {
    fn shard(&self, id: u64) -> &Shard {
        &self.shards[id as usize % self.shards.len()]
    }
    /// Atomically install or replace all rules for one ID.
    pub fn set(&self, id: u64, policy: Arc<Policy>) {
        let old = self
            .shard(id)
            .write()
            .expect("policy writer panicked")
            .insert(id, policy);
        drop(old);
    }
    /// Revoke access before releasing an identity.
    pub fn remove(&self, id: u64) {
        let old = self
            .shard(id)
            .write()
            .expect("policy writer panicked")
            .remove(&id);
        drop(old);
    }
    fn check(&self, id: u64, check: impl FnOnce(&Policy) -> bool) -> bool {
        let Ok(map) = self.shard(id).read() else {
            return false;
        };
        map.get(&id).is_some_and(|p| check(p))
    }
    pub fn allows_domain(&self, id: u64, host: &str) -> bool {
        self.check(id, |p| p.allows_domain(host))
    }
    pub fn allows_ip(&self, id: u64, ip: IpAddr) -> bool {
        self.check(id, |p| p.allows_ip(ip))
    }
}

impl Egress {
    /// Open a named TCP connection using a host-resolved, pinned endpoint.
    /// The trusted caller must resolve the name itself, choose the port and
    /// bind the application protocol (e.g. TLS server name) to the same host.
    /// Never accept a guest-supplied name/address association.
    ///
    /// Both permissions must hold in one policy version. The check is the
    /// authorization point. Later revocation does not cancel an in-flight dial.
    pub fn connect_tcp(
        &self,
        id: u64,
        host: &str,
        endpoint: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        if !self.check(id, |p| p.allows_domain(host) && p.allows_ip(endpoint.ip())) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        // No shard lock held during network I/O. Never resolve again here.
        std::net::TcpStream::connect_timeout(&endpoint, timeout)
    }
}
