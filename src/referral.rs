//! Convert parsed NS and glue records into candidates before any network I/O.
use crate::{answer::own, policy, special, Name, Rdata, Record};
use std::net::IpAddr;

const MAX_SERVERS: usize = 32;

pub(crate) struct Referral {
    pub zone: Name,
    pub servers: Vec<IpAddr>,
    pub external: Vec<(Name, u16)>,
    pub reachability: policy::Reachability,
    pub ttl: u32,
}

/// True when this address is present after admission, including duplicates.
pub(crate) fn add_server(allow_private: bool, servers: &mut Vec<IpAddr>, ip: IpAddr) -> bool {
    if !allow_private && !policy::public(ip) {
        return false;
    }
    if !servers.contains(&ip) {
        if servers.len() == MAX_SERVERS {
            return false;
        }
        servers.push(ip);
    }
    true
}

pub(crate) fn select<'a>(
    authorities: impl Iterator<Item = Record<'a>>,
    additionals: impl Iterator<Item = Record<'a>>,
    name: &Name,
    qtype: u16,
    zone: &Name,
    allow_private: bool,
    forward_private_zones: bool,
) -> Option<Referral> {
    let cut = authority(authorities, name, qtype, zone, forward_private_zones)?;
    destinations(cut, additionals, zone, allow_private)
}

pub(crate) struct Authority {
    pub zone: Name,
    pub targets: Vec<Name>,
    pub ttl: u32,
    pub complete: bool,
}

pub(crate) fn authority<'a>(
    authorities: impl Iterator<Item = Record<'a>>,
    name: &Name,
    qtype: u16,
    zone: &Name,
    forward_private_zones: bool,
) -> Option<Authority> {
    let mut child = None;
    let mut targets = Vec::new();
    let mut complete = true;
    let mut ttl = u32::MAX;
    for rr in authorities {
        if rr.class != 1 {
            continue;
        }
        let Rdata::Ns(ns) = rr.data else { continue };
        let owner = own(rr.owner);
        if !policy::closer(name, zone, &owner) || child.as_ref().is_some_and(|n| *n != owner) {
            return None;
        }
        ttl = ttl.min(policy::ttl(rr.ttl));
        child = Some(owner);
        let target = own(ns);
        // Never let an NS name bypass local policy via supplied glue.
        if targets.contains(&target) {
            continue;
        }
        if targets.len() >= MAX_SERVERS
            || special::lookup(&target, 1, forward_private_zones).is_some()
        {
            complete = false;
            continue;
        }
        targets.push(target);
    }
    let zone = child?;
    if !policy::eligible_cut(qtype, name.as_wire().len(), zone.as_wire().len()) {
        return None;
    }
    Some(Authority {
        zone,
        targets,
        ttl,
        complete,
    })
}

// A delegation is complete only when every target has an admitted
// address and none needs recursion.
pub(crate) fn destinations<'a>(
    cut: Authority,
    additionals: impl Iterator<Item = Record<'a>>,
    parent: &Name,
    allow_private: bool,
) -> Option<Referral> {
    let Authority {
        zone,
        targets,
        mut ttl,
        mut complete,
    } = cut;
    let mut external = Vec::new();
    for ns in &targets {
        if !policy::within(ns, &zone) {
            external.push((ns.clone(), 1));
        }
    }
    let mut servers = Vec::new();
    let mut covered = [false; MAX_SERVERS];
    for rr in additionals {
        if rr.class != 1 {
            continue;
        }
        let ip = match rr.data {
            Rdata::A(addr) => IpAddr::from(*addr),
            Rdata::Aaaa(addr) => IpAddr::from(*addr),
            _ => continue,
        };
        if let Some(index) = targets
            .iter()
            .position(|ns| policy::accept_glue(parent, ns, rr.owner))
        {
            ttl = ttl.min(policy::ttl(rr.ttl));
            if add_server(allow_private, &mut servers, ip) {
                covered[index] = true;
            } else {
                complete = false;
            }
        }
    }
    if servers.is_empty() && external.is_empty() {
        return None;
    }
    complete &= external.is_empty() && covered[..targets.len()].iter().all(|&ok| ok);
    let reachability = policy::Reachability::new(complete, servers.len());
    servers.reverse();
    Some(Referral {
        zone,
        servers,
        external,
        reachability,
        ttl,
    })
}
