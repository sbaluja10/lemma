//! Decide what validated DNS sections mean before scheduling any more work.
use crate::{
    answer::{own, Status, Value},
    policy::{self, matches, Action},
    Header, Name, Question, Rdata, Record,
};

pub(crate) enum Decision {
    Complete(Status, Vec<Value>, u32),
    Alias(Box<Name>, u32),
    Dname(Box<Name>, u32),
    TooLong,
    Referral,
}

/// Requires a supported query type and the original sections of one message.
/// Lifetimes are relative to receipt, in seconds. None means try another server.
pub(crate) fn classify<'a>(
    header: Header,
    q: Question<'a>,
    answers: impl Iterator<Item = Record<'a>>,
    authorities: impl Iterator<Item = Record<'a>>,
    name: &Name,
    qtype: u16,
    zone: &Name,
) -> Option<Decision> {
    let flags = header.flags;
    if !flags.is_response || flags.truncated || flags.opcode.value() != 0 || header.questions != 1 {
        return None;
    }
    if q.qclass != 1 || q.qtype != qtype || !matches(q.name, name) {
        return None;
    }
    let mut records = Vec::new();
    let mut lifetime = u32::MAX;
    let mut alias = None;
    let mut redirect = None;
    let mut ordinary_data = false;
    let mut direct_dname = false;
    for rr in answers {
        if rr.class != 1 {
            continue;
        }
        let exact = matches(rr.owner, name);
        if let Rdata::Dname(target) = rr.data {
            if exact {
                if direct_dname {
                    return None;
                }
                direct_dname = true;
            } else {
                let owner = own(rr.owner);
                if !policy::within(&owner, zone) {
                    continue;
                }
                let replacement = name.substitute(&owner, &own(target));
                if matches!(replacement, Ok(None)) {
                    continue;
                }
                if redirect.is_some() {
                    return None;
                }
                redirect = Some(replacement);
                lifetime = lifetime.min(policy::ttl(rr.ttl));
                continue;
            }
        }
        if !exact {
            continue;
        }

        if let Rdata::Cname(target) = rr.data {
            if let Some(prior) = &alias {
                if !matches(target, prior) {
                    return None;
                }
            } else {
                alias = Some(own(target));
            }
        }
        // RFC 2181 §10.1 and RFC 4035 §2.5. Even unrequested data
        // at this owner can contradict a CNAME. Allow DNSSEC companions
        // SIG, KEY, NXT, RRSIG and NSEC without authenticating them.
        let kind = rr.data.kind();
        ordinary_data |= !matches!(kind, 5 | 24 | 25 | 30 | 46 | 47);
        if kind == qtype {
            // Allocate only at the first match. Limit the initial reservation
            // because the answer count includes unrelated records.
            if records.is_empty() {
                records = Vec::with_capacity(usize::from(header.answers).min(16));
            }
            records.push(rr.data.retained());
        } else if kind != 5 {
            continue;
        }
        lifetime = lifetime.min(policy::ttl(rr.ttl));
    }
    // An NXDOMAIN following an alias can describe the target, but
    // ordinary data at the question owner contradicts name-wide absence.
    if ordinary_data && (alias.is_some() || redirect.is_some() || flags.response_code.value() == 3)
    {
        return None;
    }
    if let Some(replacement) = redirect {
        if qtype != 5 && !records.is_empty() {
            return None;
        }
        return dname(flags, replacement, alias.as_ref(), lifetime);
    }
    // RFC 6672 §3.4 discourages caching an unvalidated DNAME RR.
    if direct_dname && qtype == 39 {
        lifetime = 0;
    }
    let mut negative = None;
    let mut has_ns = false;
    for rr in authorities {
        if rr.class != 1 {
            continue;
        }
        has_ns |= matches!(rr.data, Rdata::Ns(_));
        // An alias response may include negative evidence for its target.
        // Resolve that target independently in its own zone.
        if alias.is_some() {
            continue;
        }
        if let Rdata::Soa(soa) = rr.data {
            let owner = own(rr.owner);
            if !policy::within(&owner, zone) || !policy::within(name, &owner) || negative.is_some()
            {
                return None;
            }
            // The SOA establishes that its apex exists. For DS, a
            // child-only server can legitimately deny data at its apex
            // without saying anything about the parent (RFC 4035 §3.1.4.1).
            // The suffix check above makes equal wire lengths exact.
            let len = name.as_wire().len();
            if records.is_empty()
                && owner.as_wire().len() == len
                && (flags.response_code.value() == 3 || (qtype == 43 && len > 1))
            {
                return None;
            }
            negative = Some(policy::negative_ttl(rr.ttl, soa.minimum));
        }
    }
    let action = policy::decide(
        flags.response_code.value(),
        flags.authoritative,
        !records.is_empty(),
        alias.is_some() && qtype != 5,
        negative.is_some(),
        has_ns,
        header.answers == 0,
    );
    let status = match action {
        Action::Answer => Status::Positive,
        Action::Alias => return Some(Decision::Alias(Box::new(alias?), lifetime)),
        Action::NoData => Status::NoData,
        Action::NameError => Status::NxDomain,
        Action::Referral => return Some(Decision::Referral),
        Action::Retry => return None,
    };
    if status != Status::Positive {
        lifetime = negative.unwrap_or(0);
    }
    Some(Decision::Complete(status, records, lifetime))
}

/// Evaluate the result of strict suffix substitution at a validated owner.
pub(crate) fn dname(
    flags: crate::Flags,
    replacement: Result<Option<Name>, crate::NameError>,
    alias: Option<&Name>,
    lifetime: u32,
) -> Option<Decision> {
    if !flags.authoritative {
        return None;
    }
    match (replacement, flags.response_code.value()) {
        (Ok(Some(target)), 0 | 3) if alias.is_none_or(|cname| *cname == target) => {
            Some(Decision::Dname(Box::new(target), lifetime))
        }
        (Err(crate::NameError::NameTooLong), 0 | 6) if alias.is_none() => Some(Decision::TooLong),
        _ => None,
    }
}
