//! Decide what validated DNS sections mean before scheduling any more work.
use crate::{
    answer::{own, Status, Value},
    policy::{self, matches, Action},
    Header, Name, Question, Rdata, Record,
};

pub(crate) enum Decision {
    Complete(Status, Vec<Value>, u32),
    Alias(Box<Name>, u32),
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
    for rr in answers.filter(|rr| rr.class == 1 && matches(rr.owner, name)) {
        if let Rdata::Cname(target) = rr.data {
            let target = own(target);
            if alias.as_ref().is_some_and(|prior| *prior != target) {
                return None;
            }
            alias = Some(target);
        }
        if rr.data.kind() == qtype {
            records.push(rr.data.retained());
        } else if rr.data.kind() != 5 {
            continue;
        }
        lifetime = lifetime.min(policy::ttl(rr.ttl));
    }
    let mut negative = None;
    let mut has_ns = false;
    for rr in authorities.filter(|rr| rr.class == 1) {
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
