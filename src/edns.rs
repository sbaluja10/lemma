//! EDNS(0) transaction metadata, RFC 6891 §§6–7.
use crate::{message, Message, MessageError, Rdata, Record};

pub(crate) const PAYLOAD: u16 = 1232;
const OPT: u16 = 41;

// Root owner, type OPT, advertised size, zero TTL and empty RDATA.
pub(crate) const REQUEST: [u8; 11] = {
    let [kind_hi, kind_lo] = OPT.to_be_bytes();
    let [hi, lo] = PAYLOAD.to_be_bytes();
    [0, kind_hi, kind_lo, hi, lo, 0, 0, 0, 0, 0, 0]
};

/// Every option consists of a two-byte code, two-byte length, and payload.
/// The base transport requests no options and ignores unknown option data.
pub(crate) fn valid_options(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let [_, _, high, low, rest @ ..] = bytes else {
            return false;
        };
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        let Some(next) = rest.get(len..) else {
            return false;
        };
        bytes = next;
    }
    true
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Accept,
    RetryPlain,
    Reject,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Metadata {
    extended: Option<u8>,
}

impl Metadata {
    pub(crate) fn present(self) -> bool {
        self.extended.is_some()
    }

    pub(crate) fn code(self, base: crate::BaseRcode) -> u16 {
        (u16::from(self.extended.unwrap_or(0)) << 4) | u16::from(base.value())
    }

    pub(crate) fn reply(self, requested: bool, base: crate::BaseRcode) -> Reply {
        match (requested, self.present(), base.value()) {
            (false, true, _) => Reply::Reject,
            (true, false, 1) => Reply::RetryPlain,
            _ => Reply::Accept,
        }
    }

    pub(crate) fn observe(&mut self, additional: bool, rr: Record<'_>) -> Result<(), MessageError> {
        let Rdata::Unknown { kind: OPT, bytes } = rr.data else {
            return Ok(());
        };
        if !additional
            || self.present()
            || rr.owner.labels().next().is_some()
            || !valid_options(bytes)
        {
            return Err(MessageError::InvalidData);
        }
        // The response version advertises the responder's highest supported
        // version. Its wire format is limited to our request version (§6.1.3).
        self.extended = Some((rr.ttl >> 24) as u8);
        Ok(())
    }
}

pub(crate) fn parse(packet: &[u8]) -> Result<(Message<'_>, Metadata), MessageError> {
    let mut metadata = Metadata::default();
    let message =
        message::parse_with_records(packet, |additional, rr| metadata.observe(additional, rr))?;
    Ok((message, metadata))
}

/// Reject extended errors before the resolver interprets the base RCODE.
/// The transport handles legacy fallback before reaching this boundary.
pub(crate) fn parse_supported(packet: &[u8]) -> Option<Message<'_>> {
    let (message, metadata) = parse(packet).ok()?;
    (metadata.code(message.header().flags.response_code) <= 15).then_some(message)
}
