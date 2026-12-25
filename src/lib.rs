mod base_rcode;
#[cfg(not(kani))]
mod edns;
mod flags;
mod message;
#[cfg(not(kani))]
mod minimise;
mod name;
mod opcode;
mod writer;

pub use base_rcode::{BaseRcode, InvalidBaseRcode};
pub use flags::{Flags, HeaderDiagnostic};
pub use message::{parse_message, Message, MessageError, NameRef, Question, Rdata, Record, Soa};
pub use name::{parse_name, Name, NameError, MAX_LABEL_LEN, MAX_NAME_LEN};
pub use opcode::{InvalidOpcode, Opcode};
pub use writer::write_message;

/// Size of the fixed header in octets (RFC 1035 §4.1.1).
pub const HEADER_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    HeaderTooShort { expected: usize, actual: usize },
}

impl std::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderTooShort { expected, actual } => {
                write!(f, "DNS header requires {expected} bytes, received {actual}")
            }
        }
    }
}

impl std::error::Error for HeaderError {}

/// The fixed DNS header. Counts describe the sections following it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: Flags,
    pub questions: u16,
    pub answers: u16,
    pub authorities: u16,
    pub additionals: u16,
}

impl Header {
    /// Start a standard single-question query with recursion disabled.
    pub fn query(id: u16) -> Self {
        Self {
            id,
            questions: 1,
            ..Self::default()
        }
    }

    /// Start a reply that echoes the query's question section.
    /// The caller supplies the response code, answer counts and server flags.
    pub fn response_to(query: &Self) -> Self {
        Self {
            id: query.id,
            questions: query.questions,
            flags: Flags {
                is_response: true,
                opcode: query.flags.opcode,
                recursion_desired: query.flags.recursion_desired,
                checking_disabled: query.flags.checking_disabled,
                ..Flags::default()
            },
            ..Self::default()
        }
    }

    /// Serialize exactly as stored, including the reserved bit.
    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut bytes = [0; HEADER_LEN];
        bytes[0..2].copy_from_slice(&self.id.to_be_bytes());
        bytes[2..4].copy_from_slice(&self.flags.to_bits().to_be_bytes());
        bytes[4..6].copy_from_slice(&self.questions.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.answers.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.authorities.to_be_bytes());
        bytes[10..12].copy_from_slice(&self.additionals.to_be_bytes());
        bytes
    }

    /// Serialize a new outgoing message with the reserved bit cleared.
    pub fn to_outgoing_bytes(mut self) -> [u8; HEADER_LEN] {
        self.flags.reserved = false;
        self.to_bytes()
    }
}

/// Decode only the fixed header. Section contents are outside this check.
#[inline]
pub fn parse_header(message: &[u8]) -> Result<Header, HeaderError> {
    if message.len() < HEADER_LEN {
        return Err(HeaderError::HeaderTooShort {
            expected: HEADER_LEN,
            actual: message.len(),
        });
    }

    Ok(Header {
        id: u16::from_be_bytes([message[0], message[1]]),
        flags: Flags::from_bits(u16::from_be_bytes([message[2], message[3]])),
        questions: u16::from_be_bytes([message[4], message[5]]),
        answers: u16::from_be_bytes([message[6], message[7]]),
        authorities: u16::from_be_bytes([message[8], message[9]]),
        additionals: u16::from_be_bytes([message[10], message[11]]),
    })
}

#[cfg(not(kani))]
mod answer;
#[cfg(not(kani))]
mod cache;
#[cfg(not(kani))]
mod iteration;
#[cfg(not(kani))]
mod limits;
#[cfg(not(kani))]
mod machine;
#[cfg(not(kani))]
mod policy;
#[cfg(not(kani))]
mod referral;
#[cfg(not(kani))]
mod resolver;
#[cfg(not(kani))]
mod response;
#[cfg(not(kani))]
mod roots;
#[cfg(not(kani))]
mod routes;
#[cfg(not(kani))]
mod special;
#[cfg(not(kani))]
pub mod transport;
#[cfg(not(kani))]
pub use answer::{Answer, Status, Value, ZoneInfo};
#[cfg(not(kani))]
pub use iteration::ResolveError;
#[cfg(not(kani))]
pub use resolver::{Config, Resolver};

#[cfg(not(kani))]
pub mod egress;

#[cfg(not(kani))]
pub mod diagnosis;
