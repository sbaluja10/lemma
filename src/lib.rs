mod base_rcode;
mod opcode;

pub use base_rcode::{BaseRcode, InvalidBaseRcode};
pub use opcode::{InvalidOpcode, Opcode};

/// The six 16-bit fields at the start of a DNS message.
#[derive(Debug, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub questions: u16,
    pub answers: u16,
    pub authorities: u16,
    pub additionals: u16,
}

/// Read the header only. Return None if the message is too short.
pub fn parse_header(message: &[u8]) -> Option<Header> {
    if message.len() < 12 {
        return None;
    }

    Some(Header {
        id: u16::from_be_bytes([message[0], message[1]]),
        flags: u16::from_be_bytes([message[2], message[3]]),
        questions: u16::from_be_bytes([message[4], message[5]]),
        answers: u16::from_be_bytes([message[6], message[7]]),
        authorities: u16::from_be_bytes([message[8], message[9]]),
        additionals: u16::from_be_bytes([message[10], message[11]]),
    })
}
