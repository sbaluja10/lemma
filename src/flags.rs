use crate::{BaseRcode, Opcode};

/// The second DNS header word. RFC 1035 numbers its bits from the left.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Flags {
    pub is_response: bool,
    pub opcode: Opcode,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub reserved: bool,
    pub authentic_data: bool,
    pub checking_disabled: bool,
    pub response_code: BaseRcode,
}

/// A non-fatal observation about an incoming header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderDiagnostic {
    ReservedBitInResponse,
}

impl Flags {
    /// Decode every bit, including unassigned codes and the reserved Z bit.
    pub fn from_bits(bits: u16) -> Self {
        let opcode = ((bits >> 11) & 0x0f) as u8;
        let rcode = (bits & 0x0f) as u8;
        Self {
            is_response: bits & 0x8000 != 0,
            opcode: Opcode::new(opcode).expect("masked to four bits"),
            authoritative: bits & 0x0400 != 0,
            truncated: bits & 0x0200 != 0,
            recursion_desired: bits & 0x0100 != 0,
            recursion_available: bits & 0x0080 != 0,
            reserved: bits & 0x0040 != 0,
            authentic_data: bits & 0x0020 != 0,
            checking_disabled: bits & 0x0010 != 0,
            response_code: BaseRcode::new(rcode).expect("masked to four bits"),
        }
    }

    /// Encode the complete word, preserving Z for lossless replay.
    pub fn to_bits(self) -> u16 {
        (u16::from(self.is_response) << 15)
            | (u16::from(self.opcode.value()) << 11)
            | (u16::from(self.authoritative) << 10)
            | (u16::from(self.truncated) << 9)
            | (u16::from(self.recursion_desired) << 8)
            | (u16::from(self.recursion_available) << 7)
            | (u16::from(self.reserved) << 6)
            | (u16::from(self.authentic_data) << 5)
            | (u16::from(self.checking_disabled) << 4)
            | u16::from(self.response_code.value())
    }

    /// Ignore Z in queries. Report it without rejecting a response.
    pub fn diagnostic(self) -> Option<HeaderDiagnostic> {
        if self.is_response && self.reserved {
            Some(HeaderDiagnostic::ReservedBitInResponse)
        } else {
            None
        }
    }
}
