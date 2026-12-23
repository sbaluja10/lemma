/// The low four bits of a DNS response code (RFC 1035 §4.1.1, RFC 6891 §6.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BaseRcode(u8);

/// The supplied value does not fit in the DNS header's RCODE field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidBaseRcode(pub u8);

impl BaseRcode {
    /// Accepts all four-bit values without truncating extended response codes.
    pub fn new(value: u8) -> Result<Self, InvalidBaseRcode> {
        if value > 15 {
            return Err(InvalidBaseRcode(value));
        }
        Ok(Self(value))
    }

    pub fn value(self) -> u8 {
        self.0
    }
}
