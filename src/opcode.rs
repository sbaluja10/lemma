/// The four-bit DNS operation code (RFC 1035 §4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opcode(u8);

/// The supplied value does not fit in four bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidOpcode(pub u8);

impl Opcode {
    /// Accepts all four-bit values, including unassigned operation codes.
    pub fn new(value: u8) -> Result<Self, InvalidOpcode> {
        if value > 15 {
            return Err(InvalidOpcode(value));
        }
        Ok(Self(value))
    }

    pub fn value(self) -> u8 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_all_four_bit_values() {
        for value in 0..=15 {
            assert_eq!(Opcode::new(value).unwrap().value(), value);
        }
    }

    #[test]
    fn rejects_every_larger_byte() {
        for value in 16..=u8::MAX {
            assert_eq!(Opcode::new(value), Err(InvalidOpcode(value)));
        }
    }
}
