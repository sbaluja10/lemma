mod opcode;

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

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: [u8; 12] = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 3, 0, 4];

    #[test]
    fn reads_six_fields_in_network_order() {
        assert_eq!(
            parse_header(&HEADER),
            Some(Header {
                id: 0x1234,
                flags: 0x8180,
                questions: 1,
                answers: 2,
                authorities: 3,
                additionals: 4,
            })
        );
    }

    #[test]
    fn rejects_every_short_prefix() {
        for length in 0..12 {
            assert_eq!(parse_header(&HEADER[..length]), None);
        }
    }

    #[test]
    fn ignores_bytes_after_the_header() {
        let mut message = HEADER.to_vec();
        message.extend_from_slice(&[3, b'w', b'w', b'w']);
        assert_eq!(parse_header(&message), parse_header(&HEADER));
    }
}
