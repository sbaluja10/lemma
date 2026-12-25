use crate::name::{extended_len, token, Token};
use crate::{parse_header, Header, HeaderError, Name, NameError, HEADER_LEN};
use std::convert::TryInto;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageError {
    Header(HeaderError),
    Name(NameError),
    TooManyQuestions,
    Truncated,
    InvalidData,
    TrailingBytes,
    BufferTooShort,
    FieldOverflow,
}

impl From<NameError> for MessageError {
    fn from(e: NameError) -> Self {
        Self::Name(e)
    }
}

impl std::fmt::Display for MessageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS message error: {self:?}")
    }
}
impl std::error::Error for MessageError {}

pub(crate) fn check_questions(header: Header) -> Result<(), MessageError> {
    if header.flags.opcode.value() == 0 && header.questions > 1 {
        Err(MessageError::TooManyQuestions)
    } else {
        Ok(())
    }
}

/// A validated absolute name. Label contents borrow the original bytes.
#[derive(Debug, Clone, Copy)]
pub struct NameRef<'a> {
    packet: &'a [u8],
    start: usize,
}

impl<'a> From<&'a Name> for NameRef<'a> {
    fn from(name: &'a Name) -> Self {
        Self {
            packet: name.as_wire(),
            start: 0,
        }
    }
}

impl<'a> NameRef<'a> {
    // Keep the 255-byte Name buffer out of subsequent symbolic execution.
    // Check the entire wire image, including case, before changing storage.
    // Matching bytes directly avoids a memcmp loop at unwind bound two.
    #[cfg(kani)]
    pub(crate) fn with_checked_wire(self, wire: &'a [u8]) -> Self {
        assert_eq!(self.start, 0);
        match (self.packet, wire) {
            ([0], [0]) => {}
            ([1, a, 0], [1, b, 0]) => assert_eq!(a, b),
            ([2, a, b, 0], [2, x, y, 0]) | ([1, a, 1, b, 0], [1, x, 1, y, 0]) => {
                assert_eq!(a, x);
                assert_eq!(b, y);
            }
            _ => panic!("unexpected proof fixture"),
        }
        Self {
            packet: wire,
            start: 0,
        }
    }

    pub fn labels(self) -> impl Iterator<Item = &'a [u8]> + Clone {
        let mut pos = self.start;
        std::iter::from_fn(move || loop {
            let len = self.packet[pos] as usize;
            match len {
                0 => return None,
                1..=63 => {
                    pos += 1;
                    let label = &self.packet[pos..pos + len];
                    pos += len;
                    return Some(label);
                }
                _ => pos = ((len & 63) << 8) | self.packet[pos + 1] as usize,
            }
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    pub name: NameRef<'a>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Record<'a> {
    pub owner: NameRef<'a>,
    pub class: u16,
    pub ttl: u32,
    pub data: Rdata<'a>,
}

#[derive(Debug, Clone, Copy)]
pub struct Soa<'a> {
    pub mname: NameRef<'a>,
    pub rname: NameRef<'a>,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, Copy)]
pub enum Rdata<'a> {
    A(&'a [u8; 4]),
    Aaaa(&'a [u8; 16]),
    Ns(NameRef<'a>),
    Cname(NameRef<'a>),
    Dname(NameRef<'a>),
    Ptr(NameRef<'a>),
    Mx {
        preference: u16,
        exchange: NameRef<'a>,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: NameRef<'a>,
    },
    Soa(Soa<'a>),
    /// Length-prefixed character strings, including their length octets.
    Txt(&'a [u8]),
    /// MD, MF, MB, MG or MR.
    Mail {
        kind: u16,
        name: NameRef<'a>,
    },
    Minfo {
        responsible: NameRef<'a>,
        errors: NameRef<'a>,
    },
    Unknown {
        kind: u16,
        bytes: &'a [u8],
    },
}

pub(crate) fn known(kind: u16, class: u16) -> bool {
    matches!(kind, 2..=9 | 12 | 14..=16 | 39) || (class == 1 && matches!(kind, 1 | 28 | 33))
}

pub(super) fn address<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], MessageError> {
    bytes.try_into().map_err(|_| MessageError::InvalidData)
}

pub(crate) fn check_txt(mut bytes: &[u8]) -> Result<(), MessageError> {
    if bytes.is_empty() {
        return Err(MessageError::InvalidData);
    }
    while let Some((&size, tail)) = bytes.split_first() {
        bytes = tail.get(size as usize..).ok_or(MessageError::InvalidData)?;
    }
    Ok(())
}

// One bit per possible 14-bit target. Only the initial validation needs this.
type Boundaries = [u64; 256];

#[derive(Clone, Copy)]
struct Cursor<'a> {
    packet: &'a [u8],
    pos: usize,
}

pub(super) fn field_end(pos: usize, length: u16, limit: usize) -> Result<usize, MessageError> {
    pos.checked_add(length as usize)
        .filter(|&end| end <= limit)
        .ok_or(MessageError::Truncated)
}

impl<'a> Cursor<'a> {
    fn take(&mut self, length: u16) -> Result<&'a [u8], MessageError> {
        let end = field_end(self.pos, length, self.packet.len())?;
        let bytes = &self.packet[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn word(&mut self) -> Result<u16, MessageError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn long(&mut self) -> Result<u32, MessageError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn name(&mut self, marks: &mut Option<&mut Boundaries>) -> Result<NameRef<'a>, MessageError> {
        self.read_name(marks, true)
    }

    fn read_name(
        &mut self,
        marks: &mut Option<&mut Boundaries>,
        compression: bool,
    ) -> Result<NameRef<'a>, MessageError> {
        let name = NameRef {
            packet: self.packet,
            start: self.pos,
        };
        let mut segment = self.pos;
        let mut pos = segment;
        let mut limit = self.packet.len();
        let mut length = 1;
        loop {
            if segment == name.start {
                if let Some(bits) = marks.as_mut() {
                    if pos < 16384 {
                        bits[pos / 64] |= 1 << (pos % 64);
                    }
                }
            }
            match token(&self.packet[pos..limit], segment)? {
                Token::Root => {
                    if segment == name.start {
                        self.pos = pos + 1;
                    }
                    return Ok(name);
                }
                Token::Label(label) => {
                    length = extended_len(length, label.len())?;
                    pos += 1 + label.len();
                }
                Token::Pointer(target) => {
                    if !compression {
                        return Err(NameError::InvalidPointer.into());
                    }
                    if segment == name.start {
                        self.pos = pos + 2;
                        // Replay can skip the suffix validated on the first pass.
                        let Some(bits) = marks.as_ref() else {
                            return Ok(name);
                        };
                        if bits[target / 64] & (1 << (target % 64)) == 0 {
                            return Err(NameError::InvalidPointer.into());
                        }
                    }
                    limit = segment;
                    segment = target;
                    pos = target;
                }
            }
        }
    }

    // RFC 2782 and RFC 6672 §2.5 forbid pointers inside these targets.
    // Keep packet offsets so later owners can point to their labels.
    fn literal_name(
        &mut self,
        marks: &mut Option<&mut Boundaries>,
    ) -> Result<NameRef<'a>, MessageError> {
        let name = self.read_name(marks, false)?;
        if self.pos != self.packet.len() {
            return Err(MessageError::InvalidData);
        }
        Ok(name)
    }

    fn question(
        &mut self,
        marks: &mut Option<&mut Boundaries>,
    ) -> Result<Question<'a>, MessageError> {
        Ok(Question {
            name: self.name(marks)?,
            qtype: self.word()?,
            qclass: self.word()?,
        })
    }

    fn record(&mut self, marks: &mut Option<&mut Boundaries>) -> Result<Record<'a>, MessageError> {
        let owner = self.name(marks)?;
        let kind = self.word()?;
        let class = self.word()?;
        let ttl = self.long()?;
        let len = self.word()?;
        let start = self.pos;
        let bytes = self.take(len)?;
        // Preserve header-relative offsets but hide the next record.
        let mut field = Cursor {
            packet: &self.packet[..self.pos],
            pos: start,
        };
        let data = match kind {
            1 if class == 1 => Rdata::A(address(bytes)?),
            28 if class == 1 => Rdata::Aaaa(address(bytes)?),
            33 if class == 1 => Rdata::Srv {
                priority: field.word()?,
                weight: field.word()?,
                port: field.word()?,
                target: field.literal_name(marks)?,
            },
            39 => Rdata::Dname(field.literal_name(marks)?),
            16 => {
                check_txt(bytes)?;
                Rdata::Txt(bytes)
            }
            _ if !known(kind, class) => Rdata::Unknown { kind, bytes },
            _ => {
                let value = match kind {
                    2 => Rdata::Ns(field.name(marks)?),
                    5 => Rdata::Cname(field.name(marks)?),
                    12 => Rdata::Ptr(field.name(marks)?),
                    15 => Rdata::Mx {
                        preference: field.word()?,
                        exchange: field.name(marks)?,
                    },
                    6 => Rdata::Soa(Soa {
                        mname: field.name(marks)?,
                        rname: field.name(marks)?,
                        serial: field.long()?,
                        refresh: field.long()?,
                        retry: field.long()?,
                        expire: field.long()?,
                        minimum: field.long()?,
                    }),
                    14 => Rdata::Minfo {
                        responsible: field.name(marks)?,
                        errors: field.name(marks)?,
                    },
                    _ => Rdata::Mail {
                        kind,
                        name: field.name(marks)?,
                    },
                };
                if field.pos != self.pos {
                    return Err(MessageError::InvalidData);
                }
                value
            }
        };
        Ok(Record {
            owner,
            class,
            ttl,
            data,
        })
    }
}

/// Validated section offsets into one immutable DNS packet.
#[derive(Clone, Copy, Debug)]
pub struct Message<'a> {
    packet: &'a [u8],
    header: Header,
    starts: [usize; 3],
}

impl<'a> Message<'a> {
    pub fn header(&self) -> Header {
        self.header
    }
    pub fn as_wire(&self) -> &'a [u8] {
        self.packet
    }
    pub fn questions(&self) -> impl ExactSizeIterator<Item = Question<'a>> {
        let mut cursor = Cursor {
            packet: self.packet,
            pos: HEADER_LEN,
        };
        (0..self.header.questions)
            .map(move |_| cursor.question(&mut None).expect("validated question"))
    }
    fn records(&self, pos: usize, count: u16) -> impl ExactSizeIterator<Item = Record<'a>> {
        let mut cursor = Cursor {
            packet: self.packet,
            pos,
        };
        (0..count).map(move |_| cursor.record(&mut None).expect("validated record"))
    }
    pub fn answers(&self) -> impl ExactSizeIterator<Item = Record<'a>> {
        self.records(self.starts[0], self.header.answers)
    }
    pub fn authorities(&self) -> impl ExactSizeIterator<Item = Record<'a>> {
        self.records(self.starts[1], self.header.authorities)
    }
    pub fn additionals(&self) -> impl ExactSizeIterator<Item = Record<'a>> {
        self.records(self.starts[2], self.header.additionals)
    }
}

pub fn parse_message(packet: &[u8]) -> Result<Message<'_>, MessageError> {
    parse_with_records(packet, |_, _| Ok(()))
}

// Keep the general codec lossless. A transport can inspect pseudo-records
// while validating the packet, without replaying each section.
pub(crate) fn parse_with_records<'a>(
    packet: &'a [u8],
    mut observe: impl FnMut(bool, Record<'a>) -> Result<(), MessageError>,
) -> Result<Message<'a>, MessageError> {
    let header = parse_header(packet).map_err(MessageError::Header)?;
    check_questions(header)?;
    let mut cursor = Cursor {
        packet,
        pos: HEADER_LEN,
    };
    let mut marks = Some(&mut [0u64; 256]);
    for _ in 0..header.questions {
        cursor.question(&mut marks)?;
    }
    let mut section = |count: u16, additional: bool| -> Result<usize, MessageError> {
        let start = cursor.pos;
        for _ in 0..count {
            observe(additional, cursor.record(&mut marks)?)?;
        }
        Ok(start)
    };
    let starts = [
        section(header.answers, false)?,
        section(header.authorities, false)?,
        section(header.additionals, true)?,
    ];
    if cursor.pos != packet.len() {
        return Err(MessageError::TrailingBytes);
    }
    Ok(Message {
        packet,
        header,
        starts,
    })
}
