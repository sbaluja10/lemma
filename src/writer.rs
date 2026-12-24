use crate::message::{check_questions, check_txt, known};
use crate::{Header, MessageError, NameRef, Question, Record, HEADER_LEN};
use std::convert::TryFrom;

type Result<T> = std::result::Result<T, MessageError>;

pub(super) fn count(value: usize) -> Result<u16> {
    u16::try_from(value).map_err(|_| MessageError::FieldOverflow)
}

struct Writer<'a> {
    bytes: &'a mut [u8],
    pos: usize,
    first_end: usize,
}

impl Writer<'_> {
    fn put(&mut self, value: &[u8]) -> Result<()> {
        let dest = self.bytes[self.pos..]
            .get_mut(..value.len())
            .ok_or(MessageError::BufferTooShort)?;
        dest.copy_from_slice(value);
        self.pos += value.len();
        Ok(())
    }

    fn word(&mut self, value: u16) -> Result<()> {
        self.put(&value.to_be_bytes())
    }

    // The first name is always literal. Only point to its exact label boundaries.
    fn name(&mut self, name: NameRef<'_>) -> Result<()> {
        let mut labels = name.labels();
        let mut remaining = if self.first_end == 0 {
            0
        } else {
            labels.clone().fold(1, |n, part| n + 1 + part.len())
        };
        let mut offset = HEADER_LEN;
        while let Some(label) = labels.next() {
            if self.first_end != 0 {
                // Only one boundary can have the desired expanded length.
                while self.first_end - offset > remaining {
                    offset += 1 + usize::from(self.bytes[offset]);
                }
                if self.first_end - offset == remaining {
                    let mut rest = &self.bytes[offset..self.first_end];
                    if std::iter::once(label).chain(labels.clone()).all(|part| {
                        if rest.first() != Some(&(part.len() as u8)) || !rest[1..].starts_with(part)
                        {
                            return false;
                        }
                        rest = &rest[1 + part.len()..];
                        true
                    }) {
                        return self.word(0xc000 | offset as u16);
                    }
                }
                remaining -= 1 + label.len();
            }
            self.put(&[label.len() as u8])?;
            self.put(label)?;
        }
        self.put(&[0])?;
        if self.first_end == 0 {
            self.first_end = self.pos;
        }
        Ok(())
    }

    // A suffix shared with the question still stays literal.
    fn literal_name(&mut self, name: NameRef<'_>) -> Result<()> {
        for label in name.labels() {
            self.put(&[label.len() as u8])?;
            self.put(label)?;
        }
        self.put(&[0])
    }

    fn record(&mut self, rr: &Record<'_>) -> Result<()> {
        use crate::Rdata::*;
        let kind = match rr.data {
            A(_) if rr.class == 1 => 1,
            Aaaa(_) if rr.class == 1 => 28,
            Ns(_) => 2,
            Cname(_) => 5,
            Srv { .. } if rr.class == 1 => 33,
            Dname(_) => 39,
            Ptr(_) => 12,
            Mx { .. } => 15,
            Soa(_) => 6,
            Minfo { .. } => 14,
            Mail {
                kind: kind @ (3 | 4 | 7..=9),
                ..
            } => kind,
            Txt(data) => {
                check_txt(data)?;
                16
            }
            Unknown { kind, bytes } if !known(kind, rr.class) => {
                count(bytes.len())?;
                kind
            }
            _ => return Err(MessageError::InvalidData),
        };
        self.name(rr.owner)?;
        self.word(kind)?;
        self.word(rr.class)?;
        self.put(&rr.ttl.to_be_bytes())?;
        let slot = self.pos;
        self.word(0)?;
        let start = self.pos;
        match rr.data {
            A(value) => self.put(value)?,
            Aaaa(value) => self.put(value)?,
            Ns(name) | Cname(name) | Ptr(name) | Mail { name, .. } => self.name(name)?,
            Dname(name) => self.literal_name(name)?,
            Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.word(priority)?;
                self.word(weight)?;
                self.word(port)?;
                self.literal_name(target)?;
            }
            Mx {
                preference,
                exchange,
            } => {
                self.word(preference)?;
                self.name(exchange)?;
            }
            Soa(soa) => {
                self.name(soa.mname)?;
                self.name(soa.rname)?;
                // RFC 1035 §3.3.13. Fixed fields keep the proof bound independent
                // of the number of SOA words.
                self.put(&soa.serial.to_be_bytes())?;
                self.put(&soa.refresh.to_be_bytes())?;
                self.put(&soa.retry.to_be_bytes())?;
                self.put(&soa.expire.to_be_bytes())?;
                self.put(&soa.minimum.to_be_bytes())?;
            }
            Minfo {
                responsible,
                errors,
            } => {
                self.name(responsible)?;
                self.name(errors)?;
            }
            Txt(bytes) | Unknown { bytes, .. } => self.put(bytes)?,
        }
        let length = count(self.pos - start)?;
        self.bytes[slot..start].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }
}

/// Serialize a new outgoing packet, replacing all four header counts.
/// On error discard the output, which may have been partially written.
pub fn write_message(
    out: &mut [u8],
    mut header: Header,
    questions: &[Question<'_>],
    answers: &[Record<'_>],
    authorities: &[Record<'_>],
    additionals: &[Record<'_>],
) -> Result<usize> {
    header.questions = count(questions.len())?;
    header.answers = count(answers.len())?;
    header.authorities = count(authorities.len())?;
    header.additionals = count(additionals.len())?;
    check_questions(header)?;
    let mut writer = Writer {
        bytes: out,
        pos: 0,
        first_end: 0,
    };
    writer.put(&header.to_outgoing_bytes())?;
    for q in questions {
        writer.name(q.name)?;
        writer.word(q.qtype)?;
        writer.word(q.qclass)?;
    }
    let mut section = |section: &[Record<'_>]| -> Result<()> {
        for rr in section {
            writer.record(rr)?;
        }
        Ok(())
    };
    section(answers)?;
    section(authorities)?;
    section(additionals)?;
    Ok(writer.pos)
}
