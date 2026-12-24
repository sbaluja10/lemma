use crate::HEADER_LEN;
use std::hash::{Hash, Hasher};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_NAME_LEN: usize = 255;
const MAX_POINTER: usize = 0x3fff;

/// An absolute DNS name stored in expanded, case-preserving wire form.
/// Equality and hashing fold only ASCII letters (RFC 4343 §3).
#[derive(Clone)]
pub struct Name {
    wire: [u8; MAX_NAME_LEN],
    len: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    EmptyLabel,
    LabelTooLong,
    NameTooLong,
    InvalidText,
    Truncated,
    UnsupportedLabelType(u8),
    InvalidPointer,
    SuffixMismatch,
    BufferTooShort,
}

impl std::fmt::Display for NameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyLabel => f.write_str("empty non-root label"),
            Self::LabelTooLong => f.write_str("label exceeds 63 bytes"),
            Self::NameTooLong => f.write_str("expanded name exceeds 255 bytes"),
            Self::InvalidText => f.write_str("expected an unescaped ASCII name"),
            Self::Truncated => f.write_str("incomplete DNS name"),
            Self::UnsupportedLabelType(tag) => write!(f, "unsupported label tag {tag:#04x}"),
            Self::InvalidPointer => f.write_str("invalid DNS compression pointer"),
            Self::BufferTooShort => f.write_str("not enough room for the encoded name"),
            Self::SuffixMismatch => f.write_str("target does not match an exact label suffix"),
        }
    }
}

impl std::error::Error for NameError {}

impl Name {
    pub const ROOT: Self = Self {
        wire: [0; MAX_NAME_LEN],
        len: 1,
    };

    /// Supply raw label contents without length bytes or a root terminator.
    /// An empty sequence denotes the root. Labels may contain any octet.
    pub fn from_labels<'a>(labels: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, NameError> {
        let mut name = Self::ROOT;
        for label in labels {
            name.push(label)?;
        }
        Ok(name)
    }

    /// Parse simple dotted ASCII with an optional final dot. Use "." for root.
    /// Escapes, Unicode conversion and search domains are outside this API.
    pub fn from_ascii(text: &str) -> Result<Self, NameError> {
        if text == "." {
            return Ok(Self::ROOT);
        }
        if !text.is_ascii() || text.contains('\\') {
            return Err(NameError::InvalidText);
        }
        let text = text.strip_suffix('.').unwrap_or(text);
        Self::from_labels(text.split('.').map(str::as_bytes))
    }

    fn push(&mut self, label: &[u8]) -> Result<(), NameError> {
        let new_len = extended_len(self.len, label.len())?;
        // Replace the previous root. The unused tail remains zero-filled.
        let start = usize::from(self.len);
        self.wire[start - 1] = label.len() as u8;
        self.wire[start..start + label.len()].copy_from_slice(label);
        self.len = new_len;
        Ok(())
    }

    /// Includes each length octet and the terminating root.
    pub fn as_wire(&self) -> &[u8] {
        &self.wire[..usize::from(self.len)]
    }

    /// Iterate over label contents, excluding the root.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = self.as_wire();
        std::iter::from_fn(move || {
            let size = usize::from(rest[0]);
            if size == 0 {
                return None;
            }
            let (label, tail) = rest[1..].split_at(size);
            rest = tail;
            Some(label)
        })
    }

    /// Write at `position`, compressing against a known earlier suffix.
    /// Both offsets are relative to the DNS header. The caller must select
    /// a name boundary and a field that permits compression. Returns the
    /// number of bytes written. Errors leave the buffer unchanged.
    pub fn write_compressed(
        &self,
        message: &mut [u8],
        position: usize,
        target: usize,
    ) -> Result<usize, NameError> {
        let pointer = encode_pointer(target, position)?;
        let prior = message.get(..position).ok_or(NameError::BufferTooShort)?;
        let (suffix, _) = parse_name(prior, target)?;
        let prefix = self.prefix_len(&suffix)?;
        let size = prefix + pointer.len();
        let output = message[position..]
            .get_mut(..size)
            .ok_or(NameError::BufferTooShort)?;
        output[..prefix].copy_from_slice(&self.as_wire()[..prefix]);
        output[prefix..].copy_from_slice(&pointer);
        Ok(size)
    }

    /// RFC 6672 §2.2. Replace a strict ancestor only at a label boundary.
    /// The prefix retains its original spelling, including binary labels.
    pub fn substitute(&self, owner: &Name, target: &Name) -> Result<Option<Name>, NameError> {
        let wire = self.as_wire();
        let suffix = owner.as_wire();
        if suffix.len() >= wire.len() {
            return Ok(None);
        }
        let prefix = wire.len() - suffix.len();
        let mut pos = 0;
        while pos < prefix {
            pos += 1 + usize::from(wire[pos]);
        }
        if pos != prefix || !wire[pos..].eq_ignore_ascii_case(suffix) {
            return Ok(None);
        }
        let end = prefix + target.as_wire().len();
        if end > MAX_NAME_LEN {
            return Err(NameError::NameTooLong);
        }
        let mut result = Self::ROOT;
        result.wire[..prefix].copy_from_slice(&wire[..prefix]);
        result.wire[prefix..end].copy_from_slice(target.as_wire());
        result.len = end as u8;
        Ok(Some(result))
    }

    fn prefix_len(&self, suffix: &Self) -> Result<usize, NameError> {
        // Never replace a one-byte root with a two-byte pointer.
        if suffix.len <= 1 || suffix.len > self.len {
            return Err(NameError::SuffixMismatch);
        }
        let start = usize::from(self.len - suffix.len);
        let mut boundary = 0;
        while boundary < start {
            boundary += 1 + usize::from(self.wire[boundary]);
        }
        if boundary != start || &self.as_wire()[start..] != suffix.as_wire() {
            return Err(NameError::SuffixMismatch);
        }
        Ok(start)
    }
}

pub(super) fn extended_len(len: u8, size: usize) -> Result<u8, NameError> {
    match size {
        0 => Err(NameError::EmptyLabel),
        1..=MAX_LABEL_LEN => len
            .checked_add(1 + size as u8)
            .ok_or(NameError::NameTooLong),
        _ => Err(NameError::LabelTooLong),
    }
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Name").field(&self.as_wire()).finish()
    }
}

impl PartialEq for Name {
    fn eq(&self, other: &Self) -> bool {
        self.as_wire().eq_ignore_ascii_case(other.as_wire())
    }
}

impl Eq for Name {}

impl Hash for Name {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // The root needs only a two-byte key.
        if self.len == 1 {
            state.write(&[1, self.wire[0].to_ascii_lowercase()]);
            return;
        }
        // One fixed-size copy, then one length-prefixed write. Only the
        // active wire bytes participate, including the root terminator.
        let mut bytes = [0; MAX_NAME_LEN + 1];
        bytes[0] = self.len;
        bytes[1..].copy_from_slice(&self.wire);
        let n = usize::from(self.len);
        bytes[1..=n].make_ascii_lowercase();
        state.write(&bytes[..=n]);
    }
}

pub(super) fn encode_pointer(target: usize, position: usize) -> Result<[u8; 2], NameError> {
    if !(HEADER_LEN..=MAX_POINTER).contains(&target) || target >= position {
        return Err(NameError::InvalidPointer);
    }
    Ok((0xc000 | target as u16).to_be_bytes())
}

/// Follow only earlier, disjoint segments. The next segment is confined
/// to the bytes before this one, even if a label would cross that boundary.
pub(super) fn follow_pointer(segment: usize, first: u8, second: u8) -> Result<usize, NameError> {
    let target = usize::from(u16::from_be_bytes([first, second]) & 0x3fff);
    if target < HEADER_LEN || target >= segment {
        return Err(NameError::InvalidPointer);
    }
    Ok(target)
}

/// One token consumes at most 64 bytes, independent of message size.
#[derive(Debug)]
pub(super) enum Token<'a> {
    Root,
    Label(&'a [u8]),
    Pointer(usize),
}

pub(super) fn token(input: &[u8], segment: usize) -> Result<Token<'_>, NameError> {
    let (&first, rest) = input.split_first().ok_or(NameError::Truncated)?;
    match first {
        0 => Ok(Token::Root),
        1..=63 => {
            let label = rest.get(..usize::from(first)).ok_or(NameError::Truncated)?;
            Ok(Token::Label(label))
        }
        0xc0..=0xff => {
            let second = *rest.first().ok_or(NameError::Truncated)?;
            Ok(Token::Pointer(follow_pointer(segment, first, second)?))
        }
        _ => Err(NameError::UnsupportedLabelType(first)),
    }
}

/// Decode a name at a known boundary in a DNS message, returning the name
/// and the number of bytes consumed at the original offset (RFC 1035 §4.1.4).
/// Offsets are relative to the DNS header, excluding any transport prefix.
/// For a field with a length limit, pass the message prefix ending at that limit.
pub fn parse_name(message: &[u8], offset: usize) -> Result<(Name, usize), NameError> {
    let mut name = Name::ROOT;
    let mut segment = offset;
    let mut available = message;
    let mut remaining = message.get(offset..).ok_or(NameError::Truncated)?;
    let mut consumed = None;

    loop {
        match token(remaining, segment) {
            Ok(Token::Root) => {
                let used = consumed.unwrap_or_else(|| message.len() - remaining.len() - offset + 1);
                return Ok((name, used));
            }
            Ok(Token::Label(label)) => {
                name.push(label)?;
                remaining = &remaining[1 + label.len()..];
            }
            Ok(Token::Pointer(target)) => {
                if consumed.is_none() {
                    consumed = Some(message.len() - remaining.len() - offset + 2);
                }
                // The new window ends before the segment we just visited.
                available = &available[..segment];
                segment = target;
                remaining = &available[target..];
            }
            Err(NameError::Truncated) if consumed.is_some() => {
                return Err(NameError::InvalidPointer)
            }
            Err(error) => return Err(error),
        }
    }
}
