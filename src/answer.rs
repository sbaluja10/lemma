//! Only retained DNS data crosses the packet lifetime.
use crate::{Name, NameRef, Rdata};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// The terminal name has records of the requested type.
    Positive,
    /// There are no records of the requested type at the terminal name.
    NoData,
    /// The terminal name does not exist.
    NxDomain,
}

/// An IN record's data, independent of the original packet and compression offsets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Box<Name>),
    Cname(Box<Name>),
    Dname(Box<Name>),
    Ptr(Box<Name>),
    Mx {
        preference: u16,
        exchange: Box<Name>,
    },
    /// A service location. A root target signals that the service is unavailable.
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Box<Name>,
    },
    Soa(Box<ZoneInfo>),
    /// Raw DNS character strings, including their length octets.
    Txt(Box<[u8]>),
    Unknown {
        kind: u16,
        bytes: Box<[u8]>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZoneInfo {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Clone, Debug)]
pub struct Answer {
    /// Terminal name after any CNAME or DNAME redirects.
    pub canonical_name: Name,
    pub status: Status,
    /// Owned terminal records. Empty for both negative outcomes.
    pub records: Box<[Value]>,
    pub(crate) expires: Instant,
    pub(crate) followed_alias: bool,
}

impl Answer {
    /// Remaining cache lifetime, including every followed alias.
    pub fn remaining(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }
    /// Iterate over A and AAAA data already in this answer without further queries.
    pub fn addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.records.iter().filter_map(|value| match value {
            Value::A(ip) => Some(IpAddr::V4(*ip)),
            Value::Aaaa(ip) => Some(IpAddr::V6(*ip)),
            _ => None,
        })
    }
}

pub(crate) fn own(name: NameRef<'_>) -> Name {
    Name::from_labels(name.labels()).expect("validated message name")
}

impl Rdata<'_> {
    pub fn kind(&self) -> u16 {
        match self {
            Self::A(_) => 1,
            Self::Ns(_) => 2,
            Self::Cname(_) => 5,
            Self::Srv { .. } => 33,
            Self::Dname(_) => 39,
            Self::Soa(_) => 6,
            Self::Ptr(_) => 12,
            Self::Minfo { .. } => 14,
            Self::Mx { .. } => 15,
            Self::Txt(_) => 16,
            Self::Aaaa(_) => 28,
            Self::Mail { kind, .. } | Self::Unknown { kind, .. } => *kind,
        }
    }

    pub(crate) fn retained(self) -> Value {
        match self {
            Self::A(ip) => Value::A((*ip).into()),
            Self::Aaaa(ip) => Value::Aaaa((*ip).into()),
            Self::Cname(n) => Value::Cname(Box::new(own(n))),
            Self::Dname(n) => Value::Dname(Box::new(own(n))),
            Self::Ns(n) => Value::Ns(Box::new(own(n))),
            Self::Ptr(n) => Value::Ptr(Box::new(own(n))),
            Self::Mx {
                preference,
                exchange,
            } => Value::Mx {
                preference,
                exchange: Box::new(own(exchange)),
            },
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => Value::Srv {
                priority,
                weight,
                port,
                target: Box::new(own(target)),
            },
            Self::Soa(s) => Value::Soa(Box::new(ZoneInfo {
                mname: own(s.mname),
                rname: own(s.rname),
                serial: s.serial,
                refresh: s.refresh,
                retry: s.retry,
                expire: s.expire,
                minimum: s.minimum,
            })),
            Self::Txt(bytes) => Value::Txt(bytes.into()),
            Self::Unknown { kind, bytes } => Value::Unknown {
                kind,
                bytes: bytes.into(),
            },
            Self::Mail { .. } | Self::Minfo { .. } => unreachable!("unsupported mailbox question"),
        }
    }
}
