use super::{Denied, Protocol};
use crate::Name;
use std::net::IpAddr;

// Class IN is implicit. Message IDs, ports and EDNS options do not select a new key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RetryKey<'a> {
    pub(crate) name: &'a Name,
    pub(crate) qtype: u16,
    pub(crate) ip: IpAddr,
    pub(crate) protocol: Protocol,
}

struct Entry {
    name: Name,
    qtype: u16,
    ip: IpAddr,
    protocol: Protocol,
    attempts: u8,
}

impl Entry {
    fn key(&self) -> RetryKey<'_> {
        RetryKey {
            name: &self.name,
            qtype: self.qtype,
            ip: self.ip,
            protocol: self.protocol,
        }
    }
}

pub(crate) struct RetryTable {
    limit: u8,
    // Append only. Each entry costs at least one unit of the query budget.
    entries: Vec<Entry>,
}

impl RetryTable {
    pub(crate) fn new(max_retries: u8) -> Result<Self, Denied> {
        if max_retries > 2 {
            return Err(Denied::Invalid);
        }
        Ok(Self {
            limit: 1 + max_retries,
            entries: Vec::new(),
        })
    }

    pub(crate) fn record(&mut self, key: RetryKey<'_>) -> Result<(), Denied> {
        for entry in &mut self.entries {
            if entry.key() == key {
                if entry.attempts >= self.limit {
                    return Err(Denied::Retries);
                }
                entry.attempts += 1;
                return Ok(());
            }
        }
        self.entries.push(Entry {
            name: key.name.clone(),
            qtype: key.qtype,
            ip: key.ip,
            protocol: key.protocol,
            attempts: 1,
        });
        Ok(())
    }
}
