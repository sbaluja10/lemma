use super::{Attempt, Clock, Denied, ExchangeError, Protocol, RetryKey, RetryTable};
use crate::Name;
use std::{io, net::SocketAddr, time::Duration};

pub(crate) struct QueryLedger {
    remaining: u16,
    retries: RetryTable,
}

impl QueryLedger {
    pub(crate) fn new(queries: u16, retries: RetryTable) -> Self {
        Self {
            remaining: queries,
            retries,
        }
    }

    pub(crate) fn reserve(&mut self, key: RetryKey<'_>) -> Result<(), Denied> {
        if self.remaining == 0 {
            return Err(Denied::Queries);
        }
        self.retries.record(key)?;
        self.remaining -= 1;
        Ok(())
    }

    pub(crate) fn remaining_queries(&self) -> u16 {
        self.remaining
    }
}

/// A prepaid, single-use authorisation for one DNS message.
/// Dropping it leaves both the query and retry charges in place.
///
/// ```compile_fail,E0382
/// use lemma::transport::{Permit, SystemClock};
/// fn reuse(p: Permit<'_, SystemClock>) {
///     p.send(|_,_,_,_,_| Ok(())).unwrap();
///     p.send(|_,_,_,_,_| Ok(())).unwrap();
/// }
/// ```
/// ```compile_fail,E0599
/// use lemma::transport::{Permit, SystemClock};
/// fn duplicate(p: Permit<'_, SystemClock>) { let _ = p.clone(); }
/// ```
/// ```compile_fail,E0451
/// use lemma::transport::{Attempt, Permit, Protocol, SystemClock};
/// fn forge<'a>(attempt: &'a Attempt<'a>) -> Permit<'a, SystemClock> {
///     Permit { attempt, protocol: Protocol::Udp }
/// }
/// ```
/// ```compile_fail
/// use lemma::transport::{Attempt, Permit, Protocol, SystemClock};
/// fn escape(attempt: &mut Attempt<'_>) -> Permit<'static, SystemClock> {
///     attempt.issue(Protocol::Udp).unwrap()
/// }
/// ```
pub struct Permit<'a, C: Clock> {
    attempt: &'a Attempt<'a, C>,
    protocol: Protocol,
}

impl<C: Clock> Attempt<'_, C> {
    /// Reserve before each message, including retransmissions and fallback.
    pub fn issue(&mut self, protocol: Protocol) -> Result<Permit<'_, C>, Denied> {
        self.remaining()?;
        self.ledger.reserve(RetryKey {
            name: self.name,
            qtype: self.qtype,
            ip: self.server.ip(),
            protocol,
        })?;
        Ok(Permit {
            attempt: self,
            protocol,
        })
    }
}

impl<C: Clock> Permit<'_, C> {
    /// Initiate one DNS message. The callback must recheck the absolute
    /// attempt deadline before each subsequent blocking operation.
    pub fn send<R>(
        self,
        once: impl FnOnce(SocketAddr, &Name, u16, Protocol, Duration) -> io::Result<R>,
    ) -> Result<R, ExchangeError> {
        let attempt = self.attempt;
        let remaining = attempt.remaining()?;
        Ok(once(
            attempt.server,
            attempt.name,
            attempt.qtype,
            self.protocol,
            remaining,
        )?)
    }
}

#[test]
fn every_dependency_budget() {
    for initial in 0..=u16::MAX {
        let mut ledger = QueryLedger::new(initial, RetryTable::new(0).unwrap());
        for (cost, qtype, host) in [(1, 28, 1), (2, 1, 1), (3, 28, 2)] {
            let result = ledger.reserve(RetryKey {
                name: &Name::ROOT,
                qtype,
                ip: [192, 0, 2, host].into(),
                protocol: Protocol::Udp,
            });
            let expected = if initial >= cost {
                Ok(())
            } else {
                Err(Denied::Queries)
            };
            assert_eq!(result, expected);
            assert_eq!(ledger.remaining_queries(), initial.saturating_sub(cost));
        }
    }
}
