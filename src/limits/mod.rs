// One ledger per cache-miss owner. Nested questions borrow it in place.
mod query;
mod retry;
mod time;
mod types;
mod work;

pub use self::query::Permit;
pub(crate) use self::query::QueryLedger;
pub(crate) use self::retry::{RetryKey, RetryTable};
pub(crate) use self::time::Deadline;
pub use self::time::{Clock, SystemClock};
pub use self::types::{Denied, Protocol};
use self::work::WorkBudget;
pub(crate) use self::work::{Driver, StepPermit};
use crate::Name;
use std::{io, net::SocketAddr, time::Duration};

#[derive(Debug)]
pub enum ExchangeError {
    Io(io::Error),
    Denied(Denied),
}
impl From<Denied> for ExchangeError {
    fn from(reason: Denied) -> Self {
        Self::Denied(reason)
    }
}
impl From<io::Error> for ExchangeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) struct ResolutionLimits<T> {
    pub(crate) work: WorkBudget,
    pub(crate) network: NetworkLimits<T>,
}

// Only this half is accessible to a DNS transition.
pub(crate) struct NetworkLimits<T> {
    ledger: QueryLedger,
    deadline: Deadline<T>,
}
impl<T: Copy + Ord> ResolutionLimits<T> {
    pub(crate) fn new(
        work: u16,
        queries: u16,
        retries: u8,
        deadline: Deadline<T>,
    ) -> Result<Self, Denied> {
        Ok(Self {
            work: WorkBudget::new(work),
            network: NetworkLimits {
                ledger: QueryLedger::new(queries, RetryTable::new(retries)?),
                deadline,
            },
        })
    }
}
impl<T: Copy + Ord> NetworkLimits<T> {
    pub(crate) fn remaining_queries(&self) -> u16 {
        self.ledger.remaining_queries()
    }
    pub(crate) fn end(&self) -> T {
        self.deadline.end()
    }
    pub(crate) fn begin<'a, C: Clock<Tick = T>>(
        &'a mut self,
        clock: &'a C,
        server: SocketAddr,
        name: &'a Name,
        qtype: u16,
    ) -> Result<Attempt<'a, C>, Denied> {
        Ok(Attempt {
            responded: false,
            server,
            name,
            qtype,
            clock,
            end: self.deadline.begin(clock)?,
            ledger: &mut self.ledger,
        })
    }
}

/// A single exchange. All its sends, including fallback, share one deadline.
pub struct Attempt<'a, C: Clock = SystemClock> {
    responded: bool,
    server: SocketAddr,
    name: &'a Name,
    qtype: u16,
    clock: &'a C,
    end: C::Tick,
    ledger: &'a mut QueryLedger,
}
impl<'a, C: Clock> Attempt<'a, C> {
    /// Record a matching response before starting any follow-up exchange.
    /// An unsuccessful fallback cannot make a responding server unreachable.
    pub fn record_reply(&mut self) {
        self.responded = true;
    }
    pub(crate) fn responded(&self) -> bool {
        self.responded
    }
    pub fn server(&self) -> SocketAddr {
        self.server
    }
    pub fn question(&self) -> (&'a Name, u16) {
        (self.name, self.qtype)
    }
    pub(crate) fn cap(&mut self, end: C::Tick) {
        self.end = self.end.min(end);
    }
    pub fn end(&self) -> C::Tick {
        self.end
    }
    pub fn remaining(&self) -> Result<Duration, Denied> {
        let left = C::remaining(self.end, self.clock.now());
        if left.is_zero() {
            Err(Denied::Timeout)
        } else {
            Ok(left)
        }
    }
}
