include!("../src/lib.rs");
#[path = "../src/limits/mod.rs"]
mod limits;

use limits::{
    Clock, Deadline, Denied, ExchangeError, Protocol, QueryLedger, ResolutionLimits, RetryKey,
    RetryTable,
};
use std::{cell::Cell, io, net::SocketAddr, time::Duration};

// An arbitrary starting balance and either a fresh or exhausted key.
// With zero retries one successful reservation suffices to exhaust a key.
#[kani::proof]
#[kani::unwind(5)]
fn reservation_transition() {
    let initial: u16 = kani::any();
    let mut ledger = QueryLedger::new(initial, RetryTable::new(0).unwrap());
    assert_eq!(ledger.remaining_queries(), initial);
    let key = |protocol| RetryKey {
        name: &Name::ROOT,
        qtype: 1,
        ip: [192, 0, 2, 1].into(),
        protocol,
    };
    let before = initial;
    assert_eq!(ledger.remaining_queries(), before);
    let result = ledger.reserve(key(Protocol::Udp));
    if before == 0 {
        assert_eq!(result, Err(Denied::Queries));
    } else {
        assert!(result.is_ok());
    }
    let issued = u32::from(result.is_ok());
    let after = ledger.remaining_queries();
    assert_eq!(u32::from(after) + issued, u32::from(initial));

    // The charged key cannot be reused.
    if initial > 0 {
        let reason = if after == 0 {
            Denied::Queries
        } else {
            Denied::Retries
        };
        assert_eq!(ledger.reserve(key(Protocol::Udp)), Err(reason));
        assert_eq!(ledger.remaining_queries(), after);
    }
}

struct TestClock(Cell<Duration>);

impl Clock for TestClock {
    type Tick = Duration;

    fn now(&self) -> Duration {
        self.0.get()
    }

    fn checked_add(at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }

    fn remaining(end: Duration, now: Duration) -> Duration {
        end.saturating_sub(now)
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn permit_lifecycle() {
    let clock = TestClock(Cell::new(Duration::ZERO));
    let end = Duration::from_secs(2);
    let deadline = Deadline::new(&clock, Duration::from_secs(4), end).unwrap();
    let queries: u16 = kani::any();
    kani::assume(queries <= 2);
    let mut limits = ResolutionLimits::new(1, queries, 0, deadline).unwrap();
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let name = Name::ROOT;
    let qtype: u16 = kani::any();
    let mut attempt = limits.network.begin(&clock, server, &name, qtype).unwrap();
    let late: bool = kani::any();
    if late {
        clock.0.set(end);
    }
    let permit = attempt.issue(Protocol::Udp);
    if late {
        assert!(matches!(permit, Err(Denied::Timeout)));
        return;
    }
    if queries == 0 {
        assert!(matches!(permit, Err(Denied::Queries)));
        return;
    }
    let permit = permit.unwrap();
    let mut sends = 0u16;
    if kani::any() {
        drop(permit);
    } else {
        let expired: bool = kani::any();
        let fail: bool = kani::any();
        clock
            .0
            .set(if expired { end } else { Duration::from_secs(1) });
        let result = permit.send(|addr, question, ty, protocol, remaining| {
            sends += 1;
            assert_eq!(addr, server);
            assert!(std::ptr::eq(question, &name));
            assert_eq!(ty, qtype);
            assert_eq!(protocol, Protocol::Udp);
            assert_eq!(remaining, Duration::from_secs(1));
            if fail {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(42)
            }
        });
        assert_eq!(sends, u16::from(!expired));
        if expired {
            assert!(matches!(
                result,
                Err(ExchangeError::Denied(Denied::Timeout))
            ));
        } else if fail {
            assert!(matches!(result, Err(ExchangeError::Io(_))));
        } else {
            assert!(matches!(result, Ok(42)));
        }
    }
    assert_eq!(limits.network.remaining_queries(), queries - 1);
    assert!(sends <= queries);
}

#[kani::proof]
#[kani::unwind(5)]
fn fallback_permit() {
    let clock = TestClock(Cell::new(Duration::ZERO));
    let deadline = Deadline::new(&clock, Duration::from_secs(4), Duration::from_secs(2)).unwrap();
    let queries = if kani::any() { 1 } else { 2 };
    let mut limits = ResolutionLimits::new(1, queries, 0, deadline).unwrap();
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let mut attempt = limits
        .network
        .begin(&clock, server, &Name::ROOT, 1)
        .unwrap();
    attempt
        .issue(Protocol::Udp)
        .unwrap()
        .send(|_, _, _, _, _| Ok(()))
        .unwrap();
    let next = attempt.issue(Protocol::Tcp);
    assert_eq!(next.is_ok(), queries == 2);
    if let Ok(permit) = next {
        permit
            .send(|_, _, _, proto, _| {
                assert_eq!(proto, Protocol::Tcp);
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(limits.network.remaining_queries(), 0);
}

// Preserve the former dispatch contract at the actual permit boundary.
#[kani::proof]
#[kani::unwind(5)]
fn dispatch_budget_and_window() {
    fn duration() -> Duration {
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        Duration::new(kani::any(), nanos)
    }
    let clock = TestClock(Cell::new(Duration::ZERO));
    let lifetime = duration();
    let attempt = duration();
    let deadline = Deadline::new(&clock, lifetime, attempt);
    if attempt.is_zero() {
        assert!(matches!(deadline, Err(Denied::Invalid)));
        return;
    }
    let before: u16 = kani::any();
    let mut limits = ResolutionLimits::new(1, before, 2, deadline.unwrap()).unwrap();
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let result = limits.network.begin(&clock, server, &Name::ROOT, 1);
    if lifetime.is_zero() {
        assert!(matches!(result, Err(Denied::Timeout)));
        return;
    }
    let mut exchange = result.unwrap();
    let permit = exchange.issue(Protocol::Udp);
    if before == 0 {
        assert!(matches!(permit, Err(Denied::Queries)));
        return;
    }
    let fail: bool = kani::any();
    let value: u8 = kani::any();
    let mut called = false;
    let result = permit.unwrap().send(|_, _, _, _, window| {
        called = true;
        assert!(!window.is_zero() && window <= lifetime && window <= attempt);
        assert!(window == lifetime || window == attempt);
        if fail {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(value)
        }
    });
    assert!(called);
    assert_eq!(limits.network.remaining_queries(), before - 1);
    if fail {
        assert!(matches!(result, Err(ExchangeError::Io(_))))
    } else {
        assert_eq!(result.unwrap(), value)
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn shared_dependency_budget() {
    check_reservations(3);
    check_reservations(u16::MAX);
}

#[kani::proof]
#[kani::unwind(5)]
fn exhausted_dependency_budget() {
    check_reservations(0);
    check_reservations(1);
    check_reservations(2);
}

fn check_reservations(initial: u16) {
    let mut ledger = QueryLedger::new(initial, RetryTable::new(0).unwrap());
    // Spell out the three fixed keys so the solver need not unwind an
    // iterator around the production retry-table traversal.
    let mut reserve = |ty, host| {
        ledger.reserve(RetryKey {
            name: &Name::ROOT,
            qtype: ty,
            ip: [192, 0, 2, host].into(),
            protocol: Protocol::Udp,
        })
    };

    let expected = |cost| {
        if initial >= cost {
            Ok(())
        } else {
            Err(Denied::Queries)
        }
    };
    assert_eq!(reserve(28, 1), expected(1));
    assert_eq!(reserve(1, 1), expected(2));
    assert_eq!(reserve(28, 2), expected(3));
    assert_eq!(ledger.remaining_queries(), initial.saturating_sub(3));
}
