//! RES-05. Run the production dependency and dispatch transitions with a
//! frozen clock and a one-message transport. No DNS parser or socket model.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
mod answer;
#[path = "../src/iteration.rs"]
mod iteration;
#[path = "../src/limits/mod.rs"]
mod limits;
#[path = "../src/machine.rs"]
mod machine;
#[path = "../src/minimise.rs"]
mod minimise;
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/referral.rs"]
mod referral;
#[path = "../src/special.rs"]
mod special;
#[path = "../src/resolver/work.rs"]
mod work;

use answer::Status;
use iteration::{Attempt, ProbeResult, ResolveError};
use limits::{Clock, Deadline, Denied, Protocol, ResolutionLimits};
use machine::{Waiting, Walk};
use std::{net::IpAddr, time::Duration};
use work::{Response, Work};

struct Frozen;
impl Clock for Frozen {
    type Tick = Duration;
    fn now(&self) -> Duration {
        Duration::ZERO
    }
    fn checked_add(at: Duration, by: Duration) -> Option<Duration> {
        at.checked_add(by)
    }
    fn remaining(end: Duration, now: Duration) -> Duration {
        end.saturating_sub(now)
    }
}
const END: Duration = Duration::from_secs(1);
fn ip(host: u8) -> IpAddr {
    [192, 0, 2, host].into()
}
fn walk() -> Walk<Duration> {
    Walk::start(vec![ip(1)], 0, None).unwrap()
}

fn start(queries: u16) -> Work<Duration> {
    let deadline = Deadline::new(&Frozen, END, END).unwrap();
    let limits = ResolutionLimits::new(32, queries, 0, deadline).unwrap();
    Work::new(Name::ROOT, 1, limits.network)
}

#[kani::proof]
#[kani::unwind(3)]
fn shared_work_base() {
    let initial: u16 = kani::any();
    let work = start(initial);
    assert_eq!(work.remaining(), initial);
    assert_eq!(work.end(), END);
    assert!(!work.path().nested());
}

type Slot = Option<Box<ProbeResult<u8>>>;

// Record only actual send callbacks, not calls to the transport. At zero
// the latter may still run, but cannot obtain a permit.
fn fresh(
    work: &mut Work<Duration>,
    entry: &mut Slot,
    host: u8,
    fail: bool,
) -> Result<Response<u8>, ResolveError> {
    let before = work.remaining();
    let mut sends = 0u32;
    let (q, dispatch) = work.split();
    let result = dispatch.run(Attempt::Fresh(entry), &mut walk(), true, |_, limits| {
        let mut attempt = limits
            .begin(&Frozen, (ip(host), 53).into(), &q.name, q.ty)
            .unwrap();
        let permit = match attempt.issue(Protocol::Udp) {
            Ok(permit) => permit,
            Err(Denied::Queries) => return Err(ResolveError::Budget),
            _ => unreachable!(),
        };
        permit
            .send(|_, _, _, _, _| {
                sends += 1;
                if fail {
                    Err(std::io::ErrorKind::TimedOut.into())
                } else {
                    Ok(())
                }
            })
            .map_err(|_| ResolveError::Timeout)?;
        Ok(Some(7))
    });
    assert_eq!(sends, u32::from(before > 0));
    assert_eq!(u32::from(work.remaining()) + sends, u32::from(before));
    if before == 0 {
        assert!(matches!(result, Err(ResolveError::Budget)));
    } else if fail {
        assert!(matches!(result, Err(ResolveError::Timeout)));
    } else {
        assert!(matches!(result, Ok(Response::Step(Some(7)))));
    }
    result
}

#[kani::proof]
#[kani::unwind(5)]
fn dispatch_preserves_shared_balance() {
    let initial: u16 = kani::any();
    let remaining: u16 = kani::any();
    kani::assume(remaining <= initial);
    let issued = u32::from(initial - remaining);
    let mut work = start(remaining);
    let mut entry = None;
    let fail: bool = kani::any();
    let _ = fresh(&mut work, &mut entry, 1, fail);
    assert_eq!(entry.is_some(), remaining != 0 && !fail);
    let after = work.remaining();
    assert_eq!(
        u32::from(after) + issued + u32::from(remaining > 0),
        u32::from(initial)
    );
    // Test both the saved probe and recorded failure. A repeat may not
    // call the transport, even when the ledger has just reached zero.
    let (_, dispatch) = work.split();
    let replay = dispatch.run(
        Attempt::Repeated(entry.as_ref()),
        &mut walk(),
        true,
        |_, _| unreachable!(),
    );
    if entry.is_some() {
        assert!(matches!(replay, Ok(Response::Step(Some(7)))));
    } else {
        assert!(matches!(replay, Ok(Response::Skip)));
    }
    assert_eq!(work.remaining(), after);
    assert_eq!(work.end(), END);
}

#[kani::proof]
#[kani::unwind(5)]
fn nested_spend_survives_resume() {
    let before: u16 = kani::any();
    let mut work = start(before);
    let alias = Name::from_labels([&b"x"[..]]).unwrap();
    work.suspend(machine::Question::client(alias, 1), Waiting::Alias(END));
    assert!(work.path().admit().is_ok());
    assert_eq!(work.remaining(), before);
    work.suspend(
        machine::Question::address(Name::ROOT, 28),
        Waiting::Address(Box::new(walk())),
    );
    assert!(work.path().admit().is_ok());
    assert_eq!(work.remaining(), before);
    let _ = fresh(&mut work, &mut None, 1, kani::any());
    let after = before.saturating_sub(1);
    let (ns, saved) = work.resume();
    assert!(matches!(saved, Waiting::Address(_)));
    assert_eq!(ns.ty, 28);
    assert_eq!(work.remaining(), after);
    // The resumed caller may try another endpoint after a failed child.
    let _ = fresh(&mut work, &mut None, 2, false);
    let (_, parent) = work.resume();
    assert!(matches!(parent, Waiting::Alias(END)));
    assert!(!work.path().nested());
    assert_eq!(work.remaining(), before.saturating_sub(2));
    assert_eq!(work.end(), END);
}
