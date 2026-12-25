//! Checks on the production decisions surrounding recursive lookups.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
mod answer;
#[path = "../src/iteration.rs"]
mod iteration;
#[path = "../src/policy.rs"]
mod policy;
use answer::Status;
use iteration::ResolveError;
use std::time::Duration;

fn status() -> Status {
    if kani::any() {
        Status::Positive
    } else if kani::any() {
        Status::NoData
    } else {
        Status::NxDomain
    }
}

fn error() -> ResolveError {
    use ResolveError::*;
    match kani::any::<u8>() {
        0 => Timeout,
        1 => Budget,
        2 => Cycle,
        3 => NoNameserver,
        4 => AliasedNameserver,
        5 => ZoneUnavailable,
        6 => NameTooLong,
        7 => UnsupportedType,
        _ => InvalidConfig,
    }
}

#[kani::proof]
fn cache_scope_and_failure_lifetime() {
    use ResolveError::*;
    let result = status();
    let alias: bool = kani::any();
    let expected = match result {
        Status::Positive | Status::NoData => false,
        Status::NxDomain => !alias,
    };
    assert_eq!(iteration::name_wide(result, alias), expected);
    let failure = error();
    let seconds = match failure {
        InvalidConfig | UnsupportedType | NameTooLong | ZoneUnavailable => 0,
        Timeout | Budget | Cycle | NoNameserver | AliasedNameserver => 1,
    };
    assert_eq!(failure.failure_ttl(), Duration::from_secs(seconds));
}

#[kani::proof]
fn address_family_fallback() {
    let ty = kani::any();
    let result = if kani::any() {
        Ok(status())
    } else {
        Err(error())
    };
    let fallback = iteration::try_ipv6(ty, result);
    match result {
        Ok(Status::NxDomain) | Err(ResolveError::AliasedNameserver) => assert!(!fallback),
        _ => assert_eq!(fallback, ty == 1),
    }
}

#[kani::proof]
fn question_type_partition() {
    let ty: u16 = kani::any();
    let accepted = matches!(ty, 1..=2 | 5..=6 | 10..=13 | 15..=40 | 42..=248 | 256..=65534);
    assert_eq!(iteration::supported(ty), accepted);
}

#[kani::proof]
#[kani::unwind(4)]
fn active_question_cycle() {
    let [a, b]: [u8; 2] = kani::any();
    let earlier = Name::from_labels([&[a][..]]).unwrap();
    let name = Name::from_labels([&[b][..]]).unwrap();
    let [old, ty]: [u16; 2] = kani::any();
    let result = iteration::admit(&[(earlier, old)], &name, ty);
    let same = a.to_ascii_uppercase() == b.to_ascii_uppercase();
    assert_eq!(result == Err(ResolveError::Cycle), old == ty && same);
    assert_eq!(result.is_ok(), old != ty || !same);
}

#[kani::proof]
#[kani::unwind(17)]
fn full_dependency_path() {
    // At most 17 distinct names can participate in this comparison.
    // Byte identities cover every equality partition, assuming lawful Eq.
    let stack: [(u8, u16); 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= stack.len());
    let candidate: (u8, u16) = kani::any();
    let result = iteration::admit(&stack[..len], &candidate.0, candidate.1);
    let mut matches = 0;
    for i in 0..16 {
        if stack[i] == candidate && i < len {
            matches += 1;
        }
    }
    assert_eq!(result == Err(ResolveError::Cycle), matches != 0);
    assert_eq!(
        result == Err(ResolveError::Budget),
        matches == 0 && len == 16
    );
    assert_eq!(result.is_ok(), matches == 0 && len < 16);
}

use iteration::{Next, ProbeResult, Purpose};
type Step = iteration::Step<u32, u32, u64>;

#[kani::proof]
#[kani::unwind(2)]
fn probe_progress_and_alias_policy() {
    let ns: bool = kani::any();
    let purpose = if ns {
        Purpose::Nameserver
    } else {
        Purpose::Client
    };
    let short: bool = kani::any();
    let seen: usize = kani::any();
    let probe = short.then_some((Name::ROOT, seen));
    let ty: u16 = kani::any();
    let data: u32 = kani::any();
    let expires: u64 = kani::any();
    let apply = |step: Step| step.next(&Name::ROOT, ty, purpose, probe.as_ref());
    let answer = apply(Step::Done(data));
    let alias = apply(Step::Alias(Box::new(Name::ROOT), expires));
    if short {
        assert!(matches!(answer, Ok(Next::Advance(n)) if n == seen));
        assert!(matches!(alias, Ok(Next::Advance(n)) if n == seen));
    } else {
        assert!(matches!(answer, Ok(Next::Return(n)) if n == data));
        if ns {
            assert!(matches!(alias, Err(ResolveError::AliasedNameserver)));
        } else {
            assert!(matches!(alias, Ok(Next::Follow(_, when)) if when == expires));
        }
    }
    assert!(matches!(apply(Step::Delegate(data)), Ok(Next::Delegate(n)) if n == data));
    assert!(matches!(
        apply(Step::TooLong),
        Err(ResolveError::NameTooLong)
    ));
}

#[kani::proof]
#[kani::unwind(4)]
fn restore_before_redirect() {
    let [prefix, suffix, target]: [u8; 3] = kani::any();
    let full = Name::from_labels([&[prefix][..], &[suffix][..]]).unwrap();
    let probe = Name::from_labels([&[suffix][..]]).unwrap();
    let new = Name::from_labels([&[target][..]]).unwrap();
    let expires: u64 = kani::any();
    let ty: u16 = kani::any();
    let ns: bool = kani::any();
    let purpose = if ns {
        Purpose::Nameserver
    } else {
        Purpose::Client
    };
    let step = Step::Dname(Box::new(new), expires);
    let next = step.next(&full, ty, purpose, Some(&(probe, 1)));
    if ns {
        assert!(matches!(next, Err(ResolveError::AliasedNameserver)));
        return;
    }
    let (name, when) = match next {
        Ok(Next::Synthesize(n, t)) if ty == 5 => (n, t),
        Ok(Next::Follow(n, t)) if ty != 5 => (n, t),
        _ => unreachable!(),
    };
    assert_eq!(when, expires);
    assert!(matches!(name.as_wire(), [1, a, 1, b, 0] if *a == prefix && *b == target));
}

#[kani::proof]
#[kani::unwind(4)]
fn replay_only_same_authority() {
    let [a, b]: [u8; 2] = kani::any();
    let saved = Name::from_labels([&[a][..]]).unwrap();
    let now = Name::from_labels([&[b][..]]).unwrap();
    let probe: bool = kani::any();
    let expiry: Option<u64> = kani::any();
    let record = ProbeResult::save(probe, &saved, expiry.as_ref());
    assert_eq!(record.is_some(), probe && expiry.is_some());
    let replay = record.and_then(|p| p.replay(&now));
    let same = a.to_ascii_uppercase() == b.to_ascii_uppercase();
    assert_eq!(replay, if probe && same { expiry } else { None });
}

// The probe has a valid 252–255 byte replacement. Reinserting the two
// hidden wire octets can put the final result over the DNS name limit.
#[kani::proof]
#[kani::unwind(5)]
fn restored_length_boundary() {
    let n: usize = kani::any();
    kani::assume((58..=61).contains(&n));
    let octets = [b'y'; 63];
    let target = Name::from_labels([&octets[..], &octets[..], &octets[..], &octets[..n]]).unwrap();
    let full = Name::from_labels([b"a".as_slice(), b"x".as_slice()]).unwrap();
    let suffix = Name::from_labels([b"x".as_slice()]).unwrap();
    let next =
        Step::Dname(Box::new(target), 10).next(&full, 1, Purpose::Client, Some(&(suffix, 1)));
    if n > 59 {
        assert!(matches!(next, Err(ResolveError::NameTooLong)));
    } else {
        let Ok(Next::Follow(target, 10)) = next else {
            unreachable!()
        };
        assert_eq!(target.as_wire().len(), 196 + n);
        assert_eq!(target.as_wire()[194], n as u8);
        assert_eq!(target.as_wire()[195 + n], 0);
    }
}

// Compare seconds and nanoseconds independently over the full Duration range.
#[kani::proof]
fn dispatch_budget_and_window() {
    fn duration() -> Duration {
        let nanos: u32 = kani::any();
        kani::assume(nanos < 1_000_000_000);
        Duration::new(kani::any(), nanos)
    }
    let ticks = |d: Duration| (d.as_secs(), d.subsec_nanos());
    let lifetime = duration();
    let attempt = duration();
    let before: u16 = kani::any();
    let mut left = before;
    let mut called = false;
    let response = if kani::any() {
        Ok(kani::any::<u8>())
    } else {
        Err(error())
    };
    let result = iteration::dispatch(&mut left, lifetime, attempt, |window| {
        called = true;
        let value = ticks(window);
        assert!(value > (0, 0) && value <= ticks(lifetime) && value <= ticks(attempt));
        assert!(value == ticks(lifetime) || value == ticks(attempt));
        response
    });
    if ticks(lifetime) == (0, 0) || ticks(attempt) == (0, 0) {
        assert!(!called && left == before);
        assert_eq!(result, Err(ResolveError::Timeout));
    } else if before == 0 {
        assert!(!called && left == 0);
        assert_eq!(result, Err(ResolveError::Budget));
    } else {
        assert!(called && left == before - 1);
        assert_eq!(result, response);
    }
}

// Arbitrary keys stand for equality classes of (name, type, endpoint).
// Exercise the first claim, repeats of failures and successes, and a
// distinct lookup whose answer is supplied by the overflow map.
#[kani::proof]
fn first_attempt_identity() {
    use iteration::{claim, Attempt};
    let first: u16 = kani::any();
    let next: u16 = kani::any();
    let saved: Option<u32> = kani::any();
    let other: Option<u32> = kani::any();
    let mut slot = None;
    let Attempt::Fresh(entry) = claim(&mut slot, first, |_| unreachable!()) else {
        unreachable!()
    };
    assert!(entry.is_none());
    *entry = saved;
    let mut called = false;
    let vacant: bool = kani::any();
    let mut fresh = None;
    let result = claim(&mut slot, next, |key| {
        called = true;
        assert_eq!(key, next);
        if vacant {
            Attempt::Fresh(&mut fresh)
        } else {
            Attempt::Repeated(other.as_ref())
        }
    });
    assert_eq!(called, next != first);
    match result {
        Attempt::Fresh(entry) => {
            assert!(next != first && vacant);
            *entry = Some(42);
        }
        Attempt::Repeated(value) => {
            assert!(next == first || !vacant);
            assert_eq!(value.copied(), if next == first { saved } else { other });
        }
    }
    assert_eq!(fresh, (next != first && vacant).then_some(42));
    assert_eq!(slot, Some((first, saved)));
}

#[kani::proof]
#[kani::unwind(5)]
fn shared_dependency_budget() {
    let initial: u16 = kani::any();
    let deadline: u32 = kani::any();
    let fail: bool = kani::any();
    let mut work = iteration::Work::<_, (), ()>::new(deadline, initial);
    let mut sent = 0u16;
    let window = Duration::from_secs(1);
    let result = work.with_question(&Name::ROOT, 28, |parent| {
        iteration::dispatch(&mut parent.remaining, window, window, |_| {
            sent += 1;
            Ok(())
        })?;
        let child = parent.with_question(&Name::ROOT, 1, |ns| {
            assert_eq!(ns.active.len(), 2);
            assert_eq!(ns.deadline, deadline);
            iteration::dispatch(&mut ns.remaining, window, window, |_| {
                sent += 1;
                if fail {
                    Err(ResolveError::NoNameserver)
                } else {
                    Ok(())
                }
            })
        });
        assert_eq!(parent.active.len(), 1);
        if initial == 1 {
            assert_eq!(child, Err(ResolveError::Budget));
        } else if fail {
            assert_eq!(child, Err(ResolveError::NoNameserver));
        } else {
            assert!(child.is_ok());
        }
        // Resume the parent even if the dependency failed.
        iteration::dispatch(&mut parent.remaining, window, window, |_| {
            sent += 1;
            Ok(())
        })
    });
    assert_eq!(sent, initial.min(3));
    assert_eq!(work.remaining, initial - sent);
    assert_eq!(work.deadline, deadline);
    assert!(work.active.is_empty());
    assert_eq!(
        result,
        if initial < 3 {
            Err(ResolveError::Budget)
        } else {
            Ok(())
        }
    );
}

#[kani::proof]
fn first_attempt_limit() {
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    let max = Duration::new(kani::any(), nanos);
    let attempted = kani::any();
    let alternative = kani::any();
    let remaining = kani::any();
    let limit = iteration::attempt_limit(max, attempted, alternative, remaining);
    assert!(limit <= max);
    assert!(limit.is_zero() == max.is_zero());
    if limit != max {
        assert!(!attempted && alternative && remaining >= 2);
        assert_eq!(limit, Duration::from_millis(300));
    }
}
