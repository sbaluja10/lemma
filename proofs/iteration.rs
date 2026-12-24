//! Checks on the production decisions surrounding recursive lookups.
#![allow(dead_code)]
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
mod answer;
#[path = "../src/iteration.rs"]
mod iteration;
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
