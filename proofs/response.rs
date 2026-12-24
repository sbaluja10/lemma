//! Check the actual section classifier, starting at the parsed-record boundary.
include!("../src/lib.rs");
#[allow(dead_code)]
#[path = "../src/answer.rs"]
mod answer;
#[allow(dead_code)]
#[path = "../src/policy.rs"]
mod policy;
#[path = "../src/response.rs"]
mod response;
use answer::{Status, Value};
use response::{classify, Decision};

fn question(name: &Name) -> Question<'_> {
    Question {
        name: name.into(),
        qtype: 1,
        qclass: 1,
    }
}

fn response_header() -> Header {
    let mut header = Header::response_to(&Header::query(0));
    header.flags.authoritative = true;
    header
}

#[kani::proof]
#[kani::unwind(2)]
fn address_admission() {
    let root = Name::ROOT;
    let mut q = question(&root);
    q.qclass = kani::any();
    q.qtype = kani::any();
    let mut h = response_header();
    h.answers = 1;
    h.flags = Flags::from_bits(kani::any());
    // Other rcodes have distinct negative and retry rules.
    kani::assume(h.flags.response_code.value() == 0);
    let bytes: [u8; 4] = kani::any();
    let rr = Record {
        owner: (&root).into(),
        class: kani::any(),
        ttl: kani::any(),
        data: Rdata::A(&bytes),
    };
    let result = classify(
        h,
        q,
        std::iter::once(rr),
        std::iter::empty(),
        &root,
        1,
        &root,
    );
    let expected = h.flags.is_response
        && h.flags.authoritative
        && !h.flags.truncated
        && h.flags.opcode.value() == 0
        && q.qclass == 1
        && q.qtype == 1
        && rr.class == 1;
    assert_eq!(result.is_some(), expected);
    if let Some(decision) = result {
        let Decision::Complete(Status::Positive, records, ttl) = decision else {
            unreachable!()
        };
        assert!(
            matches!(records.as_slice(), [Value::A(ip)] if u32::from(*ip) == u32::from_be_bytes(bytes))
        );
        assert_eq!(ttl, if rr.ttl >> 31 == 1 { 0 } else { rr.ttl });
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn negative_with_soa() {
    let root = Name::ROOT;
    let child = Name::from_labels([&[kani::any::<u8>()][..]]).unwrap();
    let at_root: bool = kani::any();
    let exact: bool = kani::any();
    let name = if at_root { &root } else { &child };
    let mut q = question(name);
    q.qtype = kani::any();
    let n = NameRef::from(&root);
    let mut h = response_header();
    h.authorities = 1;
    let nx: bool = kani::any();
    h.flags.response_code = BaseRcode::new(if nx { 3 } else { 0 }).unwrap();
    let minimum: u32 = kani::any();
    let soa = Soa {
        mname: n,
        rname: n,
        serial: 0,
        refresh: 0,
        retry: 0,
        expire: 0,
        minimum,
    };
    let rr = Record {
        owner: if exact { name.into() } else { n },
        class: 1,
        ttl: kani::any(),
        data: Rdata::Soa(soa),
    };
    let result = classify(
        h,
        q,
        std::iter::empty(),
        std::iter::once(rr),
        name,
        q.qtype,
        &root,
    );
    if (nx && (exact || at_root)) || (q.qtype == 43 && exact && !at_root) {
        assert!(result.is_none());
        return;
    }
    let Some(Decision::Complete(status, records, ttl)) = result else {
        unreachable!()
    };
    assert!(records.is_empty());
    assert_eq!(status, if nx { Status::NxDomain } else { Status::NoData });
    assert_eq!(
        ttl,
        if rr.ttl >> 31 == 1 {
            0
        } else {
            rr.ttl.min(minimum)
        }
    );
}

#[kani::proof]
#[kani::unwind(3)]
fn cname_redirect() {
    let label: u8 = kani::any();
    let target = Name::from_labels([&[label][..]]).unwrap();
    let root = Name::ROOT;
    let mut h = response_header();
    h.answers = 1;
    let code = kani::any::<u8>() & 15;
    h.flags.response_code = BaseRcode::new(code).unwrap();
    let rr = Record {
        owner: (&root).into(),
        class: 1,
        ttl: kani::any(),
        data: Rdata::Cname((&target).into()),
    };
    let result = classify(
        h,
        question(&root),
        std::iter::once(rr),
        std::iter::empty(),
        &root,
        1,
        &root,
    );
    assert_eq!(result.is_some(), code == 0 || code == 3);
    if let Some(decision) = result {
        let Decision::Alias(name, ttl) = decision else {
            unreachable!()
        };
        assert!(matches!(name.as_wire(),[1,x,0] if *x == label));
        assert_eq!(ttl, if rr.ttl >> 31 == 1 { 0 } else { rr.ttl });
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn owner_and_question_must_match() {
    let [a, b, c]: [u8; 3] = kani::any();
    let wanted = Name::from_labels([&[a][..]]).unwrap();
    let echoed = Name::from_labels([&[b][..]]).unwrap();
    let owner = Name::from_labels([&[c][..]]).unwrap();
    let mut h = response_header();
    h.answers = 1;
    let rr = Record {
        owner: (&owner).into(),
        class: 1,
        ttl: 10,
        data: Rdata::A(&[192, 0, 2, 1]),
    };
    let result = classify(
        h,
        question(&echoed),
        std::iter::once(rr),
        std::iter::empty(),
        &wanted,
        1,
        &Name::ROOT,
    );
    let fold = |x: u8| if x >= 65 && x <= 90 { x + 32 } else { x };
    assert_eq!(result.is_some(), fold(a) == fold(b) && fold(a) == fold(c));
    if let Some(choice) = result {
        assert!(matches!(
            choice,
            Decision::Complete(Status::Positive, _, 10)
        ));
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn referral_candidate() {
    let root = Name::ROOT;
    let n = NameRef::from(&root);
    let mut h = response_header();
    h.authorities = 1;
    h.flags.authoritative = kani::any();
    let rr = Record {
        owner: n,
        class: kani::any(),
        ttl: 10,
        data: Rdata::Ns(n),
    };
    let result = classify(
        h,
        question(&root),
        std::iter::empty(),
        std::iter::once(rr),
        &root,
        1,
        &root,
    );
    assert_eq!(
        matches!(result, Some(Decision::Referral)),
        !h.flags.authoritative && rr.class == 1
    );
    assert_eq!(
        matches!(result, Some(Decision::Complete(Status::NoData, _, 0))),
        h.flags.authoritative && rr.class != 1
    );
}

// An authority SOA about a target must not shorten the alias lifetime.
// A second alias for the same owner must agree, ignoring ASCII case.
#[kani::proof]
#[kani::unwind(3)]
fn two_aliases_with_authority() {
    let root = Name::ROOT;
    let [a, b]: [u8; 2] = kani::any();
    let first = Name::from_labels([&[a][..]]).unwrap();
    let second = Name::from_labels([&[b][..]]).unwrap();
    let mut h = response_header();
    h.answers = 2;
    h.authorities = 1;
    let [x, y]: [u32; 2] = kani::any();
    let one = Record {
        owner: (&root).into(),
        class: 1,
        ttl: x,
        data: Rdata::Cname((&first).into()),
    };
    let two = Record {
        ttl: y,
        data: Rdata::Cname((&second).into()),
        ..one
    };
    let n = NameRef::from(&first);
    let soa = Soa {
        mname: n,
        rname: n,
        serial: 0,
        refresh: 0,
        retry: 0,
        expire: 0,
        minimum: 0,
    };
    let authority = Record {
        owner: n,
        class: 1,
        ttl: 0,
        data: Rdata::Soa(soa),
    };
    let result = classify(
        h,
        question(&root),
        std::iter::once(one).chain(std::iter::once(two)),
        std::iter::once(authority),
        &root,
        1,
        &root,
    );
    let fold = |v: u8| if (65..=90).contains(&v) { v + 32 } else { v };
    assert_eq!(result.is_some(), fold(a) == fold(b));
    if let Some(decision) = result {
        let Decision::Alias(name, ttl) = decision else {
            unreachable!()
        };
        assert!(matches!(name.as_wire(),[1,v,0] if fold(*v)==fold(a)));
        assert_eq!(ttl, if (x | y) >> 31 != 0 { 0 } else { x.min(y) });
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn unrelated_soa_and_wrong_type() {
    let root = Name::ROOT;
    let byte: u8 = kani::any();
    let other = Name::from_labels([&[byte][..]]).unwrap();
    let mut h = response_header();
    h.answers = 1;
    h.authorities = 1;
    let n = NameRef::from(&root);
    let answer = Record {
        owner: n,
        class: 1,
        ttl: 0,
        data: Rdata::Aaaa(&[0; 16]),
    };
    let soa = Soa {
        mname: n,
        rname: n,
        serial: 0,
        refresh: 0,
        retry: 0,
        expire: 0,
        minimum: 60,
    };
    let nx: bool = kani::any();
    h.flags.response_code = BaseRcode::new(if nx { 3 } else { 0 }).unwrap();
    let unrelated: bool = kani::any();
    let owner = if unrelated { (&other).into() } else { n };
    let authority = Record {
        owner,
        class: 1,
        ttl: 90,
        data: Rdata::Soa(soa),
    };
    let result = classify(
        h,
        question(&root),
        std::iter::once(answer),
        std::iter::once(authority),
        &root,
        1,
        &root,
    );
    assert_eq!(result.is_none(), unrelated || nx);
    if let Some(decision) = result {
        let Decision::Complete(Status::NoData, records, 60) = decision else {
            unreachable!()
        };
        assert!(records.is_empty());
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn alias_with_unrequested_address() {
    let root = Name::ROOT;
    let mut h = response_header();
    h.answers = 2;
    let mut q = question(&root);
    q.qtype = if kani::any() { 5 } else { 1 };
    let alias = Record {
        owner: (&root).into(),
        class: 1,
        ttl: 60,
        data: Rdata::Cname((&root).into()),
    };
    let other = Record {
        data: Rdata::Aaaa(&[0; 16]),
        class: kani::any(),
        ..alias
    };
    // Use concrete record layouts so the solver need not merge variants.
    let rejected = |a, b| {
        classify(
            h,
            q,
            std::iter::once(a).chain(std::iter::once(b)),
            std::iter::empty(),
            &root,
            q.qtype,
            &root,
        )
        .is_none()
    };
    assert_eq!(rejected(alias, other), other.class == 1);
    assert_eq!(rejected(other, alias), other.class == 1);
}

// RFC 6672 §3. Check acceptance after suffix substitution.
#[kani::proof]
#[kani::unwind(4)]
fn dname_requires_authority() {
    let [t, c]: [u8; 2] = kani::any();
    let target = Name::from_labels([&[t][..]]).unwrap();
    let supplied = Name::from_labels([&[c][..]]).unwrap();
    let present: bool = kani::any();
    let overflow: bool = kani::any();
    let mut flags = response_header().flags;
    flags.authoritative = kani::any();
    let code: u8 = kani::any();
    kani::assume(code <= 15);
    flags.response_code = BaseRcode::new(code).unwrap();
    let ttl = kani::any();
    let replacement = if overflow {
        Err(NameError::NameTooLong)
    } else {
        Ok(Some(target))
    };
    let result = response::dname(flags, replacement, present.then_some(&supplied), ttl);
    let agrees = !present || t.to_ascii_lowercase() == c.to_ascii_lowercase();
    let redirect = flags.authoritative && !overflow && agrees && matches!(code, 0 | 3);
    let too_long = flags.authoritative && overflow && !present && matches!(code, 0 | 6);
    assert_eq!(matches!(result, Some(Decision::TooLong)), too_long);
    assert_eq!(matches!(result, Some(Decision::Dname(..))), redirect);
    assert_eq!(result.is_none(), !redirect && !too_long);
    if let Some(Decision::Dname(next, lifetime)) = result {
        assert!(matches!(next.as_wire(), [1, a, 0] if *a == t));
        assert_eq!(lifetime, ttl);
    }
}

// Authoritative data uses the minimum effective TTL even if the second
// record duplicates the first and will be suppressed at publication.
#[kani::proof]
#[kani::unwind(4)]
fn address_set_lifetime() {
    let mut h = response_header();
    h.answers = 2;
    let root = Name::ROOT;
    let bytes: [[u8; 4]; 2] = kani::any();
    let ttl: [u32; 2] = kani::any();
    let records = [0usize, 1].map(|i| Record {
        owner: (&root).into(),
        class: 1,
        ttl: ttl[i],
        data: Rdata::A(&bytes[i]),
    });
    let Some(Decision::Complete(Status::Positive, values, lifetime)) = classify(
        h,
        question(&root),
        IntoIterator::into_iter(records),
        std::iter::empty(),
        &root,
        1,
        &root,
    ) else {
        unreachable!()
    };
    let expected = if (ttl[0] | ttl[1]) >= 1 << 31 {
        0
    } else {
        ttl[0].min(ttl[1])
    };
    assert_eq!(lifetime, expected);
    assert!(
        matches!(values.as_slice(), [Value::A(first), Value::A(second)]
        if u32::from(*first) == u32::from_be_bytes(bytes[0]) && u32::from(*second) == u32::from_be_bytes(bytes[1]))
    );
}
