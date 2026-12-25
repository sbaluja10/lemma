//! SOA authority and lifetime checks for negative responses.
include!("support/response.rs");

// Split independent SOA owner choices before exploring the classifier.
// At the root both owner paths refer to the root. Keep both paths symbolic.
#[kani::proof]
#[kani::unwind(3)]
fn negative_at_root() {
    negative_case(true, kani::any());
}

#[kani::proof]
#[kani::unwind(3)]
fn negative_with_parent_soa() {
    negative_case(false, false);
}

#[kani::proof]
#[kani::unwind(3)]
fn negative_with_soa() {
    negative_case(false, true);
}

fn negative_case(at_root: bool, exact: bool) {
    let root = Name::ROOT;
    let child = Name::from_labels([&[kani::any::<u8>()][..]]).unwrap();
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
