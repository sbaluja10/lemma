//! RES-03. Retention must preserve data after the response buffer is released.
include!("../src/lib.rs");
#[path = "../src/answer.rs"]
#[allow(dead_code)]
mod answer;
use answer::Value;

#[kani::proof]
fn address_octets() {
    let v4: [u8; 4] = kani::any();
    let v6: [u8; 16] = kani::any();
    let a = Rdata::A(&v4);
    let aaaa = Rdata::Aaaa(&v6);
    assert_eq!(a.kind(), 1);
    assert_eq!(aaaa.kind(), 28);
    assert!(matches!(a.retained(), Value::A(ip) if ip.octets() == v4));
    assert!(matches!(aaaa.retained(), Value::Aaaa(ip) if ip.octets() == v6));
}

#[kani::proof]
#[kani::unwind(9)]
fn retained_bytes() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= bytes.len());
    let kind = kani::any();
    let data = Rdata::Unknown {
        kind,
        bytes: &bytes[..len],
    };
    assert_eq!(data.kind(), kind);
    let Value::Unknown {
        kind: saved,
        bytes: copy,
    } = data.retained()
    else {
        unreachable!()
    };
    assert_eq!(saved, kind);
    assert_eq!(&*copy, &bytes[..len]);
    let txt = Rdata::Txt(&bytes[..len]);
    assert_eq!(txt.kind(), 16);
    assert!(matches!(txt.retained(), Value::Txt(s) if &*s == &bytes[..len]));
}

#[kani::proof]
#[kani::unwind(3)]
fn retained_names() {
    let label: [u8; 2] = kani::any();
    let name = Name::from_labels([&label[..]]).unwrap();
    let exact = |name: &Name| {
        let wire = name.as_wire();
        wire.len() == 4
            && wire[0] == 2
            && wire[1] == label[0]
            && wire[2] == label[1]
            && wire[3] == 0
    };
    let wire = [2, label[0], label[1], 0];
    let n = NameRef::from(&name).with_checked_wire(&wire);
    let ns = Rdata::Ns(n);
    let cname = Rdata::Cname(n);
    let ptr = Rdata::Ptr(n);
    let preference = kani::any();
    let mx = Rdata::Mx {
        preference,
        exchange: n,
    };
    assert_eq!(
        (ns.kind(), cname.kind(), ptr.kind(), mx.kind()),
        (2, 5, 12, 15)
    );
    assert!(matches!(ns.retained(), Value::Ns(s) if exact(&s)));
    assert!(matches!(cname.retained(), Value::Cname(s) if exact(&s)));
    assert!(matches!(ptr.retained(), Value::Ptr(s) if exact(&s)));
    let Value::Mx {
        preference: saved,
        exchange,
    } = mx.retained()
    else {
        unreachable!()
    };
    assert_eq!(saved, preference);
    assert!(exact(&exchange));
}

#[kani::proof]
#[kani::unwind(3)]
fn retained_soa() {
    let [a, b]: [u8; 2] = kani::any();
    let m = Name::from_labels([&[a][..]]).unwrap();
    let r = Name::from_labels([&[b][..]]).unwrap();
    let [serial, refresh, retry, expire, minimum]: [u32; 5] = kani::any();
    let m_wire = [1, a, 0];
    let r_wire = [1, b, 0];
    let data = Rdata::Soa(Soa {
        mname: NameRef::from(&m).with_checked_wire(&m_wire),
        rname: NameRef::from(&r).with_checked_wire(&r_wire),
        serial,
        refresh,
        retry,
        expire,
        minimum,
    });
    assert_eq!(data.kind(), 6);
    let Value::Soa(copy) = data.retained() else {
        unreachable!()
    };
    assert!(matches!(copy.mname.as_wire(), [1, x, 0] if *x == a));
    assert!(matches!(copy.rname.as_wire(), [1, x, 0] if *x == b));
    assert_eq!(copy.serial, serial);
    assert_eq!(copy.refresh, refresh);
    assert_eq!(copy.retry, retry);
    assert_eq!(copy.expire, expire);
    assert_eq!(copy.minimum, minimum);
}

// A byte can encode any equality partition of eight values. The algorithm
// depends only on Eq and moves whole values, never their contents.
#[kani::proof]
#[kani::unwind(10)]
fn stable_small_rrset() {
    let input: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= input.len());
    let mut output = input;
    let count = answer::compact(&mut output[..n]);
    let mut rank = 0;
    for i in 0..n {
        let mut first = true;
        for j in 0..i {
            first &= input[j] != input[i];
        }
        if first {
            assert!(rank < count);
            assert_eq!(output[rank], input[i]);
            rank += 1;
        }
    }
    assert_eq!(count, rank);
}
