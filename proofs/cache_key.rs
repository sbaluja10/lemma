//! Exercise the actual flight key, including Rust's tuple equality and hashing.
include!("../src/lib.rs");
use std::hash::{Hash, Hasher};

// Record the bytes supplied to the hasher. A real hash can collide.
#[derive(Default)]
struct Trace {
    bytes: [u8; 6],
    used: usize,
}

impl Hasher for Trace {
    fn finish(&self) -> u64 {
        unreachable!()
    }

    fn write(&mut self, bytes: &[u8]) {
        let end = self.used + bytes.len();
        self.bytes[self.used..end].copy_from_slice(bytes);
        self.used = end;
    }
}

fn trace(key: &(Name, u16)) -> [u8; 6] {
    let mut trace = Trace::default();
    key.hash(&mut trace);
    assert_eq!(trace.used, 6);
    trace.bytes
}

fn fold(b: u8) -> u8 {
    if (b'A'..=b'Z').contains(&b) {
        b + 32
    } else {
        b
    }
}

#[kani::proof]
#[kani::unwind(7)]
fn flight_key_identity() {
    let a: u8 = kani::any();
    let b: u8 = kani::any();
    let x: u16 = kani::any();
    let y: u16 = kani::any();
    let left = (Name::from_labels([[a].as_slice()]).unwrap(), x);
    let right = (Name::from_labels([[b].as_slice()]).unwrap(), y);
    let equal = fold(a) == fold(b) && x == y;
    assert_eq!(left == right, equal);
    let [first, second] = x.to_ne_bytes();
    let stream = trace(&left);
    assert_eq!(stream, [3, 1, fold(a), 0, first, second]);
    assert_eq!(stream == trace(&right), equal);
}

#[allow(dead_code)]
#[path = "../src/cache_bucket.rs"]
mod bucket;

#[kani::proof]
#[kani::unwind(2)]
fn single_bucket_scope() {
    use bucket::Bucket;
    let stored: u16 = kani::any();
    let asked: u16 = kani::any();
    let value: u32 = kani::any();
    let nx = Bucket::Nx(value);
    let typed = Bucket::Small((stored, value), None);
    assert_eq!(nx.len(), 1);
    assert_eq!(typed.len(), 1);
    assert_eq!(nx.get(asked), Some(&value));
    assert_eq!(typed.get(asked).is_some(), asked == stored);
    assert_eq!(typed.get(stored), Some(&value));
}

#[kani::proof]
#[kani::unwind(2)]
fn paired_bucket_eviction() {
    use bucket::Bucket;
    let a: u16 = kani::any();
    let b: u16 = kani::any();
    kani::assume(a != b);
    let x: u32 = kani::any();
    let y: u32 = kani::any();
    let mut entries = Bucket::Small((a, x), Some((b, y)));
    assert_eq!(entries.len(), 2);
    let asked: u16 = kani::any();
    let expected = if asked == a {
        Some(x)
    } else if asked == b {
        Some(y)
    } else {
        None
    };
    assert_eq!(entries.get(asked).copied(), expected);
    let (ty, old, kept, value) = if kani::any() {
        (a, x, b, y)
    } else {
        (b, y, a, x)
    };
    assert_eq!(entries.remove(ty), (old, false));
    assert_eq!(entries.len(), 1);
    assert_eq!(entries.any_type(), kept);
    assert!(entries.get(ty).is_none());
    assert_eq!(entries.get(kept), Some(&value));
    assert_eq!(entries.remove(kept), (value, true));
}
