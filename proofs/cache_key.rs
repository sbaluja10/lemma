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
