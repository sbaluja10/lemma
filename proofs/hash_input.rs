//! Check the complete input to the cache hasher. No assumptions about collisions.
#![allow(dead_code)]
const HEADER_LEN: usize = 12;

mod name {
    include!("../src/name.rs");

    // Over-approximate valid names. Unused backing bytes are arbitrary
    // so the check also catches accidental hashing past the root.
    pub(super) fn expanded(wire: [u8; MAX_NAME_LEN], len: u8) -> Name {
        Name { wire, len }
    }
}

use std::hash::{Hash, Hasher};

struct Input {
    bytes: [u8; 256],
    used: usize,
}
impl Hasher for Input {
    fn finish(&self) -> u64 {
        unreachable!()
    }
    fn write(&mut self, data: &[u8]) {
        let end = self.used + data.len();
        self.bytes[self.used..end].copy_from_slice(data);
        self.used = end;
    }
}

#[kani::proof]
#[kani::unwind(257)]
fn folded_cache_bytes() {
    let len: u8 = kani::any();
    kani::assume(len > 0);
    let bytes: [u8; 255] = kani::any();
    let name = name::expanded(bytes, len);
    let mut input = Input {
        bytes: [0; 256],
        used: 0,
    };
    name.hash(&mut input);
    assert_eq!(input.used, usize::from(len) + 1);
    assert_eq!(input.bytes[0], len);
    let i = usize::from(kani::any::<u8>());
    kani::assume(i < usize::from(len));
    let b = bytes[i];
    let lower = if (65..=90).contains(&b) { b + 32 } else { b };
    assert_eq!(input.bytes[i + 1], lower);
}
