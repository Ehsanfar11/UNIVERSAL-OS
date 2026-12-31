//! SHA-512 (FIPS 180-4) through the RustCrypto `sha2` crate (`no_std`).
//!
//! Phase 5 used a hand-written SHA-512. Phase 6 uses the maintained `sha2`
//! crate; this small wrapper keeps the old function names for host tests.

use sha2::{Digest, Sha512 as Inner};

pub struct Sha512 {
    inner: Inner,
}

impl Sha512 {
    pub fn new() -> Self {
        Sha512 {
            inner: Inner::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub fn finalize(self) -> [u8; 64] {
        let out = self.inner.finalize();
        let mut buf = [0u8; 64];
        buf.copy_from_slice(&out);
        buf
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    h.finalize()
}
