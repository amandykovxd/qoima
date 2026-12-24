//! HMAC, RFC 2104 section 2 (equivalently FIPS 198-1 section 4).
//!
//! # Constant time
//! Key processing and both hash passes run in time that depends only on the
//! key and message lengths. Tags are compared with [`crate::ct::eq_bytes`] by
//! [`verify`].

use crate::ct::{Choice, eq_bytes};
use crate::hash::HashFunction;
use crate::zeroize::Zeroize;

/// Largest block size of the hashes we instantiate HMAC with (SHA-512).
const MAX_BLOCK: usize = 128;

/// An HMAC computation in progress. Holds key-derived state and erases it on
/// drop (the inner hash states erase themselves).
#[derive(Clone)]
pub struct Hmac<H: HashFunction> {
    inner: H,
    outer: H,
}

impl<H: HashFunction> Hmac<H> {
    /// Starts an HMAC with `key`. Keys longer than the block size are hashed
    /// first, as RFC 2104 section 2 requires.
    pub fn new(key: &[u8]) -> Self {
        assert!(H::BLOCK_LEN <= MAX_BLOCK);
        let mut k0 = [0u8; MAX_BLOCK];
        if key.len() > H::BLOCK_LEN {
            let mut d = H::digest(key);
            k0[..H::OUTPUT_LEN].copy_from_slice(d.as_ref());
            d.as_mut().zeroize();
        } else {
            k0[..key.len()].copy_from_slice(key);
        }
        let mut pad = [0u8; MAX_BLOCK];
        for (p, k) in pad.iter_mut().zip(k0.iter()).take(H::BLOCK_LEN) {
            *p = k ^ 0x36;
        }
        let mut inner = H::new();
        inner.update(&pad[..H::BLOCK_LEN]);
        for (p, k) in pad.iter_mut().zip(k0.iter()).take(H::BLOCK_LEN) {
            *p = k ^ 0x5c;
        }
        let mut outer = H::new();
        outer.update(&pad[..H::BLOCK_LEN]);
        k0.zeroize();
        pad.zeroize();
        Hmac { inner, outer }
    }

    /// Absorbs message bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Returns the tag.
    pub fn finalize(self) -> H::Output {
        let Hmac { inner, mut outer } = self;
        let mut ih = inner.finalize();
        outer.update(ih.as_ref());
        ih.as_mut().zeroize();
        outer.finalize()
    }
}

/// HMAC of `data` under `key`, in one call.
pub fn hmac<H: HashFunction>(key: &[u8], data: &[u8]) -> H::Output {
    let mut m = Hmac::<H>::new(key);
    m.update(data);
    m.finalize()
}

/// Checks `tag` (possibly truncated, at least 10 bytes per RFC 2104 section 5)
/// against the HMAC of `data`.
///
/// # Constant time
/// Constant time in the tag contents; the tag length is public.
pub fn verify<H: HashFunction>(key: &[u8], data: &[u8], tag: &[u8]) -> Choice {
    if tag.len() > H::OUTPUT_LEN || tag.len() < 10 {
        return Choice::FALSE;
    }
    let mut full = hmac::<H>(key, data);
    let ok = eq_bytes(&full.as_ref()[..tag.len()], tag);
    full.as_mut().zeroize();
    ok
}

/// HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac::<crate::sha256::Sha256>(key, data)
}

/// HMAC-SHA512.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    hmac::<crate::sha512::Sha512>(key, data)
}
