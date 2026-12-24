//! Xoshiro256**, seeded from SHA-256, exactly as BCR-2024-001 uses it to
//! pick the fragments mixed into each fountain-coded part.
//!
//! This is not a cryptographic generator and is never used for secrets.
//! Sender and receiver run it with the same public seed so they agree on
//! which fragments a part contains.

use alloc::vec::Vec;
use qoima_crypto::sha256::sha256;

/// The generator state.
#[derive(Clone, Debug)]
pub struct Xoshiro256 {
    s: [u64; 4],
}

impl Xoshiro256 {
    /// Seeds from SHA-256 of `seed`, reading the digest as four
    /// big-endian 64-bit words.
    pub fn from_seed(seed: &[u8]) -> Xoshiro256 {
        let d = sha256(seed);
        let mut s = [0u64; 4];
        for (i, w) in s.iter_mut().enumerate() {
            *w = u64::from_be_bytes(d[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        }
        Xoshiro256 { s }
    }

    /// Seeds from the big-endian bytes of a CRC-32 value.
    pub fn from_crc32(crc: u32) -> Xoshiro256 {
        Self::from_seed(&crc.to_be_bytes())
    }

    /// The next 64-bit output.
    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// A double in [0, 1): the next output divided by 2^64, rounding the
    /// output to the nearest double first, as the reference does.
    pub fn next_double(&mut self) -> f64 {
        // 2^64 exactly; u64::MAX as f64 rounds up to it.
        const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
        self.next_u64() as f64 / TWO_POW_64
    }

    /// An integer in `low..=high`, by scaling [`next_double`](Self::next_double).
    pub fn next_int(&mut self, low: u64, high: u64) -> u64 {
        debug_assert!(low <= high);
        let count = (high - low + 1) as f64;
        // The product is below `count`, so the truncating cast is in range.
        (self.next_double() * count) as u64 + low
    }

    /// A byte, as `next_int(0, 255)`.
    pub fn next_byte(&mut self) -> u8 {
        self.next_int(0, 255) as u8
    }

    /// `n` bytes from [`next_byte`](Self::next_byte).
    pub fn next_data(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_byte()).collect()
    }
}
