//! BLAKE2b, RFC 7693.
//!
//! Section references: 2.7 (permutations SIGMA), 3.1 (mixing function G),
//! 3.2 (compression function F), 3.3 (padding and parameter block),
//! 2.6 (IV, equal to the SHA-512 IV).
//!
//! Supports keyed hashing and any output length from 1 to 64 bytes, which
//! Argon2 needs.
//!
//! # Constant time
//! ARX operations only; SIGMA indices depend on the round number, not on
//! data. Running time depends only on the input, key and output lengths.

use crate::zeroize::Zeroize;

const IV: [u64; 8] = crate::sha512::H0;

/// RFC 7693 section 2.7.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// Mixing function G, RFC 7693 section 3.1 (R1..R4 = 32, 24, 16, 63).
#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// Compression function F, RFC 7693 section 3.2.
fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
    let mut m = [0u64; 16];
    for (i, c) in block.as_chunks::<8>().0.iter().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(c);
        m[i] = u64::from_le_bytes(b);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= t as u64;
    v[13] ^= (t >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for i in 0..12 {
        let s = &SIGMA[i % 10];
        g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
    m.zeroize();
    v.zeroize();
}

/// Errors from parameter validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blake2bError {
    /// Output length must be 1..=64.
    BadOutputLength,
    /// Key length must be 0..=64.
    BadKeyLength,
}

/// An incremental BLAKE2b state. Erased on drop.
#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    /// Bytes compressed so far (the counter t).
    t: u128,
    out_len: usize,
}

impl Blake2b {
    /// Unkeyed BLAKE2b with `out_len` bytes of output.
    pub fn new(out_len: usize) -> Result<Self, Blake2bError> {
        Self::new_keyed(out_len, &[])
    }

    /// Keyed BLAKE2b (RFC 7693 section 3.3: the key, padded to a full block,
    /// is the first data block).
    pub fn new_keyed(out_len: usize, key: &[u8]) -> Result<Self, Blake2bError> {
        if out_len == 0 || out_len > 64 {
            return Err(Blake2bError::BadOutputLength);
        }
        if key.len() > 64 {
            return Err(Blake2bError::BadKeyLength);
        }
        let mut h = IV;
        // Parameter block word 0: digest length, key length, fanout 1, depth 1.
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ (out_len as u64);
        let mut s = Blake2b { h, buf: [0; 128], buf_len: 0, t: 0, out_len };
        if !key.is_empty() {
            let mut block = [0u8; 128];
            block[..key.len()].copy_from_slice(key);
            s.update(&block);
            block.zeroize();
        }
        Ok(s)
    }

    /// Absorbs `data`. The final block is held back until `finalize`, because
    /// it must be compressed with the last-block flag.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.buf_len == 128 {
                self.t += 128;
                let block = self.buf;
                compress(&mut self.h, &block, self.t, false);
                self.buf_len = 0;
            }
            let take = core::cmp::min(128 - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
    }

    /// Writes the digest into `out`, which must be exactly `out_len` bytes.
    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(out.len(), self.out_len);
        self.t += self.buf_len as u128;
        for b in self.buf[self.buf_len..].iter_mut() {
            *b = 0;
        }
        let block = self.buf;
        compress(&mut self.h, &block, self.t, true);
        let mut full = [0u8; 64];
        for (c, w) in full.as_chunks_mut::<8>().0.iter_mut().zip(self.h.iter()) {
            c.copy_from_slice(&w.to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
        full.zeroize();
    }
}

impl Drop for Blake2b {
    fn drop(&mut self) {
        self.h.zeroize();
        self.buf.zeroize();
    }
}

/// BLAKE2b-512 of `data`.
pub fn blake2b512(data: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut s = Blake2b::new(64).expect("valid length");
    s.update(data);
    s.finalize_into(&mut out);
    out
}
