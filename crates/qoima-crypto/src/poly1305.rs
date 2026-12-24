//! Poly1305, RFC 8439 section 2.5.
//!
//! Arithmetic mod 2^130 - 5 in five 26-bit limbs, so every product fits in
//! a `u64` and the code runs well on 32-bit cores.
//!
//! # Constant time
//! No branches or indices depend on the key, the message or the
//! accumulator. The final reduction picks between h and h - p with a mask.
//! Running time depends only on the message length. Assumes the target's
//! 32x32->64 multiply is constant time (true for Cortex-M33 `UMULL`).

use crate::zeroize::Zeroize;

const MASK26: u32 = 0x03ff_ffff;

/// Incremental Poly1305 state. Erased on drop.
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4],
    h: [u32; 5],
    buf: [u8; 16],
    buf_len: usize,
}

#[inline(always)]
fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl Poly1305 {
    /// Starts a MAC with the one-time key (r || s). r is clamped as in
    /// RFC 8439 section 2.5.1.
    pub fn new(key: &[u8; 32]) -> Self {
        // Clamping and splitting into 26-bit limbs in one go.
        let r = [
            le32(&key[0..4]) & 0x03ff_ffff,
            (le32(&key[3..7]) >> 2) & 0x03ff_ff03,
            (le32(&key[6..10]) >> 4) & 0x03ff_c0ff,
            (le32(&key[9..13]) >> 6) & 0x03f0_3fff,
            (le32(&key[12..16]) >> 8) & 0x000f_ffff,
        ];
        let s = [le32(&key[16..20]), le32(&key[20..24]), le32(&key[24..28]), le32(&key[28..32])];
        Poly1305 { r, s, h: [0; 5], buf: [0; 16], buf_len: 0 }
    }

    /// Processes one 16-byte block; `hibit` is 2^128 for full blocks (as a
    /// limb-4 value of 1 << 24) and zero for the padded final block.
    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r;
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let mut h0 = self.h[0] + (le32(&m[0..4]) & MASK26);
        let mut h1 = self.h[1] + ((le32(&m[3..7]) >> 2) & MASK26);
        let mut h2 = self.h[2] + ((le32(&m[6..10]) >> 4) & MASK26);
        let mut h3 = self.h[3] + ((le32(&m[9..13]) >> 6) & MASK26);
        let mut h4 = self.h[4] + ((le32(&m[12..16]) >> 8) | hibit);

        let w = |a: u32, b: u32| (a as u64) * (b as u64);
        // h *= r mod 2^130 - 5, using 2^130 = 5 (mod p) for the wrapped terms.
        let d0 = w(h0, r0) + w(h1, s4) + w(h2, s3) + w(h3, s2) + w(h4, s1);
        let mut d1 = w(h0, r1) + w(h1, r0) + w(h2, s4) + w(h3, s3) + w(h4, s2);
        let mut d2 = w(h0, r2) + w(h1, r1) + w(h2, r0) + w(h3, s4) + w(h4, s3);
        let mut d3 = w(h0, r3) + w(h1, r2) + w(h2, r1) + w(h3, r0) + w(h4, s4);
        let mut d4 = w(h0, r4) + w(h1, r3) + w(h2, r2) + w(h3, r1) + w(h4, r0);

        // Partial carry propagation.
        let mut c = (d0 >> 26) as u32;
        h0 = d0 as u32 & MASK26;
        d1 += c as u64;
        c = (d1 >> 26) as u32;
        h1 = d1 as u32 & MASK26;
        d2 += c as u64;
        c = (d2 >> 26) as u32;
        h2 = d2 as u32 & MASK26;
        d3 += c as u64;
        c = (d3 >> 26) as u32;
        h3 = d3 as u32 & MASK26;
        d4 += c as u64;
        c = (d4 >> 26) as u32;
        h4 = d4 as u32 & MASK26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;
        self.h = [h0, h1, h2, h3, h4];
    }

    /// Absorbs message bytes.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = core::cmp::min(16 - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 16 {
                return;
            }
            let b = self.buf;
            self.block(&b, 1 << 24);
            self.buf_len = 0;
        }
        while data.len() >= 16 {
            let (b, rest) = data.split_at(16);
            self.block(b.try_into().expect("16 bytes"), 1 << 24);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Absorbs zeros up to the next multiple of 16 bytes, as the AEAD
    /// construction requires (RFC 8439 section 2.8, pad16).
    pub fn pad16(&mut self) {
        if self.buf_len > 0 {
            let zeros = [0u8; 16];
            let n = 16 - self.buf_len;
            self.update(&zeros[..n]);
        }
    }

    /// Returns the 16-byte tag.
    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            // Final partial block: append 0x01, pad with zeros, no 2^128 bit.
            let mut b = [0u8; 16];
            b[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            b[self.buf_len] = 1;
            self.block(&b, 0);
            b.zeroize();
        }
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        // Full carry.
        let mut c = h1 >> 26;
        h1 &= MASK26;
        h2 += c;
        c = h2 >> 26;
        h2 &= MASK26;
        h3 += c;
        c = h3 >> 26;
        h3 &= MASK26;
        h4 += c;
        c = h4 >> 26;
        h4 &= MASK26;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= MASK26;
        h1 += c;

        // g = h + 5 - 2^130; if g did not go negative, h >= p and we use g.
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 26;
        g0 &= MASK26;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 26;
        g1 &= MASK26;
        let mut g2 = h2.wrapping_add(c);
        c = g2 >> 26;
        g2 &= MASK26;
        let mut g3 = h3.wrapping_add(c);
        c = g3 >> 26;
        g3 &= MASK26;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // mask = all ones if g4 is non-negative (top bit clear).
        let mask = (g4 >> 31).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        // h mod 2^128 as four 32-bit words.
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);

        // tag = (h + s) mod 2^128.
        let mut f = w0 as u64 + self.s[0] as u64;
        let t0 = f as u32;
        f = w1 as u64 + self.s[1] as u64 + (f >> 32);
        let t1 = f as u32;
        f = w2 as u64 + self.s[2] as u64 + (f >> 32);
        let t2 = f as u32;
        f = w3 as u64 + self.s[3] as u64 + (f >> 32);
        let t3 = f as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&t0.to_le_bytes());
        tag[4..8].copy_from_slice(&t1.to_le_bytes());
        tag[8..12].copy_from_slice(&t2.to_le_bytes());
        tag[12..16].copy_from_slice(&t3.to_le_bytes());
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r.zeroize();
        self.s.zeroize();
        self.h.zeroize();
        self.buf.zeroize();
    }
}

/// One-shot Poly1305.
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update(msg);
    p.finalize()
}
