//! ChaCha20 (RFC 8439 sections 2.1-2.4) and HChaCha20
//! (draft-irtf-cfrg-xchacha-03 section 2.2).
//!
//! # Constant time
//! ARX operations only. Running time depends only on the data length.

use crate::zeroize::Zeroize;

/// "expand 32-byte k", RFC 8439 section 2.3.
const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

/// The quarter round, RFC 8439 section 2.1.
#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// 20 rounds: 10 iterations of a column round and a diagonal round
/// (RFC 8439 section 2.3).
fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        qr(s, 0, 4, 8, 12);
        qr(s, 1, 5, 9, 13);
        qr(s, 2, 6, 10, 14);
        qr(s, 3, 7, 11, 15);
        qr(s, 0, 5, 10, 15);
        qr(s, 1, 6, 11, 12);
        qr(s, 2, 7, 8, 13);
        qr(s, 3, 4, 9, 14);
    }
}

fn load_key(key: &[u8; 32], s: &mut [u32; 16]) {
    s[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
}

/// The ChaCha20 block function, RFC 8439 section 2.3.
pub fn block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    load_key(key, &mut init);
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
    }
    let mut s = init;
    rounds(&mut s);
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    s.zeroize();
    init.zeroize();
    out
}

/// Error for messages that would wrap the 32-bit block counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterOverflow;

/// XORs the ChaCha20 keystream starting at block `counter` into `data`
/// (RFC 8439 section 2.4). Encryption and decryption are the same.
pub fn apply_keystream(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &mut [u8]) -> Result<(), CounterOverflow> {
    let blocks = data.len().div_ceil(64) as u64;
    if counter as u64 + blocks > (u32::MAX as u64) + 1 {
        return Err(CounterOverflow);
    }
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        let mut ks = block(key, counter.wrapping_add(i as u32), nonce);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= k;
        }
        ks.zeroize();
    }
    Ok(())
}

/// HChaCha20, draft-irtf-cfrg-xchacha-03 section 2.2: the ChaCha20 rounds on
/// (constants, key, 16-byte nonce) without the final addition, returning
/// state words 0..3 and 12..15.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut s = [0u32; 16];
    load_key(key, &mut s);
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes([nonce[4 * i], nonce[4 * i + 1], nonce[4 * i + 2], nonce[4 * i + 3]]);
    }
    rounds(&mut s);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + 4 * i..16 + 4 * i + 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    s.zeroize();
    out
}
