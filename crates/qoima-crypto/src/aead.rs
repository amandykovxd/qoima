//! ChaCha20-Poly1305 (RFC 8439 section 2.8) and XChaCha20-Poly1305
//! (draft-irtf-cfrg-xchacha-03 section 2.3).
//!
//! # Constant time
//! Encryption and tag computation run in time that depends only on the
//! lengths. Decryption computes the expected tag, compares it with
//! [`crate::ct::eq_bytes`], and only then decrypts; on failure the buffer is
//! left as it was (still ciphertext) and nothing else is revealed.

use crate::chacha20::{self, hchacha20};
use crate::ct::eq_bytes;
use crate::poly1305::Poly1305;
use crate::zeroize::Zeroize;

/// Tag length in bytes.
pub const TAG_LEN: usize = 16;

/// AEAD errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// The tag did not match: wrong key, nonce, associated data, or the
    /// ciphertext was modified.
    Authentication,
    /// The message is longer than ChaCha20's 32-bit block counter allows
    /// (about 256 GiB).
    TooLong,
}

fn tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    // One-time Poly1305 key: first 32 bytes of block 0 (section 2.6).
    let mut block0 = chacha20::block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[..32]);
    block0.zeroize();
    let mut mac = Poly1305::new(&otk);
    otk.zeroize();
    mac.update(aad);
    mac.pad16();
    mac.update(ct);
    mac.pad16();
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.finalize()
}

/// Encrypts `buf` in place with ChaCha20-Poly1305 and returns the tag.
pub fn chacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    chacha20::apply_keystream(key, 1, nonce, buf).map_err(|_| AeadError::TooLong)?;
    Ok(tag(key, nonce, aad, buf))
}

/// Verifies `tag` and, only if it matches, decrypts `buf` in place.
pub fn chacha20poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    tag_in: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    if buf.len().div_ceil(64) as u64 > u32::MAX as u64 {
        return Err(AeadError::TooLong);
    }
    let mut expected = tag(key, nonce, aad, buf);
    let ok = eq_bytes(&expected, tag_in).declassify();
    expected.zeroize();
    if !ok {
        return Err(AeadError::Authentication);
    }
    chacha20::apply_keystream(key, 1, nonce, buf).map_err(|_| AeadError::TooLong)
}

/// Derives the XChaCha20 subkey and 12-byte nonce (draft section 2.3).
fn xsubkey(key: &[u8; 32], nonce: &[u8; 24]) -> ([u8; 32], [u8; 12]) {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce[..16]);
    let subkey = hchacha20(key, &n16);
    let mut n12 = [0u8; 12];
    n12[4..].copy_from_slice(&nonce[16..]);
    (subkey, n12)
}

/// Encrypts `buf` in place with XChaCha20-Poly1305 and returns the tag.
/// The 24-byte nonce is large enough to be chosen at random.
pub fn xchacha20poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; TAG_LEN], AeadError> {
    let (mut sk, n12) = xsubkey(key, nonce);
    let r = chacha20poly1305_seal(&sk, &n12, aad, buf);
    sk.zeroize();
    r
}

/// Verifies `tag` and, only if it matches, decrypts `buf` in place.
pub fn xchacha20poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    tag_in: &[u8; TAG_LEN],
) -> Result<(), AeadError> {
    let (mut sk, n12) = xsubkey(key, nonce);
    let r = chacha20poly1305_open(&sk, &n12, aad, buf, tag_in);
    sk.zeroize();
    r
}
