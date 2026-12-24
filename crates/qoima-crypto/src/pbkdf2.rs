//! PBKDF2, RFC 8018 section 5.2, with HMAC as the PRF.
//!
//! BIP-39 uses PBKDF2-HMAC-SHA512 with 2048 iterations to turn a mnemonic
//! into a seed.
//!
//! # Constant time
//! The work is fixed by the iteration count and the lengths; no branch or
//! index depends on the password, salt or intermediate values.

use crate::hash::HashFunction;
use crate::hmac::Hmac;
use crate::zeroize::Zeroize;

/// Fills `out` with PBKDF2-HMAC-`H`(password, salt, iterations).
///
/// Panics if `iterations` is zero or `out` is longer than
/// `(2^32 - 1) * hLen` (RFC 8018 section 5.2 step 1).
pub fn pbkdf2_hmac<H: HashFunction>(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    assert!(iterations >= 1, "PBKDF2 needs at least one iteration");
    let hlen = H::OUTPUT_LEN;
    assert!((out.len() as u64) <= (u32::MAX as u64) * hlen as u64, "derived key too long");
    // The keyed PRF state is computed once and cloned for each call.
    let prf = Hmac::<H>::new(password);
    for (i, chunk) in out.chunks_mut(hlen).enumerate() {
        // Step 3: T_i = F(P, S, c, i), with INT(i) big-endian and 1-based.
        let block_index = (i as u32) + 1;
        let mut m = prf.clone();
        m.update(salt);
        m.update(&block_index.to_be_bytes());
        let mut u = m.finalize();
        let mut t = u;
        for _ in 1..iterations {
            let mut m = prf.clone();
            m.update(u.as_ref());
            u = m.finalize();
            for (a, b) in t.as_mut().iter_mut().zip(u.as_ref().iter()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&t.as_ref()[..chunk.len()]);
        u.as_mut().zeroize();
        t.as_mut().zeroize();
    }
}

/// PBKDF2-HMAC-SHA512.
pub fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2_hmac::<crate::sha512::Sha512>(password, salt, iterations, out)
}

/// PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2_hmac::<crate::sha256::Sha256>(password, salt, iterations, out)
}
