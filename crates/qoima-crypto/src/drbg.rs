//! HMAC_DRBG with SHA-256, NIST SP 800-90A Rev. 1 section 10.1.2.
//!
//! The simulator seeds it from the operating system; the firmware will seed
//! it from the RP2350 TRNG. Either way the caller supplies the entropy and
//! this code only does the deterministic part.
//!
//! Prediction resistance is not offered; callers reseed explicitly. Security
//! strength is 256 bits, so instantiation requires at least 32 bytes of
//! entropy input (section 10.1, table 2, and section 8.6.7).
//!
//! # Constant time
//! All operations are HMAC computations over fixed-size state; nothing
//! branches on the internal state or the inputs' contents.

use crate::hmac::Hmac;
use crate::sha256::Sha256;
use crate::zeroize::Zeroize;

/// Most bytes one `generate` call may return (2^19 bits, table 2).
pub const MAX_REQUEST: usize = 1 << 16;
/// Generate calls allowed between reseeds (2^48, table 2).
pub const RESEED_INTERVAL: u64 = 1 << 48;
/// Minimum entropy input for 256-bit security strength.
pub const MIN_ENTROPY: usize = 32;

/// DRBG errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrbgError {
    /// Less than [`MIN_ENTROPY`] bytes of entropy input.
    NotEnoughEntropy,
    /// More than [`MAX_REQUEST`] bytes requested in one call.
    RequestTooLarge,
    /// The reseed counter passed [`RESEED_INTERVAL`]; call `reseed`.
    ReseedRequired,
}

/// HMAC_DRBG state (K, V, reseed_counter). Erased on drop.
pub struct HmacDrbg {
    k: [u8; 32],
    v: [u8; 32],
    reseed_counter: u64,
}

fn hmac_parts(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new(key);
    for p in parts {
        m.update(p);
    }
    m.finalize()
}

impl HmacDrbg {
    /// HMAC_DRBG_Update, section 10.1.2.2.
    fn update(&mut self, provided: &[&[u8]]) {
        let empty = provided.iter().all(|p| p.is_empty());
        let mut parts: [&[u8]; 6] = [&[]; 6];
        parts[0] = &self.v;
        parts[1] = &[0x00];
        for (slot, p) in parts[2..].iter_mut().zip(provided.iter()) {
            *slot = p;
        }
        self.k = hmac_parts(&self.k, &parts[..2 + provided.len()]);
        self.v = hmac_parts(&self.k, &[&self.v]);
        if empty {
            return;
        }
        let mut parts: [&[u8]; 6] = [&[]; 6];
        parts[0] = &self.v;
        parts[1] = &[0x01];
        for (slot, p) in parts[2..].iter_mut().zip(provided.iter()) {
            *slot = p;
        }
        self.k = hmac_parts(&self.k, &parts[..2 + provided.len()]);
        self.v = hmac_parts(&self.k, &[&self.v]);
    }

    /// HMAC_DRBG_Instantiate, section 10.1.2.3.
    pub fn new(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Result<Self, DrbgError> {
        if entropy.len() < MIN_ENTROPY {
            return Err(DrbgError::NotEnoughEntropy);
        }
        Ok(Self::new_unchecked(entropy, nonce, personalization))
    }

    /// Instantiate without the entropy-length check. Only for known-answer
    /// tests whose vectors use shorter inputs.
    #[doc(hidden)]
    pub fn new_unchecked(entropy: &[u8], nonce: &[u8], personalization: &[u8]) -> Self {
        let mut d = HmacDrbg { k: [0x00; 32], v: [0x01; 32], reseed_counter: 1 };
        d.update(&[entropy, nonce, personalization]);
        d
    }

    /// HMAC_DRBG_Reseed, section 10.1.2.4.
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), DrbgError> {
        if entropy.len() < MIN_ENTROPY {
            return Err(DrbgError::NotEnoughEntropy);
        }
        self.reseed_unchecked(entropy, additional);
        Ok(())
    }

    #[doc(hidden)]
    pub fn reseed_unchecked(&mut self, entropy: &[u8], additional: &[u8]) {
        self.update(&[entropy, additional]);
        self.reseed_counter = 1;
    }

    /// HMAC_DRBG_Generate, section 10.1.2.5.
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), DrbgError> {
        if out.len() > MAX_REQUEST {
            return Err(DrbgError::RequestTooLarge);
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(DrbgError::ReseedRequired);
        }
        if !additional.is_empty() {
            self.update(&[additional]);
        }
        for chunk in out.chunks_mut(32) {
            self.v = hmac_parts(&self.k, &[&self.v]);
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(&[additional]);
        self.reseed_counter += 1;
        Ok(())
    }
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
    }
}
