//! Randomness: 48 bytes from the operating system seed our HMAC_DRBG
//! (NIST SP 800-90A), which then produces every random value.

use qoima_crypto::drbg::HmacDrbg;
use std::fs::File;
use std::io::Read;

/// Reads `n` bytes from `/dev/urandom`.
fn os_bytes(out: &mut [u8]) -> std::io::Result<()> {
    File::open("/dev/urandom")?.read_exact(out)
}

/// A DRBG seeded from the operating system.
pub fn system_drbg() -> std::io::Result<HmacDrbg> {
    let mut entropy = [0u8; 32];
    let mut nonce = [0u8; 16];
    os_bytes(&mut entropy)?;
    os_bytes(&mut nonce)?;
    let d = HmacDrbg::new(&entropy, &nonce, b"qoima-sim v1").map_err(|_| std::io::Error::other("drbg"))?;
    qoima_crypto::zeroize::Zeroize::zeroize(&mut entropy);
    Ok(d)
}
