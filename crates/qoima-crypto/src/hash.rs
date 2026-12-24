//! The interface shared by the hash functions, used by HMAC and PBKDF2.

/// An iterated hash function with a fixed block and output size.
pub trait HashFunction: Clone {
    /// Input block size in bytes (the `B` of RFC 2104).
    const BLOCK_LEN: usize;
    /// Digest size in bytes (the `L` of RFC 2104).
    const OUTPUT_LEN: usize;
    /// The digest, a byte array of `OUTPUT_LEN` bytes.
    type Output: AsRef<[u8]> + AsMut<[u8]> + Copy;

    /// A fresh hash state.
    fn new() -> Self;
    /// Absorbs `data`.
    fn update(&mut self, data: &[u8]);
    /// Finishes and returns the digest.
    fn finalize(self) -> Self::Output;

    /// Hashes `data` in one call.
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}
