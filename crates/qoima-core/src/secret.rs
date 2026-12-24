//! Text that holds a secret, such as a mnemonic sentence.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::zeroize::Zeroize;

/// A UTF-8 string that is erased when dropped and never printed by
/// `Debug`.
pub struct SecretString(Vec<u8>);

impl SecretString {
    /// Takes ownership of `s`.
    pub fn new(s: String) -> Self {
        SecretString(s.into_bytes())
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        // Only ever built from a `String`, so always UTF-8.
        core::str::from_utf8(&self.0).expect("built from a String")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(..)")
    }
}
