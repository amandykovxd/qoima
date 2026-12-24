//! Mnemonic sentences (BIP-39), English wordlist.
//!
//! * Entropy to words and the checksum: BIP-39 section "Generating the
//!   mnemonic".
//! * Seed: section "From mnemonic to seed", PBKDF2-HMAC-SHA512 with 2048
//!   iterations and salt `"mnemonic" || passphrase`.
//!
//! # Passphrases
//! BIP-39 applies Unicode NFKD to the sentence and the passphrase. The
//! English words are ASCII, where NFKD changes nothing. To avoid carrying
//! Unicode normalization tables on the device, passphrases are limited to
//! printable ASCII (0x20..=0x7e), where NFKD is also the identity, so the
//! seed is exactly what other BIP-39 wallets compute. Anything else is
//! rejected rather than silently giving a different seed.
//!
//! # Secrets and constant time
//! Entropy, word indices and seeds are erased on drop and never printed.
//! Looking up a word scans the whole list with a constant-time compare,
//! so the time does not depend on which word it is. Splitting the
//! sentence and checking its length are not constant time (the number of
//! words is not secret).

use crate::secret::SecretString;
use crate::wordlist::ENGLISH;
use alloc::string::String;
use core::fmt;
use qoima_crypto::ct;
use qoima_crypto::pbkdf2::pbkdf2_hmac_sha512;
use qoima_crypto::sha256::sha256;
use qoima_crypto::zeroize::Zeroize;

/// The longest English word has 8 letters.
const MAX_WORD_LEN: usize = 8;

/// Errors from building or parsing a mnemonic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bip39Error {
    /// Entropy must be 16, 20, 24, 28 or 32 bytes.
    InvalidEntropyLength,
    /// A sentence must have 12, 15, 18, 21 or 24 words.
    InvalidWordCount,
    /// A word is not in the English list. The position is 0-based; the
    /// word itself is not included, as it may be secret.
    UnknownWord(usize),
    /// The checksum bits do not match.
    BadChecksum,
    /// The passphrase contains a character outside printable ASCII.
    PassphraseNotAscii,
}

impl fmt::Display for Bip39Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bip39Error::InvalidEntropyLength => f.write_str("entropy must be 16, 20, 24, 28 or 32 bytes"),
            Bip39Error::InvalidWordCount => f.write_str("a mnemonic has 12, 15, 18, 21 or 24 words"),
            Bip39Error::UnknownWord(i) => write!(f, "word {} is not in the BIP-39 English list", i + 1),
            Bip39Error::BadChecksum => f.write_str("mnemonic checksum does not match"),
            Bip39Error::PassphraseNotAscii => f.write_str("passphrase must be printable ASCII"),
        }
    }
}

/// A BIP-39 mnemonic. Erased on drop; `Debug` prints nothing secret.
pub struct Mnemonic {
    entropy: [u8; 32],
    entropy_len: usize,
    words: [u16; 24],
}

/// A 64-byte BIP-39 seed. Erased on drop.
pub struct Seed(pub [u8; 64]);

impl Drop for Seed {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(..)")
    }
}

impl Mnemonic {
    /// Builds the mnemonic for 16, 20, 24, 28 or 32 bytes of entropy.
    /// The caller supplies the entropy (on the device: the hardware TRNG
    /// through HMAC_DRBG).
    pub fn from_entropy(entropy: &[u8]) -> Result<Mnemonic, Bip39Error> {
        let len = entropy.len();
        if !matches!(len, 16 | 20 | 24 | 28 | 32) {
            return Err(Bip39Error::InvalidEntropyLength);
        }
        let mut m = Mnemonic { entropy: [0; 32], entropy_len: len, words: [0; 24] };
        m.entropy[..len].copy_from_slice(entropy);
        let mut hash = sha256(entropy);
        // ENT + CS bits, CS = ENT / 32. 33 bytes is enough for 264 bits.
        let mut bits = [0u8; 33];
        bits[..len].copy_from_slice(entropy);
        bits[len] = hash[0];
        let n_words = len * 8 * 33 / 32 / 11;
        for (w, word) in m.words[..n_words].iter_mut().enumerate() {
            let mut idx = 0u16;
            for b in 0..11 {
                let pos = w * 11 + b;
                let bit = (bits[pos / 8] >> (7 - pos % 8)) & 1;
                idx = (idx << 1) | u16::from(bit);
            }
            *word = idx;
        }
        bits.zeroize();
        hash.zeroize();
        Ok(m)
    }

    /// Parses a sentence. Words are separated by ASCII whitespace and
    /// compared case-insensitively.
    pub fn parse(phrase: &str) -> Result<Mnemonic, Bip39Error> {
        let n = phrase.split_ascii_whitespace().count();
        if !matches!(n, 12 | 15 | 18 | 21 | 24) {
            return Err(Bip39Error::InvalidWordCount);
        }
        let mut words = [0u16; 24];
        for (i, w) in phrase.split_ascii_whitespace().enumerate() {
            words[i] = word_index(w).ok_or(Bip39Error::UnknownWord(i))?;
        }
        let r = Self::from_indices(&words[..n]);
        words.zeroize();
        r
    }

    /// Builds a mnemonic from word indices (each below 2048), checking
    /// the checksum. Useful when words were picked on the device one by
    /// one.
    pub fn from_indices(indices: &[u16]) -> Result<Mnemonic, Bip39Error> {
        let n = indices.len();
        if !matches!(n, 12 | 15 | 18 | 21 | 24) {
            return Err(Bip39Error::InvalidWordCount);
        }
        if let Some(i) = indices.iter().position(|&w| w >= 2048) {
            return Err(Bip39Error::UnknownWord(i));
        }
        let mut bits = [0u8; 33];
        for (w, &idx) in indices.iter().enumerate() {
            for b in 0..11 {
                let pos = w * 11 + b;
                let bit = ((idx >> (10 - b)) & 1) as u8;
                bits[pos / 8] |= bit << (7 - pos % 8);
            }
        }
        let ent_bits = n * 11 * 32 / 33;
        let cs_bits = ent_bits / 32;
        let len = ent_bits / 8;
        let mut hash = sha256(&bits[..len]);
        let mask = 0xffu8 << (8 - cs_bits);
        let ok = ct::eq_u64(u64::from(hash[0] & mask), u64::from(bits[len] & mask));
        hash.zeroize();
        let r = if ok.declassify() {
            let mut m = Mnemonic { entropy: [0; 32], entropy_len: len, words: [0; 24] };
            m.entropy[..len].copy_from_slice(&bits[..len]);
            m.words[..n].copy_from_slice(indices);
            Ok(m)
        } else {
            Err(Bip39Error::BadChecksum)
        };
        bits.zeroize();
        r
    }

    /// Number of words.
    pub fn word_count(&self) -> usize {
        self.entropy_len * 3 / 4
    }

    /// The entropy.
    pub fn entropy(&self) -> &[u8] {
        &self.entropy[..self.entropy_len]
    }

    /// Word indices, each below 2048.
    pub fn indices(&self) -> &[u16] {
        &self.words[..self.word_count()]
    }

    /// The word at position `i` (0-based).
    pub fn word(&self, i: usize) -> &'static str {
        ENGLISH[self.indices()[i] as usize]
    }

    /// The sentence with single spaces.
    pub fn phrase(&self) -> SecretString {
        let mut s = String::with_capacity(self.word_count() * 9);
        for (i, &w) in self.indices().iter().enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(ENGLISH[w as usize]);
        }
        SecretString::new(s)
    }

    /// The 64-byte seed for a passphrase (empty for none).
    pub fn to_seed(&self, passphrase: &str) -> Result<Seed, Bip39Error> {
        if !passphrase.bytes().all(|c| (0x20..=0x7e).contains(&c)) {
            return Err(Bip39Error::PassphraseNotAscii);
        }
        let phrase = self.phrase();
        let mut salt = alloc::vec::Vec::with_capacity(8 + passphrase.len());
        salt.extend_from_slice(b"mnemonic");
        salt.extend_from_slice(passphrase.as_bytes());
        let mut seed = Seed([0u8; 64]);
        pbkdf2_hmac_sha512(phrase.as_str().as_bytes(), &salt, 2048, &mut seed.0);
        salt.zeroize();
        Ok(seed)
    }
}

impl Drop for Mnemonic {
    fn drop(&mut self) {
        self.entropy.zeroize();
        self.words.zeroize();
    }
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Mnemonic({} words, ..)", self.word_count())
    }
}

/// The index of an English word (case-insensitive), scanning the whole
/// list in constant time with respect to which word matched.
pub fn word_index(word: &str) -> Option<u16> {
    let w = word.as_bytes();
    if w.is_empty() || w.len() > MAX_WORD_LEN || !w.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut needle = [0u8; MAX_WORD_LEN];
    for (d, s) in needle.iter_mut().zip(w) {
        *d = s.to_ascii_lowercase();
    }
    let mut found = ct::Choice::FALSE;
    let mut index = 0u64;
    for (i, cand) in ENGLISH.iter().enumerate() {
        let mut padded = [0u8; MAX_WORD_LEN];
        padded[..cand.len()].copy_from_slice(cand.as_bytes());
        let hit = ct::eq_bytes(&padded, &needle);
        index = ct::select_u64(index, i as u64, hit);
        found = found | hit;
    }
    needle.zeroize();
    let r = if found.declassify() { Some(index as u16) } else { None };
    index.zeroize();
    r
}

/// Every English word that starts with `prefix`, for word entry on the
/// device. Not constant time; the device shows the result anyway.
pub fn words_with_prefix(prefix: &str) -> impl Iterator<Item = (u16, &'static str)> + '_ {
    ENGLISH.iter().enumerate().filter(move |(_, w)| w.starts_with(prefix)).map(|(i, w)| (i as u16, *w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup() {
        assert_eq!(word_index("abandon"), Some(0));
        assert_eq!(word_index("ZOO"), Some(2047));
        assert_eq!(word_index("abando"), None);
        assert_eq!(word_index("abandonx"), None);
        assert_eq!(word_index(""), None);
        assert_eq!(words_with_prefix("zo").count(), 2);
    }

    #[test]
    fn debug_hides_words() {
        let m = Mnemonic::from_entropy(&[0u8; 16]).unwrap();
        assert_eq!(alloc::format!("{m:?}"), "Mnemonic(12 words, ..)");
        assert_eq!(m.phrase().as_str().split(' ').count(), 12);
    }

    #[test]
    fn passphrase_must_be_ascii() {
        let m = Mnemonic::from_entropy(&[0u8; 16]).unwrap();
        assert_eq!(m.to_seed("пароль").unwrap_err(), Bip39Error::PassphraseNotAscii);
        assert_eq!(m.to_seed("tab\there").unwrap_err(), Bip39Error::PassphraseNotAscii);
        assert!(m.to_seed("TREZOR").is_ok());
    }
}
