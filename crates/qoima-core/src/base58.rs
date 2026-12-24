//! Base58 and Base58Check.
//!
//! The alphabet and the leading-zero rule follow Bitcoin Core
//! `src/base58.cpp`; the checksum is the first four bytes of double
//! SHA-256 (`EncodeBase58Check`).
//!
//! # Constant time
//! Not constant time. The wallet encodes public data only (addresses and
//! extended public keys). Extended private keys are encoded for the BIP-32
//! test vectors through [`encode_check_secret`], which erases its buffers
//! but still runs in time that depends on the data.

use alloc::string::String;
use alloc::vec::Vec;
use qoima_crypto::sha256::sha256d;
use qoima_crypto::zeroize::Zeroize;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Why decoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base58Error {
    /// A character outside the alphabet.
    InvalidCharacter,
    /// Shorter than the 4-byte checksum.
    TooShort,
    /// The checksum does not match.
    BadChecksum,
}

impl core::fmt::Display for Base58Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Base58Error::InvalidCharacter => "invalid base58 character",
            Base58Error::TooShort => "base58check data too short",
            Base58Error::BadChecksum => "base58check checksum mismatch",
        })
    }
}

/// Encodes bytes in base58.
pub fn encode(data: &[u8]) -> String {
    let mut digits = encode_digits(data);
    let s: String = digits.iter().map(|&d| ALPHABET[d as usize] as char).collect();
    digits.zeroize();
    s
}

/// The base58 digits of `data`, most significant first, with one zero
/// digit per leading zero byte.
fn encode_digits(data: &[u8]) -> Vec<u8> {
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    // log(256) / log(58) < 1.38
    let mut b58 = alloc::vec![0u8; (data.len() - zeros) * 138 / 100 + 1];
    let mut len = 0usize;
    for &byte in &data[zeros..] {
        let mut carry = u32::from(byte);
        let mut i = 0usize;
        for d in b58.iter_mut().rev() {
            if carry == 0 && i >= len {
                break;
            }
            carry += 256 * u32::from(*d);
            *d = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        debug_assert_eq!(carry, 0);
        len = i;
    }
    let start = b58.len() - len;
    let mut out = alloc::vec![0u8; zeros];
    out.extend(b58[start..].iter().skip_while(|&&d| d == 0));
    b58.zeroize();
    out
}

/// Decodes base58.
pub fn decode(s: &str) -> Result<Vec<u8>, Base58Error> {
    let bytes = s.as_bytes();
    let zeros = bytes.iter().take_while(|&&c| c == b'1').count();
    // log(58) / log(256) < 0.733
    let mut b256 = alloc::vec![0u8; (bytes.len() - zeros) * 733 / 1000 + 1];
    let mut len = 0usize;
    for &c in &bytes[zeros..] {
        let mut carry = ALPHABET.iter().position(|&a| a == c).ok_or(Base58Error::InvalidCharacter)? as u32;
        let mut i = 0usize;
        for d in b256.iter_mut().rev() {
            if carry == 0 && i >= len {
                break;
            }
            carry += 58 * u32::from(*d);
            *d = carry as u8;
            carry >>= 8;
            i += 1;
        }
        debug_assert_eq!(carry, 0);
        len = i;
    }
    let start = b256.len() - len;
    let mut out = alloc::vec![0u8; zeros];
    out.extend(b256[start..].iter().skip_while(|&&b| b == 0));
    b256.zeroize();
    Ok(out)
}

/// Encodes `payload` followed by its 4-byte checksum.
pub fn encode_check(payload: &[u8]) -> String {
    let mut buf = Vec::with_capacity(payload.len() + 4);
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&sha256d(payload)[..4]);
    let s = encode(&buf);
    buf.zeroize();
    s
}

/// [`encode_check`] for secret payloads: the result is a
/// [`SecretString`](crate::secret::SecretString) and every intermediate
/// buffer is erased.
pub fn encode_check_secret(payload: &[u8]) -> crate::secret::SecretString {
    let mut buf = Vec::with_capacity(payload.len() + 4);
    buf.extend_from_slice(payload);
    let mut check = sha256d(payload);
    buf.extend_from_slice(&check[..4]);
    check.zeroize();
    let mut digits = encode_digits(&buf);
    buf.zeroize();
    let mut s = String::with_capacity(digits.len());
    for &d in &digits {
        s.push(ALPHABET[d as usize] as char);
    }
    digits.zeroize();
    crate::secret::SecretString::new(s)
}

/// Decodes base58check and returns the payload without the checksum.
pub fn decode_check(s: &str) -> Result<Vec<u8>, Base58Error> {
    let mut data = decode(s)?;
    if data.len() < 4 {
        return Err(Base58Error::TooShort);
    }
    let split = data.len() - 4;
    let ok = sha256d(&data[..split])[..4] == data[split..];
    if !ok {
        data.zeroize();
        return Err(Base58Error::BadChecksum);
    }
    data.truncate(split);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Bitcoin Core src/test/data/base58_encode_decode.json
    const CASES: &[(&str, &str)] = &[
        ("", ""),
        ("61", "2g"),
        ("626262", "a3gV"),
        ("636363", "aPEr"),
        ("73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"),
        ("00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"),
        ("516b6fcd0f", "ABnLTmg"),
        ("bf4f89001e670274dd", "3SEo3LWLoPntC"),
        ("572e4794", "3EFU7m"),
        ("ecac89cad93923c02321", "EJDM8drfXA6uyA"),
        ("10c8511e", "Rt5zm"),
        ("00000000000000000000", "1111111111"),
        (
            "000111d38e5fc9071ffcd20b4a763cc9ae4f252bb4e48fd66a835e252ada93ff480d6dd43dc62a641155a5",
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
        ),
    ];

    #[test]
    fn core_vectors() {
        for &(hex, b58) in CASES {
            let bytes = crate::hex::decode(hex).unwrap();
            assert_eq!(encode(&bytes), b58);
            assert_eq!(decode(b58).unwrap(), bytes);
        }
        assert_eq!(decode("0"), Err(Base58Error::InvalidCharacter));
        assert_eq!(decode("l"), Err(Base58Error::InvalidCharacter));
    }

    #[test]
    fn check() {
        let s = encode_check(&[0x00; 21]);
        assert_eq!(decode_check(&s).unwrap(), [0u8; 21]);
        assert_eq!(encode_check_secret(&[0x00; 21]).as_str(), s);
        let mut bad = s.into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'2' { b'3' } else { b'2' };
        assert_eq!(decode_check(core::str::from_utf8(&bad).unwrap()), Err(Base58Error::BadChecksum));
        assert_eq!(decode_check("1"), Err(Base58Error::TooShort));
    }
}
