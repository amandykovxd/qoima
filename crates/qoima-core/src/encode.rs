//! Bitcoin's binary serialization primitives.
//!
//! * Integers are little-endian.
//! * `CompactSize` lengths follow Bitcoin Core `src/serialize.h`
//!   (`WriteCompactSize` / `ReadCompactSize`): one byte below 0xfd, else a
//!   marker byte and 2, 4 or 8 bytes. Non-minimal encodings are rejected,
//!   as Core does.
//!
//! The reader never allocates based on a length it has not yet checked
//! against the bytes that remain, so a hostile length cannot exhaust
//! memory.

use alloc::vec::Vec;
use core::fmt;

/// Why decoding failed. Carries no input data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The input ended early.
    UnexpectedEnd,
    /// A `CompactSize` was not in its shortest form.
    NonCanonicalCompactSize,
    /// A length or count is larger than the remaining input.
    LengthTooLarge,
    /// Bytes were left over after a complete value.
    TrailingData,
    /// The structure is invalid; the text says which rule failed.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::UnexpectedEnd => f.write_str("unexpected end of data"),
            DecodeError::NonCanonicalCompactSize => f.write_str("non-canonical CompactSize"),
            DecodeError::LengthTooLarge => f.write_str("length larger than the remaining data"),
            DecodeError::TrailingData => f.write_str("trailing data"),
            DecodeError::Invalid(why) => f.write_str(why),
        }
    }
}

/// A cursor over a byte slice.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts at the beginning of `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.data.len()
    }

    /// True when everything has been read.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Fails with [`DecodeError::TrailingData`] unless everything was read.
    pub fn finish(&self) -> Result<(), DecodeError> {
        if self.data.is_empty() { Ok(()) } else { Err(DecodeError::TrailingData) }
    }

    /// The next byte, without consuming it.
    pub fn peek(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.data.len() {
            return Err(DecodeError::UnexpectedEnd);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    /// The next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        Ok(self.bytes(N)?.try_into().expect("length checked"))
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.bytes(1)?[0])
    }

    /// A little-endian u16.
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// A little-endian u32.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// A little-endian i32.
    pub fn i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    /// A little-endian u64.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A `CompactSize` in its shortest form.
    pub fn compact_size(&mut self) -> Result<u64, DecodeError> {
        let first = self.u8()?;
        let (value, min) = match first {
            0xfd => (u64::from(self.u16()?), 0xfd),
            0xfe => (u64::from(self.u32()?), 0x1_0000),
            0xff => (self.u64()?, 0x1_0000_0000),
            b => return Ok(u64::from(b)),
        };
        if value < min {
            return Err(DecodeError::NonCanonicalCompactSize);
        }
        Ok(value)
    }

    /// A `CompactSize` count of items that each take at least
    /// `min_item_len` bytes, checked against the remaining input.
    pub fn count(&mut self, min_item_len: usize) -> Result<usize, DecodeError> {
        let n = self.compact_size()?;
        let fits = usize::try_from(n)
            .ok()
            .and_then(|n| n.checked_mul(min_item_len.max(1)))
            .is_some_and(|need| need <= self.remaining());
        if !fits {
            return Err(DecodeError::LengthTooLarge);
        }
        Ok(n as usize)
    }

    /// A `CompactSize` length followed by that many bytes.
    pub fn var_bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.count(1)?;
        self.bytes(n)
    }
}

/// Appends a `CompactSize` in its shortest form.
pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
}

/// Appends a `CompactSize` length and the bytes.
pub fn write_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The length of a `CompactSize` encoding of `n`.
pub fn compact_size_len(n: u64) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_size_round_trip_and_minimality() {
        for n in [0u64, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000, u64::MAX] {
            let mut v = Vec::new();
            write_compact_size(&mut v, n);
            assert_eq!(v.len(), compact_size_len(n));
            let mut r = Reader::new(&v);
            assert_eq!(r.compact_size().unwrap(), n);
            assert!(r.is_empty());
        }
        for bad in
            [&[0xfd, 0xfc, 0x00][..], &[0xfe, 0xff, 0xff, 0x00, 0x00], &[0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]]
        {
            assert_eq!(Reader::new(bad).compact_size(), Err(DecodeError::NonCanonicalCompactSize));
        }
    }

    #[test]
    fn count_is_bounded_by_input() {
        assert_eq!(Reader::new(&[0x05, 1, 2, 3]).count(1), Err(DecodeError::LengthTooLarge));
        assert_eq!(Reader::new(&[0x02, 1, 2, 3, 4]).count(2), Ok(2));
        assert_eq!(
            Reader::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).count(1),
            Err(DecodeError::LengthTooLarge)
        );
    }
}
