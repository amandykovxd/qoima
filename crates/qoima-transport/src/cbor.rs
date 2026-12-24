//! The subset of CBOR (RFC 8949) that UR payloads use.
//!
//! Supported: unsigned and negative integers, byte and text strings,
//! arrays, maps, tags, `false`, `true` and `null`. Not supported, and
//! rejected on decode: floats, indefinite lengths, other simple values.
//!
//! The decoder also requires the preferred (shortest) encoding of every
//! integer, length and tag (RFC 8949 section 4.2.1), so that decoding and
//! encoding again gives back the same bytes. Map key order is not
//! checked here; the typed decoders in [`registry`](crate::registry)
//! reject duplicate keys.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// How deep arrays, maps and tags may nest.
pub const MAX_DEPTH: usize = 32;

/// Why a CBOR item was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CborError {
    /// The input ended inside an item.
    Truncated,
    /// An indefinite length, which this subset does not allow.
    Indefinite,
    /// A float, a reserved additional-information value or an
    /// unsupported simple value.
    Unsupported,
    /// An integer, length or tag not in its shortest form.
    NotShortest,
    /// A different type was expected here.
    UnexpectedType,
    /// A text string that is not UTF-8.
    InvalidUtf8,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Bytes left after the top-level item.
    TrailingData,
    /// A negative integer below `i64::MIN`, or a value too large for the
    /// field it fills.
    OutOfRange,
}

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            CborError::Truncated => "CBOR data ends early",
            CborError::Indefinite => "indefinite-length CBOR item",
            CborError::Unsupported => "unsupported CBOR item",
            CborError::NotShortest => "CBOR value not in shortest form",
            CborError::UnexpectedType => "unexpected CBOR type",
            CborError::InvalidUtf8 => "CBOR text is not UTF-8",
            CborError::TooDeep => "CBOR nested too deeply",
            CborError::TrailingData => "bytes after the CBOR item",
            CborError::OutOfRange => "CBOR value out of range",
        };
        f.write_str(s)
    }
}

const MAJOR_UINT: u8 = 0;
const MAJOR_NINT: u8 = 1;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;
const MAJOR_TAG: u8 = 6;
const MAJOR_SIMPLE: u8 = 7;

const SIMPLE_FALSE: u64 = 20;
const SIMPLE_TRUE: u64 = 21;
const SIMPLE_NULL: u64 = 22;

/// Writes CBOR items in their preferred encoding.
#[derive(Default, Debug)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Writer {
        Writer::default()
    }

    fn head(&mut self, major: u8, v: u64) {
        let m = major << 5;
        if v < 24 {
            self.buf.push(m | v as u8);
        } else if v <= 0xff {
            self.buf.extend_from_slice(&[m | 24, v as u8]);
        } else if v <= 0xffff {
            self.buf.push(m | 25);
            self.buf.extend_from_slice(&(v as u16).to_be_bytes());
        } else if v <= 0xffff_ffff {
            self.buf.push(m | 26);
            self.buf.extend_from_slice(&(v as u32).to_be_bytes());
        } else {
            self.buf.push(m | 27);
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    /// An unsigned integer.
    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.head(MAJOR_UINT, v);
        self
    }

    /// A signed integer.
    pub fn int(&mut self, v: i64) -> &mut Self {
        if v >= 0 {
            self.head(MAJOR_UINT, v as u64);
        } else {
            // -1 - v, computed without overflow for i64::MIN.
            self.head(MAJOR_NINT, !(v as u64));
        }
        self
    }

    /// A byte string.
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.head(MAJOR_BYTES, b.len() as u64);
        self.buf.extend_from_slice(b);
        self
    }

    /// A text string.
    pub fn text(&mut self, s: &str) -> &mut Self {
        self.head(MAJOR_TEXT, s.len() as u64);
        self.buf.extend_from_slice(s.as_bytes());
        self
    }

    /// The head of an array of `len` items; the items follow.
    pub fn array(&mut self, len: usize) -> &mut Self {
        self.head(MAJOR_ARRAY, len as u64);
        self
    }

    /// The head of a map of `len` pairs; keys and values follow.
    pub fn map(&mut self, len: usize) -> &mut Self {
        self.head(MAJOR_MAP, len as u64);
        self
    }

    /// A tag; the tagged item follows.
    pub fn tag(&mut self, tag: u64) -> &mut Self {
        self.head(MAJOR_TAG, tag);
        self
    }

    /// `true` or `false`.
    pub fn bool(&mut self, b: bool) -> &mut Self {
        self.head(MAJOR_SIMPLE, if b { SIMPLE_TRUE } else { SIMPLE_FALSE });
        self
    }

    /// `null`.
    pub fn null(&mut self) -> &mut Self {
        self.head(MAJOR_SIMPLE, SIMPLE_NULL);
        self
    }

    /// Bytes already encoded as one or more CBOR items.
    pub fn raw(&mut self, encoded: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(encoded);
        self
    }

    /// The bytes written so far.
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads CBOR items one at a time from a byte slice.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `data`.
    pub fn new(data: &'a [u8]) -> Reader<'a> {
        Reader { data, pos: 0 }
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    /// Fails unless every byte has been read.
    pub fn finish(&self) -> Result<(), CborError> {
        if self.remaining() == 0 { Ok(()) } else { Err(CborError::TrailingData) }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if self.remaining() < n {
            return Err(CborError::Truncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads an item head: the major type and its argument.
    fn head(&mut self) -> Result<(u8, u64), CborError> {
        let b = self.take(1)?[0];
        let major = b >> 5;
        let ai = b & 0x1f;
        let (v, min) = match ai {
            0..=23 => return Ok((major, u64::from(ai))),
            24 => (u64::from(self.take(1)?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(self.take(2)?.try_into().expect("2"))), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4"))), 0x1_0000),
            27 => (u64::from_be_bytes(self.take(8)?.try_into().expect("8")), 0x1_0000_0000),
            31 => return Err(CborError::Indefinite),
            _ => return Err(CborError::Unsupported),
        };
        if major == MAJOR_SIMPLE {
            // Floats (25-27) and one-byte simple values (24).
            return Err(CborError::Unsupported);
        }
        if v < min {
            return Err(CborError::NotShortest);
        }
        Ok((major, v))
    }

    fn peek_head(&self) -> Result<(u8, u64), CborError> {
        self.clone().head()
    }

    fn expect(&mut self, major: u8) -> Result<u64, CborError> {
        let (m, v) = self.peek_head()?;
        if m != major {
            return Err(CborError::UnexpectedType);
        }
        self.head()?;
        Ok(v)
    }

    /// The major type of the next item, without reading it.
    pub fn peek_major(&self) -> Result<u8, CborError> {
        Ok(self.peek_head()?.0)
    }

    /// If the next item is a tag, its number, without reading it.
    pub fn peek_tag(&self) -> Option<u64> {
        match self.peek_head() {
            Ok((MAJOR_TAG, t)) => Some(t),
            _ => None,
        }
    }

    /// An unsigned integer.
    pub fn uint(&mut self) -> Result<u64, CborError> {
        self.expect(MAJOR_UINT)
    }

    /// An unsigned integer that fits in 32 bits.
    pub fn u32(&mut self) -> Result<u32, CborError> {
        u32::try_from(self.uint()?).map_err(|_| CborError::OutOfRange)
    }

    /// A byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8], CborError> {
        let n = self.expect(MAJOR_BYTES)?;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        self.take(n)
    }

    /// A text string.
    pub fn text(&mut self) -> Result<&'a str, CborError> {
        let n = self.expect(MAJOR_TEXT)?;
        let n = usize::try_from(n).map_err(|_| CborError::Truncated)?;
        core::str::from_utf8(self.take(n)?).map_err(|_| CborError::InvalidUtf8)
    }

    /// The length of an array whose items follow.
    pub fn array(&mut self) -> Result<usize, CborError> {
        let n = self.expect(MAJOR_ARRAY)?;
        self.count(n, 1)
    }

    /// The number of pairs of a map whose keys and values follow.
    pub fn map(&mut self) -> Result<usize, CborError> {
        let n = self.expect(MAJOR_MAP)?;
        self.count(n, 2)
    }

    /// Every item takes at least one byte, so a count larger than the rest
    /// of the input is truncated; checking here keeps callers from
    /// reserving memory for it.
    fn count(&self, n: u64, per: u64) -> Result<usize, CborError> {
        match n.checked_mul(per) {
            Some(bytes) if bytes <= self.remaining() as u64 => Ok(n as usize),
            _ => Err(CborError::Truncated),
        }
    }

    /// A tag number; the tagged item follows.
    pub fn tag(&mut self) -> Result<u64, CborError> {
        self.expect(MAJOR_TAG)
    }

    /// Reads the tag `tag`, failing on any other item.
    pub fn expect_tag(&mut self, tag: u64) -> Result<(), CborError> {
        match self.peek_tag() {
            Some(t) if t == tag => self.tag().map(|_| ()),
            _ => Err(CborError::UnexpectedType),
        }
    }

    /// `true` or `false`.
    pub fn bool(&mut self) -> Result<bool, CborError> {
        match self.peek_head()? {
            (MAJOR_SIMPLE, SIMPLE_FALSE) => {
                self.head()?;
                Ok(false)
            }
            (MAJOR_SIMPLE, SIMPLE_TRUE) => {
                self.head()?;
                Ok(true)
            }
            _ => Err(CborError::UnexpectedType),
        }
    }

    /// Reads one complete item of any supported type.
    pub fn value(&mut self) -> Result<Value, CborError> {
        self.value_at(0)
    }

    fn value_at(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let (major, v) = self.peek_head()?;
        Ok(match major {
            MAJOR_UINT => Value::Uint(self.uint()?),
            MAJOR_NINT => {
                self.head()?;
                Value::Nint(v)
            }
            MAJOR_BYTES => Value::Bytes(self.bytes()?.to_vec()),
            MAJOR_TEXT => Value::Text(String::from(self.text()?)),
            MAJOR_ARRAY => {
                let n = self.array()?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value_at(depth + 1)?);
                }
                Value::Array(items)
            }
            MAJOR_MAP => {
                let n = self.map()?;
                let mut pairs = Vec::with_capacity(n);
                for _ in 0..n {
                    let k = self.value_at(depth + 1)?;
                    let val = self.value_at(depth + 1)?;
                    pairs.push((k, val));
                }
                Value::Map(pairs)
            }
            MAJOR_TAG => {
                let t = self.tag()?;
                Value::Tag(t, Box::new(self.value_at(depth + 1)?))
            }
            _ => match v {
                SIMPLE_FALSE | SIMPLE_TRUE => Value::Bool(self.bool()?),
                SIMPLE_NULL => {
                    self.head()?;
                    Value::Null
                }
                _ => return Err(CborError::Unsupported),
            },
        })
    }

    /// Skips one complete item.
    pub fn skip(&mut self) -> Result<(), CborError> {
        self.value().map(|_| ())
    }
}

/// A decoded CBOR item, for inspection and tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Unsigned integer.
    Uint(u64),
    /// Negative integer `-1 - n`, stored as `n`.
    Nint(u64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// Text string.
    Text(String),
    /// Array.
    Array(Vec<Value>),
    /// Map, pairs in the order they were read.
    Map(Vec<(Value, Value)>),
    /// Tagged item.
    Tag(u64, Box<Value>),
    /// `true` or `false`.
    Bool(bool),
    /// `null`.
    Null,
}

impl Value {
    /// Decodes exactly one item from `data`, with nothing after it.
    pub fn decode(data: &[u8]) -> Result<Value, CborError> {
        let mut r = Reader::new(data);
        let v = r.value()?;
        r.finish()?;
        Ok(v)
    }

    /// Encodes the item in its preferred encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_vec()
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Value::Uint(v) => {
                w.uint(*v);
            }
            Value::Nint(v) => w.head(MAJOR_NINT, *v),
            Value::Bytes(b) => {
                w.bytes(b);
            }
            Value::Text(s) => {
                w.text(s);
            }
            Value::Array(items) => {
                w.array(items.len());
                for i in items {
                    i.write(w);
                }
            }
            Value::Map(pairs) => {
                w.map(pairs.len());
                for (k, v) in pairs {
                    k.write(w);
                    v.write(w);
                }
            }
            Value::Tag(t, v) => {
                w.tag(*t);
                v.write(w);
            }
            Value::Bool(b) => {
                w.bool(*b);
            }
            Value::Null => {
                w.null();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        qoima_core::hex::decode(s).expect("hex")
    }

    #[test]
    fn rfc8949_appendix_a_examples() {
        // (encoding, value) pairs from RFC 8949 Appendix A that fall in
        // the supported subset.
        let cases: &[(&str, Value)] = &[
            ("00", Value::Uint(0)),
            ("17", Value::Uint(23)),
            ("1818", Value::Uint(24)),
            ("1903e8", Value::Uint(1000)),
            ("1a000f4240", Value::Uint(1_000_000)),
            ("1b000000e8d4a51000", Value::Uint(1_000_000_000_000)),
            ("1bffffffffffffffff", Value::Uint(u64::MAX)),
            ("20", Value::Nint(0)),
            ("3863", Value::Nint(99)),
            ("3903e7", Value::Nint(999)),
            ("f4", Value::Bool(false)),
            ("f5", Value::Bool(true)),
            ("f6", Value::Null),
            ("40", Value::Bytes(Vec::new())),
            ("4401020304", Value::Bytes(alloc::vec![1, 2, 3, 4])),
            ("60", Value::Text(String::new())),
            ("6449455446", Value::Text(String::from("IETF"))),
            ("62c3bc", Value::Text(String::from("\u{fc}"))),
            ("80", Value::Array(Vec::new())),
            (
                "8301820203820405",
                Value::Array(alloc::vec![
                    Value::Uint(1),
                    Value::Array(alloc::vec![Value::Uint(2), Value::Uint(3)]),
                    Value::Array(alloc::vec![Value::Uint(4), Value::Uint(5)]),
                ]),
            ),
            ("a0", Value::Map(Vec::new())),
            ("a201020304", Value::Map(alloc::vec![(Value::Uint(1), Value::Uint(2)), (Value::Uint(3), Value::Uint(4))])),
            ("c11a514b67b0", Value::Tag(1, alloc::boxed::Box::new(Value::Uint(1_363_896_240)))),
            ("d74401020304", Value::Tag(23, alloc::boxed::Box::new(Value::Bytes(alloc::vec![1, 2, 3, 4])))),
        ];
        for (enc, v) in cases {
            assert_eq!(&Value::decode(&h(enc)).unwrap(), v, "{enc}");
            assert_eq!(v.encode(), h(enc), "{enc}");
        }
        std::eprintln!("QOIMA-TALLY|CBOR|RFC 8949 Appendix A|{}", cases.len());
    }

    #[test]
    fn rejects_what_the_subset_leaves_out() {
        let cases: &[(&str, CborError)] = &[
            ("f90000", CborError::Unsupported),             // half float
            ("fb3ff199999999999a", CborError::Unsupported), // double
            ("f7", CborError::Unsupported),                 // undefined
            ("f820", CborError::Unsupported),               // simple(32)
            ("5f42010243030405ff", CborError::Indefinite),
            ("9fff", CborError::Indefinite),
            ("1817", CborError::NotShortest),
            ("190017", CborError::NotShortest),
            ("1a0000ffff", CborError::NotShortest),
            ("1b00000000ffffffff", CborError::NotShortest),
            ("5801aa", CborError::NotShortest),
            ("1c", CborError::Unsupported),
            ("62c328", CborError::InvalidUtf8),
            ("4401", CborError::Truncated),
            ("9a7fffffff", CborError::Truncated),
            ("0000", CborError::TrailingData),
        ];
        for (enc, e) in cases {
            assert_eq!(Value::decode(&h(enc)), Err(*e), "{enc}");
        }
        std::eprintln!("QOIMA-TALLY|CBOR|RFC 8949 (rejected encodings)|{}", cases.len());
    }

    #[test]
    fn nesting_is_bounded() {
        let mut deep = alloc::vec![0x81u8; MAX_DEPTH + 1];
        deep.push(0);
        assert_eq!(Value::decode(&deep), Err(CborError::TooDeep));
        let ok = [&[0x81u8; MAX_DEPTH][..], &[0]].concat();
        assert!(Value::decode(&ok).is_ok());
    }

    #[test]
    fn i64_extremes() {
        let mut w = Writer::new();
        w.int(i64::MIN).int(-1).int(i64::MAX);
        assert_eq!(w.into_vec(), h("3b7fffffffffffffff201b7fffffffffffffff"));
    }
}
