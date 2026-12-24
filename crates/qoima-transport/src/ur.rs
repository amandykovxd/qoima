//! Uniform Resources (BCR-2020-005): `ur:<type>/<bytewords>` for a
//! message that fits one QR code, and `ur:<type>/<n>-<m>/<bytewords>` for
//! the parts of an animated sequence.
//!
//! The payload is CBOR. In a single-part UR the Bytewords carry the CBOR
//! itself; in a multi-part UR each part carries a [`fountain::Part`].
//! Decoding ignores case: QR codes carry URs in upper case because the
//! alphanumeric mode is denser.

use crate::bytewords::{self, BytewordsError, Style};
use crate::fountain::{self, FountainError, Part};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Longest UR type name accepted.
pub const MAX_TYPE_LEN: usize = 64;

/// Why a UR was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrError {
    /// Missing `ur:` prefix, bad type name, bad sequence field, or
    /// characters outside ASCII.
    Malformed,
    /// The Bytewords payload is invalid.
    Bytewords(BytewordsError),
    /// The fountain part is invalid or does not fit the message.
    Fountain(FountainError),
    /// A part of a different UR type than the first one.
    TypeMismatch,
    /// The `n-m` in the text disagrees with the part inside it.
    SequenceMismatch,
}

impl From<BytewordsError> for UrError {
    fn from(e: BytewordsError) -> Self {
        UrError::Bytewords(e)
    }
}

impl From<FountainError> for UrError {
    fn from(e: FountainError) -> Self {
        UrError::Fountain(e)
    }
}

impl fmt::Display for UrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UrError::Malformed => f.write_str("not a valid UR"),
            UrError::Bytewords(e) => write!(f, "UR payload: {e}"),
            UrError::Fountain(e) => write!(f, "UR part: {e}"),
            UrError::TypeMismatch => f.write_str("UR part of a different type"),
            UrError::SequenceMismatch => f.write_str("UR sequence numbers disagree"),
        }
    }
}

fn valid_type(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= MAX_TYPE_LEN
        && t.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Encodes `cbor` as a single-part UR of type `ur_type`.
///
/// # Panics
/// If `ur_type` is not a valid type name (lower-case letters, digits and
/// hyphens).
pub fn encode(ur_type: &str, cbor: &[u8]) -> String {
    assert!(valid_type(ur_type), "invalid UR type");
    format!("ur:{ur_type}/{}", bytewords::encode(cbor, Style::Minimal))
}

/// What one line of text turned out to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parsed {
    /// A complete single-part UR.
    Single {
        /// The UR type.
        ur_type: String,
        /// The CBOR payload.
        cbor: Vec<u8>,
    },
    /// One part of a multi-part UR.
    Multi {
        /// The UR type.
        ur_type: String,
        /// The fountain part.
        part: Part,
    },
}

fn parse_seq(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses one UR, single or multi-part. Surrounding whitespace is
/// ignored, and so is letter case.
pub fn parse(text: &str) -> Result<Parsed, UrError> {
    let text = text.trim();
    if !text.is_ascii() {
        return Err(UrError::Malformed);
    }
    let lower = text.to_ascii_lowercase();
    let rest = lower.strip_prefix("ur:").ok_or(UrError::Malformed)?;
    let mut fields = rest.split('/');
    let ur_type = fields.next().ok_or(UrError::Malformed)?;
    if !valid_type(ur_type) {
        return Err(UrError::Malformed);
    }
    let ur_type = String::from(ur_type);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(payload), None, None) => {
            let cbor = bytewords::decode(payload, Style::Minimal)?;
            Ok(Parsed::Single { ur_type, cbor })
        }
        (Some(seq), Some(payload), None) => {
            let (n, m) = seq.split_once('-').ok_or(UrError::Malformed)?;
            let (n, m) = (parse_seq(n).ok_or(UrError::Malformed)?, parse_seq(m).ok_or(UrError::Malformed)?);
            let cbor = bytewords::decode(payload, Style::Minimal)?;
            let part = Part::from_cbor(&cbor)?;
            if part.seq_num != n || part.seq_len != m {
                return Err(UrError::SequenceMismatch);
            }
            Ok(Parsed::Multi { ur_type, part })
        }
        _ => Err(UrError::Malformed),
    }
}

/// Produces the text of each frame: one UR when the payload fits in
/// `max_fragment_len` bytes, otherwise an endless sequence of parts.
#[derive(Clone, Debug)]
pub struct Encoder {
    ur_type: String,
    single: Option<String>,
    fountain: fountain::Encoder,
}

impl Encoder {
    /// An encoder for `cbor` as type `ur_type`, with fragments of at most
    /// `max_fragment_len` bytes.
    ///
    /// # Panics
    /// If `ur_type` is invalid, `cbor` is empty or larger than
    /// [`fountain::MAX_MESSAGE_LEN`], or `max_fragment_len` is below 10.
    pub fn new(ur_type: &str, cbor: &[u8], max_fragment_len: usize) -> Encoder {
        assert!(valid_type(ur_type), "invalid UR type");
        let fountain = fountain::Encoder::new(cbor, max_fragment_len, fountain::DEFAULT_MIN_FRAGMENT_LEN);
        let single = (fountain.seq_len() == 1).then(|| encode(ur_type, cbor));
        Encoder { ur_type: String::from(ur_type), single, fountain }
    }

    /// Number of fragments; 1 for a single-part UR.
    pub fn seq_len(&self) -> usize {
        self.fountain.seq_len()
    }

    /// Whether the payload fits in one frame.
    pub fn is_single_part(&self) -> bool {
        self.single.is_some()
    }

    /// The next frame. A single-part UR repeats itself.
    pub fn next_part(&mut self) -> String {
        if let Some(s) = &self.single {
            return s.clone();
        }
        let part = self.fountain.next_part();
        format!(
            "ur:{}/{}-{}/{}",
            self.ur_type,
            part.seq_num,
            part.seq_len,
            bytewords::encode(&part.to_cbor(), Style::Minimal)
        )
    }
}

/// Collects frames until a UR is complete.
#[derive(Clone, Debug, Default)]
pub struct Decoder {
    ur_type: Option<String>,
    fountain: fountain::Decoder,
    single: Option<Vec<u8>>,
}

impl Decoder {
    /// A decoder that has seen nothing yet.
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// Accepts one frame of text.
    pub fn receive(&mut self, text: &str) -> Result<(), UrError> {
        if self.is_complete() {
            return Ok(());
        }
        let (ur_type, part) = match parse(text)? {
            Parsed::Single { ur_type, cbor } => (ur_type, Err(cbor)),
            Parsed::Multi { ur_type, part } => (ur_type, Ok(part)),
        };
        match &self.ur_type {
            Some(t) if *t != ur_type => return Err(UrError::TypeMismatch),
            Some(_) => {}
            None => self.ur_type = Some(ur_type),
        }
        match part {
            Err(cbor) => {
                if self.fountain.processed_parts() > 0 {
                    return Err(UrError::SequenceMismatch);
                }
                self.single = Some(cbor);
            }
            Ok(part) => {
                self.fountain.receive(&part)?;
            }
        }
        Ok(())
    }

    /// Whether a complete UR (or a checksum failure) is available.
    pub fn is_complete(&self) -> bool {
        self.single.is_some() || self.fountain.is_complete()
    }

    /// The UR type and CBOR payload once complete.
    pub fn result(&self) -> Option<Result<(&str, &[u8]), UrError>> {
        let t = self.ur_type.as_deref()?;
        if let Some(c) = &self.single {
            return Some(Ok((t, c)));
        }
        match self.fountain.result()? {
            Ok(m) => Some(Ok((t, m))),
            Err(e) => Some(Err(UrError::Fountain(*e))),
        }
    }

    /// Fragments recovered and expected, for a progress display.
    pub fn progress(&self) -> (usize, Option<usize>) {
        if self.single.is_some() {
            return (1, Some(1));
        }
        (self.fountain.received_fragments(), self.fountain.expected_fragments())
    }
}

/// Decodes a single-part UR.
pub fn decode(text: &str) -> Result<(String, Vec<u8>), UrError> {
    match parse(text)? {
        Parsed::Single { ur_type, cbor } => Ok((ur_type, cbor)),
        Parsed::Multi { .. } => Err(UrError::Malformed),
    }
}
