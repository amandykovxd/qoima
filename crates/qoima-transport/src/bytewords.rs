//! Bytewords (BCR-2020-012): one four-letter word per byte, followed by
//! the CRC-32 of the data as four more words.
//!
//! Each word is identified by its first and last letters, so the minimal
//! style writes only those two letters per byte. URs use the minimal
//! style. Decoding ignores letter case, because QR codes carry URs in
//! upper case.

use crate::bytewords_table::WORDS;
use crate::crc32::crc32;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// How words are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Full words separated by spaces.
    Standard,
    /// Full words separated by hyphens.
    Uri,
    /// First and last letter of each word, no separators.
    Minimal,
}

/// Why a Bytewords string was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BytewordsError {
    /// Not a word from the list, or a character outside `a-z`/`A-Z` and
    /// the separator.
    InvalidWord,
    /// Fewer than the four checksum words, or an odd number of letters
    /// in the minimal style.
    InvalidLength,
    /// The checksum words do not match the data.
    InvalidChecksum,
}

impl fmt::Display for BytewordsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BytewordsError::InvalidWord => "not a Bytewords word",
            BytewordsError::InvalidLength => "Bytewords text has the wrong length",
            BytewordsError::InvalidChecksum => "Bytewords checksum does not match",
        })
    }
}

/// Byte value for each (first letter, last letter) pair, or -1.
const BY_ENDS: [i16; 26 * 26] = {
    let mut t = [-1i16; 26 * 26];
    let mut i = 0;
    while i < 256 {
        let w = WORDS[i].as_bytes();
        t[(w[0] - b'a') as usize * 26 + (w[3] - b'a') as usize] = i as i16;
        i += 1;
    }
    t
};

fn by_ends(first: u8, last: u8) -> Option<u8> {
    let (f, l) = (first.to_ascii_lowercase(), last.to_ascii_lowercase());
    if !f.is_ascii_lowercase() || !l.is_ascii_lowercase() {
        return None;
    }
    let v = BY_ENDS[(f - b'a') as usize * 26 + (l - b'a') as usize];
    u8::try_from(v).ok()
}

/// Encodes `data` and its checksum.
pub fn encode(data: &[u8], style: Style) -> String {
    let crc = crc32(data).to_be_bytes();
    let all = data.iter().chain(crc.iter());
    let mut out = String::with_capacity((data.len() + 4) * if style == Style::Minimal { 2 } else { 5 });
    for (i, &b) in all.enumerate() {
        let w = WORDS[b as usize];
        match style {
            Style::Minimal => {
                out.push(char::from(w.as_bytes()[0]));
                out.push(char::from(w.as_bytes()[3]));
            }
            Style::Standard | Style::Uri => {
                if i > 0 {
                    out.push(if style == Style::Standard { ' ' } else { '-' });
                }
                out.push_str(w);
            }
        }
    }
    out
}

/// Decodes `text` and checks its checksum, returning the data without it.
pub fn decode(text: &str, style: Style) -> Result<Vec<u8>, BytewordsError> {
    let mut bytes = Vec::with_capacity(text.len() / 2);
    match style {
        Style::Minimal => {
            let t = text.as_bytes();
            if !t.len().is_multiple_of(2) {
                return Err(BytewordsError::InvalidLength);
            }
            for pair in t.as_chunks::<2>().0 {
                bytes.push(by_ends(pair[0], pair[1]).ok_or(BytewordsError::InvalidWord)?);
            }
        }
        Style::Standard | Style::Uri => {
            let sep = if style == Style::Standard { ' ' } else { '-' };
            for word in text.split(sep) {
                let w = word.as_bytes();
                if w.len() != 4 {
                    return Err(BytewordsError::InvalidWord);
                }
                let b = by_ends(w[0], w[3]).ok_or(BytewordsError::InvalidWord)?;
                if !WORDS[b as usize].eq_ignore_ascii_case(word) {
                    return Err(BytewordsError::InvalidWord);
                }
                bytes.push(b);
            }
        }
    }
    if bytes.len() < 4 {
        return Err(BytewordsError::InvalidLength);
    }
    let body = bytes.len() - 4;
    let expected = crc32(&bytes[..body]).to_be_bytes();
    if bytes[body..] != expected {
        return Err(BytewordsError::InvalidChecksum);
    }
    bytes.truncate(body);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_list_properties() {
        // The selection rules from BCR-2020-012: sorted, four letters,
        // unique first-three, last-three and first-last sequences.
        assert!(WORDS.windows(2).all(|w| w[0] < w[1]));
        let mut ends = alloc::collections::BTreeSet::new();
        let mut first3 = alloc::collections::BTreeSet::new();
        let mut last3 = alloc::collections::BTreeSet::new();
        for w in WORDS {
            assert_eq!(w.len(), 4);
            assert!(ends.insert((&w[..1], &w[3..])));
            assert!(first3.insert(&w[..3]));
            assert!(last3.insert(&w[1..]));
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(decode("aeae", Style::Minimal), Err(BytewordsError::InvalidLength));
        assert_eq!(decode("aea", Style::Minimal), Err(BytewordsError::InvalidLength));
        assert_eq!(decode("qqaeaeaeae", Style::Minimal), Err(BytewordsError::InvalidWord));
        assert_eq!(decode("able acid also apex", Style::Standard), Err(BytewordsError::InvalidChecksum));
        assert_eq!(decode("abxe acid also apex aqua", Style::Standard), Err(BytewordsError::InvalidWord));
        assert_eq!(decode("ae\u{e9}", Style::Minimal), Err(BytewordsError::InvalidWord));
    }
}
