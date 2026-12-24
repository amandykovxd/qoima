//! Bech32 (BIP-173) and Bech32m (BIP-350), and SegWit addresses.
//!
//! * Checksum and string format: BIP-173 section "Bech32", BIP-350
//!   section "Bech32m".
//! * SegWit address rules: BIP-173 section "Segwit address format" with
//!   the BIP-350 change that witness version 0 uses Bech32 and versions 1
//!   to 16 use Bech32m. The checks follow the reference `decode()` in
//!   BIP-350.
//!
//! Not constant time: addresses are public.

use alloc::string::String;
use alloc::vec::Vec;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

/// Which checksum constant a string uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// BIP-173.
    Bech32,
    /// BIP-350.
    Bech32m,
}

impl Variant {
    fn constant(self) -> u32 {
        match self {
            Variant::Bech32 => BECH32_CONST,
            Variant::Bech32m => BECH32M_CONST,
        }
    }
}

/// Why a string or address was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bech32Error {
    /// Longer than 90 characters.
    TooLong,
    /// A character outside US-ASCII 33..=126.
    InvalidCharacter,
    /// Upper and lower case mixed.
    MixedCase,
    /// No `1` separator, empty human-readable part, or fewer than six
    /// checksum characters.
    InvalidSeparator,
    /// A data character outside the Bech32 alphabet.
    InvalidDataCharacter,
    /// The checksum matches neither Bech32 nor Bech32m.
    BadChecksum,
    /// The human-readable part is not the expected one.
    WrongHrp,
    /// Witness version above 16, or no version at all.
    InvalidWitnessVersion,
    /// Witness program length outside 2..=40, or not 20/32 for version 0.
    InvalidProgramLength,
    /// The 5-to-8 bit conversion left non-zero padding or too many bits.
    InvalidPadding,
    /// Version 0 with Bech32m, or version 1+ with Bech32.
    WrongVariant,
}

impl core::fmt::Display for Bech32Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Bech32Error::TooLong => "bech32 string longer than 90 characters",
            Bech32Error::InvalidCharacter => "invalid character",
            Bech32Error::MixedCase => "mixed case",
            Bech32Error::InvalidSeparator => "missing or misplaced separator",
            Bech32Error::InvalidDataCharacter => "invalid data character",
            Bech32Error::BadChecksum => "bad checksum",
            Bech32Error::WrongHrp => "wrong network prefix",
            Bech32Error::InvalidWitnessVersion => "invalid witness version",
            Bech32Error::InvalidProgramLength => "invalid witness program length",
            Bech32Error::InvalidPadding => "invalid padding",
            Bech32Error::WrongVariant => "wrong checksum variant for the witness version",
        })
    }
}

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter().map(|c| c >> 5).chain(core::iter::once(0)).chain(hrp.iter().map(|c| c & 31))
}

/// Encodes a lower-case human-readable part and 5-bit data values.
///
/// # Panics
/// If `hrp` is not lower-case printable ASCII or a data value is above 31.
pub fn encode(hrp: &str, data: &[u8], variant: Variant) -> String {
    let h = hrp.as_bytes();
    assert!(!h.is_empty() && h.iter().all(|&c| (33..=126).contains(&c) && !c.is_ascii_uppercase()));
    assert!(data.iter().all(|&d| d < 32));
    let pm = polymod(hrp_expand(h).chain(data.iter().copied()).chain([0u8; 6])) ^ variant.constant();
    let mut s = String::with_capacity(h.len() + 1 + data.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for &d in data {
        s.push(CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

/// A decoded Bech32 or Bech32m string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The human-readable part, lower case.
    pub hrp: String,
    /// The 5-bit data values without the checksum.
    pub data: Vec<u8>,
    /// Which checksum matched.
    pub variant: Variant,
}

/// Decodes a Bech32 or Bech32m string (BIP-173 limits: at most 90
/// characters, no mixed case).
pub fn decode(s: &str) -> Result<Decoded, Bech32Error> {
    let b = s.as_bytes();
    if b.len() > 90 {
        return Err(Bech32Error::TooLong);
    }
    if b.iter().any(|&c| !(33..=126).contains(&c)) {
        return Err(Bech32Error::InvalidCharacter);
    }
    let has_lower = b.iter().any(u8::is_ascii_lowercase);
    let has_upper = b.iter().any(u8::is_ascii_uppercase);
    if has_lower && has_upper {
        return Err(Bech32Error::MixedCase);
    }
    let pos = b.iter().rposition(|&c| c == b'1').ok_or(Bech32Error::InvalidSeparator)?;
    if pos < 1 || pos + 7 > b.len() {
        return Err(Bech32Error::InvalidSeparator);
    }
    let hrp: Vec<u8> = b[..pos].iter().map(u8::to_ascii_lowercase).collect();
    let mut data = Vec::with_capacity(b.len() - pos - 1);
    for &c in &b[pos + 1..] {
        let c = c.to_ascii_lowercase();
        let v = CHARSET.iter().position(|&x| x == c).ok_or(Bech32Error::InvalidDataCharacter)?;
        data.push(v as u8);
    }
    let pm = polymod(hrp_expand(&hrp).chain(data.iter().copied()));
    let variant = match pm {
        BECH32_CONST => Variant::Bech32,
        BECH32M_CONST => Variant::Bech32m,
        _ => return Err(Bech32Error::BadChecksum),
    };
    data.truncate(data.len() - 6);
    let hrp = String::from_utf8(hrp).expect("ASCII");
    Ok(Decoded { hrp, data, variant })
}

/// Regroups bits (BIP-173 reference `convertbits`). With `pad == false`,
/// leftover bits must be fewer than `from` and all zero.
pub fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    let max_acc: u32 = (1 << (from + to - 1)) - 1;
    let mut out = Vec::with_capacity(data.len() * from as usize / to as usize + 1);
    for &v in data {
        let v = u32::from(v);
        if v >> from != 0 {
            return None;
        }
        acc = ((acc << from) | v) & max_acc;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

/// Encodes a SegWit address. Returns `None` for an invalid version or
/// program length.
pub fn encode_segwit(hrp: &str, version: u8, program: &[u8]) -> Option<String> {
    if version > 16 || !(2..=40).contains(&program.len()) || (version == 0 && ![20, 32].contains(&program.len())) {
        return None;
    }
    let mut data = Vec::with_capacity(1 + program.len() * 8 / 5 + 1);
    data.push(version);
    data.extend(convert_bits(program, 8, 5, true)?);
    let variant = if version == 0 { Variant::Bech32 } else { Variant::Bech32m };
    Some(encode(hrp, &data, variant))
}

/// Decodes a SegWit address with the expected human-readable part and
/// returns `(witness version, program)`.
pub fn decode_segwit(expected_hrp: &str, addr: &str) -> Result<(u8, Vec<u8>), Bech32Error> {
    let d = decode(addr)?;
    if d.hrp != expected_hrp {
        return Err(Bech32Error::WrongHrp);
    }
    let (&version, rest) = d.data.split_first().ok_or(Bech32Error::InvalidWitnessVersion)?;
    if version > 16 {
        return Err(Bech32Error::InvalidWitnessVersion);
    }
    let program = convert_bits(rest, 5, 8, false).ok_or(Bech32Error::InvalidPadding)?;
    if !(2..=40).contains(&program.len()) || (version == 0 && program.len() != 20 && program.len() != 32) {
        return Err(Bech32Error::InvalidProgramLength);
    }
    let want = if version == 0 { Variant::Bech32 } else { Variant::Bech32m };
    if d.variant != want {
        return Err(Bech32Error::WrongVariant);
    }
    Ok((version, program))
}
