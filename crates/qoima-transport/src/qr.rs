//! A QR code encoder (ISO/IEC 18004:2015), model 2, versions 1 to 40.
//!
//! Two segment modes: byte mode for any data, and alphanumeric mode,
//! which packs the upper-case form of a UR into about 30% fewer modules.
//! The encoder picks the smallest version that fits, at the requested
//! error correction level, and the mask with the lowest penalty score
//! (section 7.8.3), unless a mask is given.
//!
//! The steps follow the standard: bit stream (7.4), Reed-Solomon over
//! GF(256) with the polynomial `x^8 + x^4 + x^3 + x^2 + 1` (7.5), block
//! interleaving (7.6), function patterns and module placement (7.7),
//! masking (7.8), format and version information (7.9, 7.10).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

/// Error correction level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum EcLevel {
    /// Recovers about 7% of codewords.
    Low,
    /// About 15%.
    Medium,
    /// About 25%.
    Quartile,
    /// About 30%.
    High,
}

impl EcLevel {
    fn ordinal(self) -> usize {
        self as usize
    }

    /// The two format bits (table 12).
    fn format_bits(self) -> u32 {
        match self {
            EcLevel::Low => 1,
            EcLevel::Medium => 0,
            EcLevel::Quartile => 3,
            EcLevel::High => 2,
        }
    }
}

/// How the data is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Eight bits per byte; any data.
    Byte,
    /// 5.5 bits per character; only `0-9`, `A-Z`, space and `$%*+-./:`.
    Alphanumeric,
}

/// Why no QR code was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrError {
    /// The data does not fit in the largest allowed version.
    TooLong,
    /// A character outside the alphanumeric set in alphanumeric mode.
    InvalidCharacter,
    /// A version outside 1 to 40, or a mask outside 0 to 7.
    InvalidParameter,
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            QrError::TooLong => "data too long for a QR code",
            QrError::InvalidCharacter => "character not allowed in alphanumeric mode",
            QrError::InvalidParameter => "invalid QR version or mask",
        })
    }
}

/// Error correction codewords per block, by level and version (table 9).
const ECC_PER_BLOCK: [[u8; 41]; 4] = [
    [
        0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    ],
    [
        0, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30,
        30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
];

/// Number of error correction blocks, by level and version (table 9).
const BLOCKS: [[u8; 41]; 4] = [
    [
        0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18,
        19, 19, 20, 21, 22, 24, 25,
    ],
    [
        0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29,
        31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
    ],
    [
        0, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40,
        43, 45, 48, 51, 53, 56, 59, 62, 65, 68,
    ],
    [
        0, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45,
        48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81,
    ],
];

const ALNUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Whether `data` can be encoded in alphanumeric mode.
pub fn is_alphanumeric(data: &[u8]) -> bool {
    data.iter().all(|b| ALNUM.contains(b))
}

/// Modules in the symbol not taken by function patterns or format and
/// version information.
fn raw_data_modules(ver: usize) -> usize {
    let mut n = (16 * ver + 128) * ver + 64;
    if ver >= 2 {
        let align = ver / 7 + 2;
        n -= (25 * align - 10) * align - 55;
        if ver >= 7 {
            n -= 36;
        }
    }
    n
}

/// Data codewords available at a version and level.
pub fn data_codewords(ver: usize, ec: EcLevel) -> usize {
    raw_data_modules(ver) / 8 - ECC_PER_BLOCK[ec.ordinal()][ver] as usize * BLOCKS[ec.ordinal()][ver] as usize
}

fn count_bits(mode: Mode, ver: usize) -> usize {
    match (mode, ver) {
        (Mode::Byte, 1..=9) => 8,
        (Mode::Byte, _) => 16,
        (Mode::Alphanumeric, 1..=9) => 9,
        (Mode::Alphanumeric, 10..=26) => 11,
        (Mode::Alphanumeric, _) => 13,
    }
}

fn segment_bits(mode: Mode, len: usize, ver: usize) -> Option<usize> {
    let cb = count_bits(mode, ver);
    if len >= 1 << cb {
        return None;
    }
    let payload = match mode {
        Mode::Byte => 8 * len,
        Mode::Alphanumeric => 11 * (len / 2) + 6 * (len % 2),
    };
    Some(4 + cb + payload)
}

struct Bits(Vec<u8>, usize);

impl Bits {
    fn push(&mut self, value: u32, n: usize) {
        for i in (0..n).rev() {
            if self.1.is_multiple_of(8) {
                self.0.push(0);
            }
            if (value >> i) & 1 != 0 {
                let last = self.0.len() - 1;
                self.0[last] |= 0x80 >> (self.1 % 8);
            }
            self.1 += 1;
        }
    }
}

/// GF(256) multiplication modulo `x^8 + x^4 + x^3 + x^2 + 1`.
fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u16 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11d);
        z ^= ((y as u16 >> i) & 1) * x as u16;
    }
    z as u8
}

/// The generator polynomial of degree `n`, highest coefficient (always 1)
/// dropped: the product of `(x - 2^i)` for `i` in `0..n`.
fn rs_generator(n: usize) -> Vec<u8> {
    let mut g = vec![0u8; n];
    g[n - 1] = 1;
    let mut root = 1u8;
    for _ in 0..n {
        for j in 0..n {
            g[j] = gf_mul(g[j], root);
            if j + 1 < n {
                g[j] ^= g[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    g
}

/// The remainder of `data * x^n` divided by the generator.
fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; generator.len()];
    for &b in data {
        let factor = b ^ r[0];
        r.remove(0);
        r.push(0);
        for (x, &g) in r.iter_mut().zip(generator) {
            *x ^= gf_mul(g, factor);
        }
    }
    r
}

/// A finished QR code.
#[derive(Clone, PartialEq, Eq)]
pub struct QrCode {
    version: u8,
    size: usize,
    ec: EcLevel,
    mask: u8,
    modules: Vec<bool>,
}

impl fmt::Debug for QrCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QrCode")
            .field("version", &self.version)
            .field("ec", &self.ec)
            .field("mask", &self.mask)
            .finish_non_exhaustive()
    }
}

/// Options for [`QrCode::encode`].
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Error correction level.
    pub ec: EcLevel,
    /// Smallest version to use.
    pub min_version: u8,
    /// Largest version to use.
    pub max_version: u8,
    /// Mask to use, or `None` to pick the one with the lowest penalty.
    pub mask: Option<u8>,
}

impl Default for Options {
    fn default() -> Self {
        Options { ec: EcLevel::Medium, min_version: 1, max_version: 40, mask: None }
    }
}

impl QrCode {
    /// Encodes `data` in `mode`.
    pub fn encode(data: &[u8], mode: Mode, opts: Options) -> Result<QrCode, QrError> {
        let (lo, hi) = (opts.min_version as usize, opts.max_version as usize);
        if lo < 1 || hi > 40 || lo > hi || opts.mask.is_some_and(|m| m > 7) {
            return Err(QrError::InvalidParameter);
        }
        if mode == Mode::Alphanumeric && !is_alphanumeric(data) {
            return Err(QrError::InvalidCharacter);
        }
        let ec = opts.ec;
        let (ver, used) = (lo..=hi)
            .find_map(|v| segment_bits(mode, data.len(), v).filter(|b| *b <= data_codewords(v, ec) * 8).map(|b| (v, b)))
            .ok_or(QrError::TooLong)?;
        let capacity = data_codewords(ver, ec) * 8;

        let mut bits = Bits(Vec::new(), 0);
        let len = data.len() as u32;
        match mode {
            Mode::Byte => {
                bits.push(0b0100, 4);
                bits.push(len, count_bits(mode, ver));
                for &b in data {
                    bits.push(b.into(), 8);
                }
            }
            Mode::Alphanumeric => {
                bits.push(0b0010, 4);
                bits.push(len, count_bits(mode, ver));
                let val = |b: &u8| ALNUM.iter().position(|a| a == b).expect("checked") as u32;
                for pair in data.chunks(2) {
                    if pair.len() == 2 {
                        bits.push(val(&pair[0]) * 45 + val(&pair[1]), 11);
                    } else {
                        bits.push(val(&pair[0]), 6);
                    }
                }
            }
        }
        debug_assert_eq!(bits.1, used);
        // Terminator, then pad to a byte, then alternate pad codewords.
        bits.push(0, (capacity - bits.1).min(4));
        bits.push(0, (8 - bits.1 % 8) % 8);
        let mut pad = [0xecu8, 0x11].iter().cycle();
        while bits.1 < capacity {
            bits.push((*pad.next().expect("cycle")).into(), 8);
        }

        let codewords = add_ecc_and_interleave(&bits.0, ver, ec);
        let mut q = Canvas::new(ver);
        q.draw_function_patterns(ec);
        q.draw_codewords(&codewords);
        let mask = match opts.mask {
            Some(m) => m,
            None => {
                let mut best = (u32::MAX, 0u8);
                for m in 0..8u8 {
                    q.apply_mask(m);
                    q.draw_format(ec, m);
                    let p = q.penalty();
                    if p < best.0 {
                        best = (p, m);
                    }
                    q.apply_mask(m);
                }
                best.1
            }
        };
        q.apply_mask(mask);
        q.draw_format(ec, mask);
        Ok(QrCode { version: ver as u8, size: q.size, ec, mask, modules: q.modules })
    }

    /// Encodes text, in alphanumeric mode when every character allows it
    /// and in byte mode otherwise. URs should be upper-cased first.
    pub fn encode_text(text: &str, opts: Options) -> Result<QrCode, QrError> {
        let mode = if is_alphanumeric(text.as_bytes()) { Mode::Alphanumeric } else { Mode::Byte };
        QrCode::encode(text.as_bytes(), mode, opts)
    }

    /// Version, 1 to 40.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Width and height in modules.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Error correction level.
    pub fn ec_level(&self) -> EcLevel {
        self.ec
    }

    /// Mask used, 0 to 7.
    pub fn mask(&self) -> u8 {
        self.mask
    }

    /// Whether the module at column `x`, row `y` is dark. Outside the
    /// symbol is light.
    pub fn get(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }

    /// Text drawing of the code for a terminal, two rows of modules per
    /// line, with a four-module quiet zone. With `dark_background`,
    /// light modules are drawn as blocks so the code reads correctly on
    /// a dark terminal.
    pub fn to_terminal(&self, dark_background: bool) -> String {
        const BORDER: usize = 4;
        let n = self.size + 2 * BORDER;
        let lit = |x: usize, y: usize| -> bool {
            let dark = x >= BORDER && y >= BORDER && self.get(x - BORDER, y - BORDER);
            dark != dark_background
        };
        let mut out = String::new();
        for y in (0..n).step_by(2) {
            for x in 0..n {
                let top = lit(x, y);
                let bottom = y + 1 < n && lit(x, y + 1);
                out.push(match (top, bottom) {
                    (true, true) => '\u{2588}',
                    (true, false) => '\u{2580}',
                    (false, true) => '\u{2584}',
                    (false, false) => ' ',
                });
            }
            out.push('\n');
        }
        out
    }
}

/// Splits data into blocks, appends each block's error correction, and
/// interleaves the result (section 7.6).
fn add_ecc_and_interleave(data: &[u8], ver: usize, ec: EcLevel) -> Vec<u8> {
    let blocks = BLOCKS[ec.ordinal()][ver] as usize;
    let ecc_len = ECC_PER_BLOCK[ec.ordinal()][ver] as usize;
    let raw = raw_data_modules(ver) / 8;
    let short_blocks = blocks - raw % blocks;
    let short_len = raw / blocks;
    let generator = rs_generator(ecc_len);
    let mut out_blocks: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(blocks);
    let mut k = 0;
    for i in 0..blocks {
        let dlen = short_len - ecc_len + usize::from(i >= short_blocks);
        let d = data[k..k + dlen].to_vec();
        k += dlen;
        let e = rs_remainder(&d, &generator);
        out_blocks.push((d, e));
    }
    debug_assert_eq!(k, data.len());
    let mut out = Vec::with_capacity(raw);
    for i in 0..=short_len - ecc_len {
        for (d, _) in &out_blocks {
            if i < d.len() {
                out.push(d[i]);
            }
        }
    }
    for i in 0..ecc_len {
        for (_, e) in &out_blocks {
            out.push(e[i]);
        }
    }
    debug_assert_eq!(out.len(), raw);
    out
}

struct Canvas {
    ver: usize,
    size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}

fn alignment_positions(ver: usize) -> Vec<usize> {
    if ver == 1 {
        return Vec::new();
    }
    let n = ver / 7 + 2;
    let size = 4 * ver + 17;
    let step = (ver * 8 + n * 3 + 5) / (n * 4 - 4) * 2;
    let mut v: Vec<usize> = (0..n - 1).map(|i| size - 7 - i * step).collect();
    v.push(6);
    v.reverse();
    v
}

impl Canvas {
    fn new(ver: usize) -> Canvas {
        let size = 4 * ver + 17;
        Canvas { ver, size, modules: vec![false; size * size], function: vec![false; size * size] }
    }

    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        let i = y * self.size + x;
        self.modules[i] = dark;
        self.function[i] = true;
    }

    fn draw_function_patterns(&mut self, ec: EcLevel) {
        let s = self.size;
        for i in 0..s {
            self.set_function(6, i, i % 2 == 0);
            self.set_function(i, 6, i % 2 == 0);
        }
        self.draw_finder(3, 3);
        self.draw_finder(s - 4, 3);
        self.draw_finder(3, s - 4);
        let pos = alignment_positions(self.ver);
        let n = pos.len();
        for (i, &px) in pos.iter().enumerate() {
            for (j, &py) in pos.iter().enumerate() {
                let corner = (i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0);
                if !corner {
                    self.draw_alignment(px, py);
                }
            }
        }
        // Reserve the format areas now; real bits go in after masking.
        self.draw_format(ec, 0);
        self.draw_version();
    }

    fn draw_finder(&mut self, cx: usize, cy: usize) {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                if (0..self.size as i32).contains(&x) && (0..self.size as i32).contains(&y) {
                    let d = dx.abs().max(dy.abs());
                    self.set_function(x as usize, y as usize, d != 2 && d != 4);
                }
            }
        }
    }

    fn draw_alignment(&mut self, cx: usize, cy: usize) {
        for dy in -2i32..=2 {
            for dx in -2i32..=2 {
                let d = dx.abs().max(dy.abs());
                self.set_function((cx as i32 + dx) as usize, (cy as i32 + dy) as usize, d != 1);
            }
        }
    }

    /// Format information: level and mask with a BCH(15,5) code, XORed
    /// with `101010000010010`, in both copies, plus the dark module.
    fn draw_format(&mut self, ec: EcLevel, mask: u8) {
        let data = (ec.format_bits() << 3) | u32::from(mask);
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let bit = |i: usize| (bits >> i) & 1 != 0;
        let s = self.size;
        for i in 0..6 {
            self.set_function(8, i, bit(i));
        }
        self.set_function(8, 7, bit(6));
        self.set_function(8, 8, bit(7));
        self.set_function(7, 8, bit(8));
        for i in 9..15 {
            self.set_function(14 - i, 8, bit(i));
        }
        for i in 0..8 {
            self.set_function(s - 1 - i, 8, bit(i));
        }
        for i in 8..15 {
            self.set_function(8, s - 15 + i, bit(i));
        }
        self.set_function(8, s - 8, true);
    }

    /// Version information for versions 7 and up: BCH(18,6), two copies.
    fn draw_version(&mut self) {
        if self.ver < 7 {
            return;
        }
        let v = self.ver as u32;
        let mut rem = v;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        }
        let bits = (v << 12) | rem;
        for i in 0..18 {
            let dark = (bits >> i) & 1 != 0;
            let a = self.size - 11 + i % 3;
            let b = i / 3;
            self.set_function(a, b, dark);
            self.set_function(b, a, dark);
        }
    }

    /// Places codewords in the zigzag order of section 7.7.3: column
    /// pairs from the right, alternating up and down, skipping the
    /// vertical timing pattern.
    fn draw_codewords(&mut self, data: &[u8]) {
        let s = self.size;
        let mut i = 0usize;
        let mut right = s - 1;
        loop {
            if right == 6 {
                right = 5;
            }
            for vert in 0..s {
                for j in 0..2 {
                    let x = right - j;
                    let upward = (right + 1) & 2 == 0;
                    let y = if upward { s - 1 - vert } else { vert };
                    let idx = y * s + x;
                    if !self.function[idx] && i < data.len() * 8 {
                        self.modules[idx] = (data[i >> 3] >> (7 - (i & 7))) & 1 != 0;
                        i += 1;
                    }
                }
            }
            if right < 2 {
                break;
            }
            right -= 2;
        }
        debug_assert_eq!(i, data.len() * 8);
    }

    /// XORs mask `m` (table 10) onto the data modules; applying it twice
    /// undoes it.
    fn apply_mask(&mut self, m: u8) {
        let s = self.size;
        for y in 0..s {
            for x in 0..s {
                let invert = match m {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                let i = y * s + x;
                if invert && !self.function[i] {
                    self.modules[i] = !self.modules[i];
                }
            }
        }
    }

    fn at(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// The penalty score of section 7.8.3: runs (N1), 2x2 blocks (N2),
    /// finder-like patterns (N3) and dark/light balance (N4).
    fn penalty(&self) -> u32 {
        const N1: u32 = 3;
        const N2: u32 = 3;
        const N3: u32 = 40;
        const N4: u32 = 10;
        let s = self.size;
        let mut score = 0u32;
        for horizontal in [true, false] {
            for a in 0..s {
                let mut run_color = false;
                let mut run = 0usize;
                let mut history = [0usize; 7];
                for b in 0..s {
                    let c = if horizontal { self.at(b, a) } else { self.at(a, b) };
                    if c == run_color {
                        run += 1;
                        if run == 5 {
                            score += N1;
                        } else if run > 5 {
                            score += 1;
                        }
                    } else {
                        self.add_history(run, &mut history);
                        if !run_color {
                            score += Self::count_patterns(&history) * N3;
                        }
                        run_color = c;
                        run = 1;
                    }
                }
                // Close the line, counting the light quiet zone after it.
                if run_color {
                    self.add_history(run, &mut history);
                    run = 0;
                }
                run += s;
                self.add_history(run, &mut history);
                score += Self::count_patterns(&history) * N3;
            }
        }
        for y in 0..s - 1 {
            for x in 0..s - 1 {
                let c = self.at(x, y);
                if c == self.at(x + 1, y) && c == self.at(x, y + 1) && c == self.at(x + 1, y + 1) {
                    score += N2;
                }
            }
        }
        let dark = self.modules.iter().filter(|m| **m).count();
        let total = s * s;
        let k = (dark * 20).abs_diff(total * 10).div_ceil(total) - 1;
        score + k as u32 * N4
    }

    /// Pushes a run length; the first run of a line includes the light
    /// quiet zone before it.
    fn add_history(&self, mut run: usize, history: &mut [usize; 7]) {
        if history[0] == 0 {
            run += self.size;
        }
        history.copy_within(0..6, 1);
        history[0] = run;
    }

    /// Finder-like patterns `1:1:3:1:1` with four light modules on one
    /// side, in the most recent runs.
    fn count_patterns(h: &[usize; 7]) -> u32 {
        let n = h[1];
        let core = n > 0 && h[2] == n && h[3] == n * 3 && h[4] == n && h[5] == n;
        u32::from(core && h[0] >= n * 4 && h[6] >= n) + u32::from(core && h[6] >= n * 4 && h[0] >= n)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn capacity_table_spot_checks() {
        // Byte-mode capacities from table 7 of the standard.
        let byte_cap = |v: usize, ec| (data_codewords(v, ec) * 8 - 4 - count_bits(Mode::Byte, v)) / 8;
        assert_eq!(byte_cap(1, EcLevel::Low), 17);
        assert_eq!(byte_cap(1, EcLevel::High), 7);
        assert_eq!(byte_cap(10, EcLevel::Medium), 213);
        assert_eq!(byte_cap(40, EcLevel::Low), 2953);
        assert_eq!(byte_cap(40, EcLevel::High), 1273);
        // Total codewords per version are fixed (table 1).
        assert_eq!(raw_data_modules(1) / 8, 26);
        assert_eq!(raw_data_modules(40) / 8, 3706);
        std::eprintln!("QOIMA-TALLY|QR capacity|ISO/IEC 18004 tables 1 and 7|7");
    }

    #[test]
    fn alignment_positions_match_annex_e() {
        assert_eq!(alignment_positions(2), vec![6, 18]);
        assert_eq!(alignment_positions(7), vec![6, 22, 38]);
        assert_eq!(alignment_positions(32), vec![6, 34, 60, 86, 112, 138]);
        assert_eq!(alignment_positions(40), vec![6, 30, 58, 86, 114, 142, 170]);
        std::eprintln!("QOIMA-TALLY|QR alignment patterns|ISO/IEC 18004 annex E|4");
    }

    #[test]
    fn format_and_version_codes() {
        // Annex C: level M, mask 5 is 100000011001110 after masking.
        let mut c = Canvas::new(1);
        c.draw_format(EcLevel::Medium, 5);
        let mut bits = 0u32;
        for i in 0..6 {
            bits |= u32::from(c.at(8, i)) << i;
        }
        bits |= u32::from(c.at(8, 7)) << 6;
        bits |= u32::from(c.at(8, 8)) << 7;
        bits |= u32::from(c.at(7, 8)) << 8;
        for i in 9..15 {
            bits |= u32::from(c.at(14 - i, 8)) << i;
        }
        assert_eq!(bits, 0b100_0000_1100_1110);
        // Annex D: version 7 is 000111110010010100.
        let mut c = Canvas::new(7);
        c.draw_version();
        let mut v = 0u32;
        for i in 0..18 {
            v |= u32::from(c.at(c.size - 11 + i % 3, i / 3)) << i;
        }
        assert_eq!(v, 0b00_0111_1100_1001_0100);
        std::eprintln!("QOIMA-TALLY|QR format and version bits|ISO/IEC 18004 annexes C and D|2");
    }

    #[test]
    fn reed_solomon_annex_i_example() {
        // Annex I.2: "01234567" at 1-M.
        let data = [0x10, 0x20, 0x0c, 0x56, 0x61, 0x80, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11];
        let ecc = rs_remainder(&data, &rs_generator(10));
        assert_eq!(ecc, [0xa5, 0x24, 0xd4, 0xc1, 0xed, 0x36, 0xc7, 0x87, 0x2c, 0x55]);
        std::eprintln!("QOIMA-TALLY|QR Reed-Solomon|ISO/IEC 18004 annex I|1");
    }
}
