//! Output script descriptor checksums (BIP-380 section "Checksum").
//!
//! The polynomial and character classes follow the reference code in
//! BIP-380 (`descsum_polymod`, `descsum_expand`) in the grouped form
//! Bitcoin Core uses in `src/script/descriptor.cpp`
//! (`DescriptorChecksum`).

use alloc::string::String;

const INPUT_CHARSET: &[u8] =
    b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    let mut c = ((c & 0x7_ffff_ffff) << 5) ^ val;
    if c0 & 1 != 0 {
        c ^= 0xf5_dee5_1989;
    }
    if c0 & 2 != 0 {
        c ^= 0xa9_fdca_3312;
    }
    if c0 & 4 != 0 {
        c ^= 0x1b_ab10_e32d;
    }
    if c0 & 8 != 0 {
        c ^= 0x37_06b1_677a;
    }
    if c0 & 16 != 0 {
        c ^= 0x64_4d62_6ffd;
    }
    c
}

/// The 8-character checksum of a descriptor (without `#`). `None` if it
/// contains a character outside the descriptor character set.
pub fn checksum(desc: &str) -> Option<String> {
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount = 0;
    for ch in desc.bytes() {
        let pos = INPUT_CHARSET.iter().position(|&x| x == ch)? as u64;
        c = polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = polymod(c, cls);
    }
    for _ in 0..8 {
        c = polymod(c, 0);
    }
    c ^= 1;
    Some((0..8).map(|j| CHECKSUM_CHARSET[((c >> (5 * (7 - j))) & 31) as usize] as char).collect())
}

/// `desc#checksum`.
pub fn with_checksum(desc: &str) -> Option<String> {
    let sum = checksum(desc)?;
    let mut s = String::with_capacity(desc.len() + 9);
    s.push_str(desc);
    s.push('#');
    s.push_str(&sum);
    Some(s)
}

/// Checks `desc#checksum`. A descriptor without exactly one `#` is
/// rejected, as Bitcoin Core does.
pub fn verify(full: &str) -> bool {
    match full.split_once('#') {
        Some((desc, sum)) => !sum.contains('#') && sum.len() == 8 && checksum(desc).is_some_and(|c| c == sum),
        None => false,
    }
}
