//! Output script templates.
//!
//! * P2PKH, P2SH: Bitcoin Core `src/script/solver.cpp` (`Solver`).
//! * Witness programs: BIP-141 section "Witness program" (a push of
//!   2 to 40 bytes after `OP_0` or `OP_1`..`OP_16`, nothing else).
//! * P2WPKH script code for signing: BIP-143, item 5 of the
//!   specification.
//! * Null data (`OP_RETURN`): any script whose first opcode is
//!   `OP_RETURN`. Bitcoin Core's standardness rules are stricter; for
//!   display we only need to know that the output is unspendable.

use alloc::vec::Vec;
use qoima_crypto::ripemd160::hash160;

/// `OP_0`.
pub const OP_0: u8 = 0x00;
/// `OP_PUSHBYTES_20`.
pub const OP_PUSHBYTES_20: u8 = 0x14;
/// `OP_PUSHBYTES_32`.
pub const OP_PUSHBYTES_32: u8 = 0x20;
/// `OP_1`, also witness version 1.
pub const OP_1: u8 = 0x51;
/// `OP_16`.
pub const OP_16: u8 = 0x60;
/// `OP_RETURN`.
pub const OP_RETURN: u8 = 0x6a;
/// `OP_DUP`.
pub const OP_DUP: u8 = 0x76;
/// `OP_EQUAL`.
pub const OP_EQUAL: u8 = 0x87;
/// `OP_EQUALVERIFY`.
pub const OP_EQUALVERIFY: u8 = 0x88;
/// `OP_HASH160`.
pub const OP_HASH160: u8 = 0xa9;
/// `OP_CHECKSIG`.
pub const OP_CHECKSIG: u8 = 0xac;

/// What an output script is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptKind<'a> {
    /// Pay to public key hash.
    P2pkh([u8; 20]),
    /// Pay to script hash.
    P2sh([u8; 20]),
    /// Native SegWit v0 key hash.
    P2wpkh([u8; 20]),
    /// Native SegWit v0 script hash.
    P2wsh([u8; 32]),
    /// SegWit v1 with a 32-byte program (BIP-341).
    P2tr([u8; 32]),
    /// A witness program of a version or length with no meaning yet.
    /// Anyone can spend it today.
    FutureWitness {
        /// 1..=16.
        version: u8,
        /// 2..=40 bytes.
        program: &'a [u8],
    },
    /// Starts with `OP_RETURN`: provably unspendable data.
    NullData(&'a [u8]),
    /// Anything else, including version 0 programs of the wrong length.
    NonStandard,
}

/// A witness program: `(version, program)`.
pub fn witness_program(spk: &[u8]) -> Option<(u8, &[u8])> {
    if !(4..=42).contains(&spk.len()) {
        return None;
    }
    let version = match spk[0] {
        OP_0 => 0,
        v @ OP_1..=OP_16 => v - OP_1 + 1,
        _ => return None,
    };
    if spk[1] as usize + 2 != spk.len() {
        return None;
    }
    Some((version, &spk[2..]))
}

/// Classifies an output script.
pub fn classify(spk: &[u8]) -> ScriptKind<'_> {
    if spk.len() == 25
        && spk[0] == OP_DUP
        && spk[1] == OP_HASH160
        && spk[2] == OP_PUSHBYTES_20
        && spk[23] == OP_EQUALVERIFY
        && spk[24] == OP_CHECKSIG
    {
        return ScriptKind::P2pkh(spk[3..23].try_into().expect("20"));
    }
    if spk.len() == 23 && spk[0] == OP_HASH160 && spk[1] == OP_PUSHBYTES_20 && spk[22] == OP_EQUAL {
        return ScriptKind::P2sh(spk[2..22].try_into().expect("20"));
    }
    if let Some((version, program)) = witness_program(spk) {
        return match (version, program.len()) {
            (0, 20) => ScriptKind::P2wpkh(program.try_into().expect("20")),
            (0, 32) => ScriptKind::P2wsh(program.try_into().expect("32")),
            (0, _) => ScriptKind::NonStandard,
            (1, 32) => ScriptKind::P2tr(program.try_into().expect("32")),
            _ => ScriptKind::FutureWitness { version, program },
        };
    }
    if spk.first() == Some(&OP_RETURN) {
        return ScriptKind::NullData(&spk[1..]);
    }
    ScriptKind::NonStandard
}

/// `OP_0 <20-byte hash>`.
pub fn p2wpkh(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(22);
    s.push(OP_0);
    s.push(OP_PUSHBYTES_20);
    s.extend_from_slice(pubkey_hash);
    s
}

/// The P2WPKH output script of a compressed public key.
pub fn p2wpkh_for_key(pubkey: &[u8; 33]) -> Vec<u8> {
    p2wpkh(&hash160(pubkey))
}

/// `OP_DUP OP_HASH160 <20-byte hash> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2pkh(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.extend_from_slice(&[OP_DUP, OP_HASH160, OP_PUSHBYTES_20]);
    s.extend_from_slice(pubkey_hash);
    s.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
    s
}

/// `OP_HASH160 <20-byte hash> OP_EQUAL`.
pub fn p2sh(script_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.extend_from_slice(&[OP_HASH160, OP_PUSHBYTES_20]);
    s.extend_from_slice(script_hash);
    s.push(OP_EQUAL);
    s
}

/// A witness program output script. `None` if the version or length is
/// out of range.
pub fn witness(version: u8, program: &[u8]) -> Option<Vec<u8>> {
    if version > 16 || !(2..=40).contains(&program.len()) {
        return None;
    }
    let mut s = Vec::with_capacity(2 + program.len());
    s.push(if version == 0 { OP_0 } else { OP_1 + version - 1 });
    s.push(program.len() as u8);
    s.extend_from_slice(program);
    Some(s)
}

/// The BIP-143 script code of a P2WPKH input:
/// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`.
pub fn p2wpkh_script_code(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    p2pkh(pubkey_hash)
}
