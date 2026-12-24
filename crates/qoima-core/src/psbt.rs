//! Partially signed Bitcoin transactions, version 0 (BIP-174).
//!
//! * Container format (magic, key-value maps, separators): BIP-174
//!   section "Specification".
//! * Known key types and their key and value formats: the global, input
//!   and output tables of BIP-174. Types this crate does not interpret
//!   (preimages, Taproot fields of BIP-371, PSBTv2 fields of BIP-370,
//!   proprietary keys) are kept as raw pairs and written back unchanged.
//! * Only version 0 is accepted (`PSBT_GLOBAL_VERSION` absent or 0).
//!
//! Parsing checks the structure only: known keys have the right key
//! length, values decode completely, keys are unique per map, the
//! unsigned transaction has empty scripts, and there is one map per input
//! and output. Whether the content makes sense for signing is decided in
//! [`crate::review`].
//!
//! Serialization is canonical: known fields in ascending key-type order,
//! then unknown pairs in the order they were read. `PSBT_GLOBAL_VERSION`
//! is not written, as version 0 is the default.

use crate::bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource, Xpub};
use crate::encode::{DecodeError, Reader, write_compact_size, write_var_bytes};
use crate::tx::{Transaction, TxOut, read_witness, write_witness};
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::secp256k1::PublicKey;

/// `psbt` followed by 0xff.
pub const MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];

const GLOBAL_UNSIGNED_TX: u8 = 0x00;
const GLOBAL_XPUB: u8 = 0x01;
const GLOBAL_VERSION: u8 = 0xfb;

const IN_NON_WITNESS_UTXO: u8 = 0x00;
const IN_WITNESS_UTXO: u8 = 0x01;
const IN_PARTIAL_SIG: u8 = 0x02;
const IN_SIGHASH_TYPE: u8 = 0x03;
const IN_REDEEM_SCRIPT: u8 = 0x04;
const IN_WITNESS_SCRIPT: u8 = 0x05;
const IN_BIP32_DERIVATION: u8 = 0x06;
const IN_FINAL_SCRIPTSIG: u8 = 0x07;
const IN_FINAL_SCRIPTWITNESS: u8 = 0x08;

const OUT_REDEEM_SCRIPT: u8 = 0x00;
const OUT_WITNESS_SCRIPT: u8 = 0x01;
const OUT_BIP32_DERIVATION: u8 = 0x02;

/// Why a PSBT was rejected. Carries no PSBT data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsbtError {
    /// Does not start with the PSBT magic bytes.
    BadMagic,
    /// Not valid base64.
    BadBase64,
    /// The byte-level structure is broken.
    Decode(DecodeError),
    /// No `PSBT_GLOBAL_UNSIGNED_TX`.
    MissingUnsignedTx,
    /// The same key appears twice in one map.
    DuplicateKey,
    /// A known key type has key data of the wrong form.
    InvalidKey(&'static str),
    /// A known key type has a value of the wrong form.
    InvalidValue(&'static str),
    /// The unsigned transaction has a scriptSig or witness.
    UnsignedTxHasScripts,
    /// `PSBT_GLOBAL_VERSION` is not 0.
    UnsupportedVersion,
}

impl From<DecodeError> for PsbtError {
    fn from(e: DecodeError) -> Self {
        PsbtError::Decode(e)
    }
}

impl fmt::Display for PsbtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PsbtError::BadMagic => f.write_str("not a PSBT (bad magic bytes)"),
            PsbtError::BadBase64 => f.write_str("not valid base64"),
            PsbtError::Decode(e) => write!(f, "malformed PSBT: {e}"),
            PsbtError::MissingUnsignedTx => f.write_str("PSBT has no unsigned transaction"),
            PsbtError::DuplicateKey => f.write_str("duplicate key in a PSBT map"),
            PsbtError::InvalidKey(w) => write!(f, "invalid PSBT key: {w}"),
            PsbtError::InvalidValue(w) => write!(f, "invalid PSBT value: {w}"),
            PsbtError::UnsignedTxHasScripts => f.write_str("unsigned transaction has a scriptSig or witness"),
            PsbtError::UnsupportedVersion => f.write_str("only PSBT version 0 is supported"),
        }
    }
}

/// A key-value pair this crate does not interpret. `key` includes the
/// key type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPair {
    /// The full key: type and key data.
    pub key: Vec<u8>,
    /// The value.
    pub value: Vec<u8>,
}

/// A PSBT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Psbt {
    /// The transaction being signed, without scripts.
    pub unsigned_tx: Transaction,
    /// `PSBT_GLOBAL_XPUB` entries.
    pub xpubs: Vec<(Xpub, KeySource)>,
    /// Global pairs of other types.
    pub unknown: Vec<RawPair>,
    /// One per transaction input.
    pub inputs: Vec<Input>,
    /// One per transaction output.
    pub outputs: Vec<Output>,
}

/// Per-input data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Input {
    /// The whole transaction that created the spent output.
    pub non_witness_utxo: Option<Transaction>,
    /// The spent output alone (SegWit).
    pub witness_utxo: Option<TxOut>,
    /// Signatures so far: (public key, DER signature with hash type byte).
    pub partial_sigs: Vec<(Vec<u8>, Vec<u8>)>,
    /// The requested hash type.
    pub sighash_type: Option<u32>,
    /// P2SH redeem script.
    pub redeem_script: Option<Vec<u8>>,
    /// P2WSH witness script.
    pub witness_script: Option<Vec<u8>>,
    /// Public keys (33 or 65 bytes) and where they come from.
    pub bip32_derivation: Vec<(Vec<u8>, KeySource)>,
    /// Finalized scriptSig.
    pub final_script_sig: Option<Vec<u8>>,
    /// Finalized witness.
    pub final_script_witness: Option<Vec<Vec<u8>>>,
    /// Pairs of other types.
    pub unknown: Vec<RawPair>,
}

/// Per-output data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// P2SH redeem script.
    pub redeem_script: Option<Vec<u8>>,
    /// P2WSH witness script.
    pub witness_script: Option<Vec<u8>>,
    /// Public keys (33 or 65 bytes) and where they come from.
    pub bip32_derivation: Vec<(Vec<u8>, KeySource)>,
    /// Pairs of other types.
    pub unknown: Vec<RawPair>,
}

/// One key-value pair as read: the type (if it is a single byte below
/// 0xfd), the key data after it, and the value.
struct Pair<'a> {
    key: &'a [u8],
    value: &'a [u8],
}

impl<'a> Pair<'a> {
    /// The key type when it is a one-byte CompactSize. Larger types are
    /// never known types, so they are kept raw without being decoded.
    fn kind(&self) -> Option<u8> {
        match self.key[0] {
            t @ 0..=0xfc => Some(t),
            _ => None,
        }
    }

    fn key_data(&self) -> &'a [u8] {
        &self.key[1..]
    }

    fn raw(&self) -> RawPair {
        RawPair { key: self.key.to_vec(), value: self.value.to_vec() }
    }

    fn expect_empty_key(&self, what: &'static str) -> Result<(), PsbtError> {
        if self.key.len() == 1 { Ok(()) } else { Err(PsbtError::InvalidKey(what)) }
    }
}

/// Reads one pair, or `None` at the 0x00 separator.
fn read_pair<'a>(r: &mut Reader<'a>) -> Result<Option<Pair<'a>>, PsbtError> {
    let key_len = r.count(1)?;
    if key_len == 0 {
        return Ok(None);
    }
    let key = r.bytes(key_len)?;
    let value = r.var_bytes()?;
    Ok(Some(Pair { key, value }))
}

fn parse_pubkey(data: &[u8], what: &'static str) -> Result<PublicKey, PsbtError> {
    if data.len() != 33 && data.len() != 65 {
        return Err(PsbtError::InvalidKey(what));
    }
    PublicKey::from_slice(data).map_err(|_| PsbtError::InvalidKey(what))
}

fn parse_key_source(value: &[u8]) -> Result<KeySource, PsbtError> {
    if value.len() < 4 || !value.len().is_multiple_of(4) {
        return Err(PsbtError::InvalidValue("BIP-32 derivation must be a fingerprint and 4-byte steps"));
    }
    let fingerprint = Fingerprint(value[..4].try_into().expect("4"));
    let path = value[4..].as_chunks::<4>().0.iter().map(|c| ChildNumber::from_raw(u32::from_le_bytes(*c))).collect();
    Ok(KeySource { fingerprint, path: DerivationPath(path) })
}

fn write_key_source(out: &mut Vec<u8>, ks: &KeySource) {
    let mut v = Vec::with_capacity(4 + 4 * ks.path.len());
    v.extend_from_slice(&ks.fingerprint.0);
    for c in ks.path.as_slice() {
        v.extend_from_slice(&c.raw().to_le_bytes());
    }
    write_var_bytes(out, &v);
}

fn decode_exact<T>(bytes: &[u8], f: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>) -> Result<T, DecodeError> {
    let mut r = Reader::new(bytes);
    let v = f(&mut r)?;
    r.finish()?;
    Ok(v)
}

/// Tracks keys seen in one map.
#[derive(Default)]
struct Seen(BTreeSet<Vec<u8>>);

impl Seen {
    fn insert(&mut self, key: &[u8]) -> Result<(), PsbtError> {
        if self.0.insert(key.to_vec()) { Ok(()) } else { Err(PsbtError::DuplicateKey) }
    }
}

/// Rejects two derivation entries for the same point, however encoded.
fn check_unique_points(entries: &[(Vec<u8>, KeySource)]) -> Result<(), PsbtError> {
    let mut points = BTreeSet::new();
    for (k, _) in entries {
        let p = PublicKey::from_slice(k).map_err(|_| PsbtError::InvalidKey("public key"))?;
        if !points.insert(p.serialize()) {
            return Err(PsbtError::DuplicateKey);
        }
    }
    Ok(())
}

impl Psbt {
    /// Parses binary PSBT data.
    pub fn parse(bytes: &[u8]) -> Result<Psbt, PsbtError> {
        let mut r = Reader::new(bytes);
        if r.bytes(5).map_err(|_| PsbtError::BadMagic)? != MAGIC {
            return Err(PsbtError::BadMagic);
        }

        let mut unsigned_tx = None;
        let mut xpubs = Vec::new();
        let mut unknown = Vec::new();
        let mut seen = Seen::default();
        while let Some(p) = read_pair(&mut r)? {
            seen.insert(p.key)?;
            match p.kind() {
                Some(GLOBAL_UNSIGNED_TX) => {
                    p.expect_empty_key("unsigned transaction key has extra data")?;
                    let tx = decode_exact(p.value, |r| Transaction::read(r, false))?;
                    if tx.inputs.iter().any(|i| !i.script_sig.is_empty() || !i.witness.is_empty()) {
                        return Err(PsbtError::UnsignedTxHasScripts);
                    }
                    unsigned_tx = Some(tx);
                }
                Some(GLOBAL_XPUB) => {
                    let xpub = Xpub::decode(p.key_data()).map_err(|_| PsbtError::InvalidKey("global xpub"))?;
                    xpubs.push((xpub, parse_key_source(p.value)?));
                }
                Some(GLOBAL_VERSION) => {
                    p.expect_empty_key("version key has extra data")?;
                    let v: [u8; 4] =
                        p.value.try_into().map_err(|_| PsbtError::InvalidValue("version must be 4 bytes"))?;
                    if u32::from_le_bytes(v) != 0 {
                        return Err(PsbtError::UnsupportedVersion);
                    }
                }
                _ => unknown.push(p.raw()),
            }
        }
        let unsigned_tx = unsigned_tx.ok_or(PsbtError::MissingUnsignedTx)?;

        let mut inputs = Vec::with_capacity(unsigned_tx.inputs.len().min(r.remaining()));
        for _ in 0..unsigned_tx.inputs.len() {
            inputs.push(parse_input(&mut r)?);
        }
        let mut outputs = Vec::with_capacity(unsigned_tx.outputs.len().min(r.remaining()));
        for _ in 0..unsigned_tx.outputs.len() {
            outputs.push(parse_output(&mut r)?);
        }
        r.finish()?;
        Ok(Psbt { unsigned_tx, xpubs, unknown, inputs, outputs })
    }

    /// Parses base64 text.
    pub fn from_base64(s: &str) -> Result<Psbt, PsbtError> {
        let bytes = crate::base64::decode(s).ok_or(PsbtError::BadBase64)?;
        Self::parse(&bytes)
    }

    /// The binary serialization.
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        write_pair(&mut out, &[GLOBAL_UNSIGNED_TX], &self.unsigned_tx.encode_no_witness());
        for (xpub, ks) in &self.xpubs {
            let mut key = Vec::with_capacity(79);
            key.push(GLOBAL_XPUB);
            key.extend_from_slice(&xpub.encode());
            write_var_bytes(&mut out, &key);
            write_key_source(&mut out, ks);
        }
        write_raw(&mut out, &self.unknown);
        out.push(0x00);
        for i in &self.inputs {
            if let Some(tx) = &i.non_witness_utxo {
                write_pair(&mut out, &[IN_NON_WITNESS_UTXO], &tx.encode());
            }
            if let Some(o) = &i.witness_utxo {
                write_pair(&mut out, &[IN_WITNESS_UTXO], &o.encode());
            }
            for (pk, sig) in &i.partial_sigs {
                write_keyed(&mut out, IN_PARTIAL_SIG, pk);
                write_var_bytes(&mut out, sig);
            }
            if let Some(t) = i.sighash_type {
                write_pair(&mut out, &[IN_SIGHASH_TYPE], &t.to_le_bytes());
            }
            if let Some(s) = &i.redeem_script {
                write_pair(&mut out, &[IN_REDEEM_SCRIPT], s);
            }
            if let Some(s) = &i.witness_script {
                write_pair(&mut out, &[IN_WITNESS_SCRIPT], s);
            }
            for (pk, ks) in &i.bip32_derivation {
                write_keyed(&mut out, IN_BIP32_DERIVATION, pk);
                write_key_source(&mut out, ks);
            }
            if let Some(s) = &i.final_script_sig {
                write_pair(&mut out, &[IN_FINAL_SCRIPTSIG], s);
            }
            if let Some(w) = &i.final_script_witness {
                let mut v = Vec::new();
                write_witness(&mut v, w);
                write_pair(&mut out, &[IN_FINAL_SCRIPTWITNESS], &v);
            }
            write_raw(&mut out, &i.unknown);
            out.push(0x00);
        }
        for o in &self.outputs {
            if let Some(s) = &o.redeem_script {
                write_pair(&mut out, &[OUT_REDEEM_SCRIPT], s);
            }
            if let Some(s) = &o.witness_script {
                write_pair(&mut out, &[OUT_WITNESS_SCRIPT], s);
            }
            for (pk, ks) in &o.bip32_derivation {
                write_keyed(&mut out, OUT_BIP32_DERIVATION, pk);
                write_key_source(&mut out, ks);
            }
            write_raw(&mut out, &o.unknown);
            out.push(0x00);
        }
        out
    }

    /// The base64 text form.
    pub fn to_base64(&self) -> String {
        crate::base64::encode(&self.serialize())
    }
}

fn write_pair(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    write_var_bytes(out, key);
    write_var_bytes(out, value);
}

fn write_keyed(out: &mut Vec<u8>, kind: u8, key_data: &[u8]) {
    write_compact_size(out, 1 + key_data.len() as u64);
    out.push(kind);
    out.extend_from_slice(key_data);
}

fn write_raw(out: &mut Vec<u8>, pairs: &[RawPair]) {
    for p in pairs {
        write_pair(out, &p.key, &p.value);
    }
}

fn set_once<T>(slot: &mut Option<T>, v: T) {
    // Duplicate keys were already rejected, so the slot is empty.
    debug_assert!(slot.is_none());
    *slot = Some(v);
}

fn parse_input(r: &mut Reader<'_>) -> Result<Input, PsbtError> {
    let mut input = Input::default();
    let mut seen = Seen::default();
    while let Some(p) = read_pair(r)? {
        seen.insert(p.key)?;
        match p.kind() {
            Some(IN_NON_WITNESS_UTXO) => {
                p.expect_empty_key("non-witness UTXO key has extra data")?;
                let tx = decode_exact(p.value, |r| Transaction::read(r, true))?;
                set_once(&mut input.non_witness_utxo, tx);
            }
            Some(IN_WITNESS_UTXO) => {
                p.expect_empty_key("witness UTXO key has extra data")?;
                set_once(&mut input.witness_utxo, TxOut::decode(p.value)?);
            }
            Some(IN_PARTIAL_SIG) => {
                parse_pubkey(p.key_data(), "partial signature public key")?;
                input.partial_sigs.push((p.key_data().to_vec(), p.value.to_vec()));
            }
            Some(IN_SIGHASH_TYPE) => {
                p.expect_empty_key("sighash type key has extra data")?;
                let v: [u8; 4] =
                    p.value.try_into().map_err(|_| PsbtError::InvalidValue("sighash type must be 4 bytes"))?;
                set_once(&mut input.sighash_type, u32::from_le_bytes(v));
            }
            Some(IN_REDEEM_SCRIPT) => {
                p.expect_empty_key("redeem script key has extra data")?;
                set_once(&mut input.redeem_script, p.value.to_vec());
            }
            Some(IN_WITNESS_SCRIPT) => {
                p.expect_empty_key("witness script key has extra data")?;
                set_once(&mut input.witness_script, p.value.to_vec());
            }
            Some(IN_BIP32_DERIVATION) => {
                parse_pubkey(p.key_data(), "BIP-32 derivation public key")?;
                input.bip32_derivation.push((p.key_data().to_vec(), parse_key_source(p.value)?));
            }
            Some(IN_FINAL_SCRIPTSIG) => {
                p.expect_empty_key("final scriptSig key has extra data")?;
                set_once(&mut input.final_script_sig, p.value.to_vec());
            }
            Some(IN_FINAL_SCRIPTWITNESS) => {
                p.expect_empty_key("final witness key has extra data")?;
                set_once(&mut input.final_script_witness, decode_exact(p.value, read_witness)?);
            }
            _ => input.unknown.push(p.raw()),
        }
    }
    check_unique_points(&input.bip32_derivation)?;
    Ok(input)
}

fn parse_output(r: &mut Reader<'_>) -> Result<Output, PsbtError> {
    let mut output = Output::default();
    let mut seen = Seen::default();
    while let Some(p) = read_pair(r)? {
        seen.insert(p.key)?;
        match p.kind() {
            Some(OUT_REDEEM_SCRIPT) => {
                p.expect_empty_key("output redeem script key has extra data")?;
                set_once(&mut output.redeem_script, p.value.to_vec());
            }
            Some(OUT_WITNESS_SCRIPT) => {
                p.expect_empty_key("output witness script key has extra data")?;
                set_once(&mut output.witness_script, p.value.to_vec());
            }
            Some(OUT_BIP32_DERIVATION) => {
                parse_pubkey(p.key_data(), "output BIP-32 derivation public key")?;
                output.bip32_derivation.push((p.key_data().to_vec(), parse_key_source(p.value)?));
            }
            _ => output.unknown.push(p.raw()),
        }
    }
    check_unique_points(&output.bip32_derivation)?;
    Ok(output)
}
