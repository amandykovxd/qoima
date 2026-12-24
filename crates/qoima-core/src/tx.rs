//! Transactions and their serialization.
//!
//! * Legacy format: Bitcoin Core `src/primitives/transaction.h`
//!   (`SerializeTransaction`, `UnserializeTransaction`).
//! * SegWit format with marker, flag and witnesses: BIP-144 section
//!   "Specification".
//! * Transaction id: double SHA-256 of the format without witnesses
//!   (BIP-141 section "Transaction ID").
//! * Weight and virtual size: BIP-141 section "Transaction size
//!   calculations".
//!
//! Decoding follows Core's `UnserializeTransaction`, including its
//! rejection of a witness flag when every witness is empty. When the
//! witness format is allowed, an input count of zero is read as the
//! BIP-144 marker and the flag must be 1, as in rust-bitcoin; Core's
//! acceptance of a flag of 0 (an empty transaction) is not reproduced.

use crate::encode::{DecodeError, Reader, compact_size_len, write_compact_size, write_var_bytes};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use qoima_crypto::sha256::sha256d;

/// A transaction id in internal byte order (the order hashed). Displayed
/// reversed, as block explorers and Bitcoin Core show it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Txid(pub [u8; 32]);

impl Txid {
    /// Parses the usual reversed hex form.
    pub fn from_hex(s: &str) -> Option<Txid> {
        let mut b: [u8; 32] = crate::hex::decode(s)?.try_into().ok()?;
        b.reverse();
        Some(Txid(b))
    }

    /// The reversed hex form.
    pub fn to_hex(&self) -> String {
        let mut b = self.0;
        b.reverse();
        crate::hex::encode(&b)
    }
}

impl fmt::Display for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Txid({self})")
    }
}

/// A reference to an output of an earlier transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    /// The transaction.
    pub txid: Txid,
    /// The output index in it.
    pub vout: u32,
}

impl OutPoint {
    fn read(r: &mut Reader<'_>) -> Result<OutPoint, DecodeError> {
        Ok(OutPoint { txid: Txid(r.array()?), vout: r.u32()? })
    }

    /// Appends the 36-byte serialization.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.txid.0);
        out.extend_from_slice(&self.vout.to_le_bytes());
    }
}

/// A transaction input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    /// The output being spent.
    pub previous_output: OutPoint,
    /// The legacy unlocking script.
    pub script_sig: Vec<u8>,
    /// nSequence.
    pub sequence: u32,
    /// The witness stack (BIP-141). Empty for non-witness inputs.
    pub witness: Vec<Vec<u8>>,
}

/// A transaction output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOut {
    /// Amount in satoshi.
    pub value: u64,
    /// The locking script.
    pub script_pubkey: Vec<u8>,
}

impl TxOut {
    /// Reads an output: 8-byte amount and a length-prefixed script.
    pub fn read(r: &mut Reader<'_>) -> Result<TxOut, DecodeError> {
        Ok(TxOut { value: r.u64()?, script_pubkey: r.var_bytes()?.to_vec() })
    }

    /// Parses exactly one output.
    pub fn decode(bytes: &[u8]) -> Result<TxOut, DecodeError> {
        let mut r = Reader::new(bytes);
        let o = Self::read(&mut r)?;
        r.finish()?;
        Ok(o)
    }

    /// Appends the serialization.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        write_var_bytes(out, &self.script_pubkey);
    }

    /// The serialization.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9 + self.script_pubkey.len());
        self.write(&mut v);
        v
    }
}

/// A transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// nVersion.
    pub version: i32,
    /// Inputs.
    pub inputs: Vec<TxIn>,
    /// Outputs.
    pub outputs: Vec<TxOut>,
    /// nLockTime.
    pub lock_time: u32,
}

/// Smallest serialized input: 36-byte outpoint, empty script, sequence.
const MIN_TXIN_LEN: usize = 41;
/// Smallest serialized output: amount and empty script.
const MIN_TXOUT_LEN: usize = 9;

impl Transaction {
    /// Parses a whole transaction, with or without witnesses.
    pub fn decode(bytes: &[u8]) -> Result<Transaction, DecodeError> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r, true)?;
        r.finish()?;
        Ok(tx)
    }

    /// Parses a whole transaction in the format without witnesses (as
    /// BIP-174 requires for the unsigned transaction). An input count of
    /// zero is an empty input list here, not a SegWit marker.
    pub fn decode_no_witness(bytes: &[u8]) -> Result<Transaction, DecodeError> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r, false)?;
        r.finish()?;
        Ok(tx)
    }

    /// Reads a transaction from `r`.
    pub fn read(r: &mut Reader<'_>, allow_witness: bool) -> Result<Transaction, DecodeError> {
        let version = r.i32()?;
        let mut inputs = read_inputs(r)?;
        let mut flag = 0u8;
        if inputs.is_empty() && allow_witness {
            flag = r.u8()?;
            if flag != 1 {
                return Err(DecodeError::Invalid("unknown transaction serialization flag"));
            }
            inputs = read_inputs(r)?;
        }
        let n_out = r.count(MIN_TXOUT_LEN)?;
        let mut outputs = Vec::with_capacity(n_out);
        for _ in 0..n_out {
            outputs.push(TxOut::read(r)?);
        }
        if flag == 1 {
            for input in inputs.iter_mut() {
                input.witness = read_witness(r)?;
            }
            if inputs.iter().all(|i| i.witness.is_empty()) {
                return Err(DecodeError::Invalid("witness flag set but every witness is empty"));
            }
        }
        let lock_time = r.u32()?;
        Ok(Transaction { version, inputs, outputs, lock_time })
    }

    /// True if any input has a non-empty witness.
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(|i| !i.witness.is_empty())
    }

    fn write(&self, out: &mut Vec<u8>, with_witness: bool) {
        let segwit = with_witness && self.has_witness();
        out.extend_from_slice(&self.version.to_le_bytes());
        if segwit {
            out.extend_from_slice(&[0x00, 0x01]);
        }
        write_compact_size(out, self.inputs.len() as u64);
        for i in &self.inputs {
            i.previous_output.write(out);
            write_var_bytes(out, &i.script_sig);
            out.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(out, self.outputs.len() as u64);
        for o in &self.outputs {
            o.write(out);
        }
        if segwit {
            for i in &self.inputs {
                write_witness(out, &i.witness);
            }
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
    }

    /// The serialization, in SegWit format if any input has a witness.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.write(&mut v, true);
        v
    }

    /// The serialization without witnesses.
    pub fn encode_no_witness(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.write(&mut v, false);
        v
    }

    /// The transaction id.
    pub fn txid(&self) -> Txid {
        Txid(sha256d(&self.encode_no_witness()))
    }

    /// Weight: three times the size without witnesses plus the full size.
    pub fn weight(&self) -> u64 {
        let base = self.encode_no_witness().len() as u64;
        let total = self.encode().len() as u64;
        base * 3 + total
    }

    /// Virtual size: weight / 4, rounded up.
    pub fn vsize(&self) -> u64 {
        self.weight().div_ceil(4)
    }
}

fn read_inputs(r: &mut Reader<'_>) -> Result<Vec<TxIn>, DecodeError> {
    let n = r.count(MIN_TXIN_LEN)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let previous_output = OutPoint::read(r)?;
        let script_sig = r.var_bytes()?.to_vec();
        let sequence = r.u32()?;
        v.push(TxIn { previous_output, script_sig, sequence, witness: Vec::new() });
    }
    Ok(v)
}

/// Reads a witness stack: a count, then length-prefixed items.
pub fn read_witness(r: &mut Reader<'_>) -> Result<Vec<Vec<u8>>, DecodeError> {
    let n = r.count(1)?;
    let mut items = Vec::with_capacity(n);
    for _ in 0..n {
        items.push(r.var_bytes()?.to_vec());
    }
    Ok(items)
}

/// Appends a witness stack.
pub fn write_witness(out: &mut Vec<u8>, witness: &[Vec<u8>]) {
    write_compact_size(out, witness.len() as u64);
    for item in witness {
        write_var_bytes(out, item);
    }
}

/// The serialized size of a witness stack.
pub fn witness_len(witness: &[Vec<u8>]) -> usize {
    compact_size_len(witness.len() as u64)
        + witness.iter().map(|i| compact_size_len(i.len() as u64) + i.len()).sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bip143_p2wpkh_signed_round_trip() {
        // Signed transaction from BIP-143 "Native P2WPKH".
        let hex = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000";
        let bytes = crate::hex::decode(hex).unwrap();
        let tx = Transaction::decode(&bytes).unwrap();
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.inputs[1].witness.len(), 2);
        assert_eq!(tx.encode(), bytes);
        assert!(Transaction::decode_no_witness(&bytes).is_err());
    }

    #[test]
    fn superfluous_witness_flag() {
        // version, marker, flag, 1 input with empty witness, 0 outputs.
        let mut v = alloc::vec![1, 0, 0, 0, 0, 1, 1];
        v.extend_from_slice(&[0u8; 36]);
        v.extend_from_slice(&[0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Transaction::decode(&v), Err(DecodeError::Invalid("witness flag set but every witness is empty")));
    }
}
