//! The SegWit version 0 signature hash (BIP-143 section
//! "Specification").
//!
//! All six standard hash types are implemented so the BIP-143 examples
//! can be checked; the wallet itself signs with `SIGHASH_ALL` only.

use crate::encode::write_var_bytes;
use crate::tx::Transaction;
use alloc::vec::Vec;
use qoima_crypto::sha256::sha256d;

/// `SIGHASH_ALL`.
pub const SIGHASH_ALL: u32 = 0x01;
/// `SIGHASH_NONE`.
pub const SIGHASH_NONE: u32 = 0x02;
/// `SIGHASH_SINGLE`.
pub const SIGHASH_SINGLE: u32 = 0x03;
/// `SIGHASH_ANYONECANPAY`.
pub const SIGHASH_ANYONECANPAY: u32 = 0x80;

/// Errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SighashError {
    /// The input index is not below the number of inputs.
    InputIndexOutOfRange,
}

/// BIP-143 digest for input `index` spending `amount` satoshi, with the
/// given script code (without its length prefix) and 32-bit hash type.
///
/// For `SIGHASH_SINGLE` with no output at `index`, `hashOutputs` is zero
/// as BIP-143 specifies (the legacy "1" quirk does not apply).
pub fn segwit_v0(
    tx: &Transaction,
    index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Result<[u8; 32], SighashError> {
    let input = tx.inputs.get(index).ok_or(SighashError::InputIndexOutOfRange)?;
    let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
    let base = hash_type & 0x1f;

    let hash_prevouts = if anyone_can_pay {
        [0u8; 32]
    } else {
        let mut v = Vec::with_capacity(36 * tx.inputs.len());
        for i in &tx.inputs {
            i.previous_output.write(&mut v);
        }
        sha256d(&v)
    };

    let hash_sequence = if anyone_can_pay || base == SIGHASH_SINGLE || base == SIGHASH_NONE {
        [0u8; 32]
    } else {
        let mut v = Vec::with_capacity(4 * tx.inputs.len());
        for i in &tx.inputs {
            v.extend_from_slice(&i.sequence.to_le_bytes());
        }
        sha256d(&v)
    };

    let hash_outputs = if base != SIGHASH_SINGLE && base != SIGHASH_NONE {
        let mut v = Vec::new();
        for o in &tx.outputs {
            o.write(&mut v);
        }
        sha256d(&v)
    } else if base == SIGHASH_SINGLE && index < tx.outputs.len() {
        sha256d(&tx.outputs[index].encode())
    } else {
        [0u8; 32]
    };

    let mut pre = Vec::with_capacity(160 + script_code.len());
    pre.extend_from_slice(&tx.version.to_le_bytes());
    pre.extend_from_slice(&hash_prevouts);
    pre.extend_from_slice(&hash_sequence);
    input.previous_output.write(&mut pre);
    write_var_bytes(&mut pre, script_code);
    pre.extend_from_slice(&amount.to_le_bytes());
    pre.extend_from_slice(&input.sequence.to_le_bytes());
    pre.extend_from_slice(&hash_outputs);
    pre.extend_from_slice(&tx.lock_time.to_le_bytes());
    pre.extend_from_slice(&hash_type.to_le_bytes());

    Ok(sha256d(&pre))
}
