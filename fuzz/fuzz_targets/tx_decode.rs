//! Transaction decoding against rust-bitcoin: we never accept what it
//! rejects, accepted transactions re-encode to the input, and txid and
//! weight agree.

#![no_main]

use bitcoin::hashes::Hash;
use libfuzzer_sys::fuzz_target;
use qoima_core::tx::Transaction;

fuzz_target!(|data: &[u8]| {
    let Ok(ours) = Transaction::decode(data) else { return };
    let theirs: bitcoin::Transaction =
        bitcoin::consensus::encode::deserialize(data).expect("we accept a transaction rust-bitcoin rejects");
    assert_eq!(ours.encode(), data);
    assert_eq!(ours.txid().0, theirs.compute_txid().to_byte_array());
    assert_eq!(ours.weight(), theirs.weight().to_wu());
});
