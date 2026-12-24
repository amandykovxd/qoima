//! PSBT parsing against rust-bitcoin. Whatever we accept re-serializes to
//! a PSBT we parse back identically. Whatever rust-bitcoin accepts, we
//! accept too and write out a PSBT that rust-bitcoin reads back as the
//! same thing, except for the rules where we are deliberately stricter
//! (`stricter` below). Inputs we accept and rust-bitcoin rejects are fine:
//! we keep fields we do not interpret as raw pairs.
//!
//! That well-formed PSBTs are accepted is checked by the property test
//! `psbt_round_trip_matches` in `crates/qoima-core/tests`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_core::encode::DecodeError;
use qoima_core::psbt::{Psbt, PsbtError};

/// Rejections rust-bitcoin 0.32 does not make.
fn stricter(e: &PsbtError) -> bool {
    matches!(
        e,
        // rust-bitcoin ignores bytes after the last output map.
        PsbtError::Decode(DecodeError::TrailingData)
        // libsecp256k1 also parses the hybrid encodings 0x06/0x07; we take
        // only 33-byte compressed and 65-byte 0x04 keys.
        | PsbtError::InvalidKey("public key")
        // A global xpub at depth 0 must have a zero parent fingerprint and
        // child number (BIP-32 serialization rules).
        | PsbtError::InvalidKey("global xpub")
    )
}

fuzz_target!(|data: &[u8]| {
    let ours = Psbt::parse(data);
    if let Ok(p) = &ours {
        let bytes = p.serialize();
        assert_eq!(Psbt::parse(&bytes).as_ref(), Ok(p), "our round trip");
    }
    if let Ok(theirs) = bitcoin::psbt::Psbt::deserialize(data) {
        let ours = match ours {
            Ok(p) => p,
            Err(e) if stricter(&e) => return,
            Err(e) => panic!("we reject a PSBT rust-bitcoin accepts: {e:?}"),
        };
        let again = bitcoin::psbt::Psbt::deserialize(&ours.serialize()).expect("rust-bitcoin reads our output");
        assert_eq!(again, theirs);
    }
});
