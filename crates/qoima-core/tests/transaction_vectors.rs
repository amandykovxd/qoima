//! Official test vectors for transactions: the BIP-143 signature hash
//! examples and the BIP-174 PSBT vectors.

mod common;
use common::*;

use qoima_core::psbt::Psbt;
use qoima_core::sighash;
use qoima_core::tx::Transaction;

/// BIP-143 examples: the signature hash for every input and hash type
/// shown, including OP_CODESEPARATOR and out-of-range SIGHASH_SINGLE.
#[test]
fn bip143_sighashes() {
    let v = json("bip143_sighash.json");
    let cases = v["cases"].as_array().unwrap();
    for c in cases {
        let tx = Transaction::decode(&h(c["tx"].as_str().unwrap())).unwrap();
        let got = sighash::segwit_v0(
            &tx,
            c["input_index"].as_u64().unwrap() as usize,
            &h(c["script_code"].as_str().unwrap()),
            c["amount"].as_u64().unwrap(),
            c["hash_type"].as_u64().unwrap() as u32,
        )
        .unwrap();
        assert_eq!(hex::encode(got), c["sighash"].as_str().unwrap(), "line {}", c["source_line"]);
    }
    tally("BIP-143 sighash", "BIP-143 examples (6 hash types)", cases.len());
}

/// BIP-143 "Native P2WPKH": our RFC 6979 signature over the published
/// sighash is exactly the published signature.
#[test]
fn bip143_p2wpkh_signature() {
    use qoima_crypto::secp256k1::{SecretKey, sign};
    let sk = SecretKey::from_bytes(
        &h("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9").try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex::encode(sk.public_key().serialize()),
        "025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357"
    );
    let digest: [u8; 32] = h("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670").try_into().unwrap();
    let sig = sign(&sk, &digest);
    assert_eq!(
        hex::encode(sig.to_der().as_ref()),
        "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee"
    );
    tally("ECDSA over BIP-143 sighash", "BIP-143 native P2WPKH signature", 1);
}

/// BIP-174 test vectors: every invalid PSBT is rejected; every valid one
/// parses and survives a serialize/parse round trip.
#[test]
fn bip174_vectors() {
    let v = json("bip174_vectors.json");
    let cases = v.as_array().unwrap();
    let (mut valid, mut invalid, mut identical) = (0, 0, 0);
    for c in cases {
        let bytes = h(c["hex"].as_str().unwrap());
        let desc = c["description"].as_str().unwrap();
        if c["valid"].as_bool().unwrap() {
            let p = Psbt::parse(&bytes).unwrap_or_else(|e| panic!("{desc}: {e}"));
            let out = p.serialize();
            assert_eq!(Psbt::parse(&out).unwrap(), p, "{desc}");
            assert_eq!(Psbt::from_base64(&p.to_base64()).unwrap(), p);
            identical += usize::from(out == bytes);
            valid += 1;
        } else {
            assert!(Psbt::parse(&bytes).is_err(), "{desc}");
            invalid += 1;
        }
    }
    eprintln!("BIP-174: {valid} valid, {invalid} invalid, {identical} re-serialized byte for byte");
    tally("PSBT parse", "BIP-174 test vectors (valid and invalid)", valid + invalid);
}
