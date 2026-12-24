//! Differential property tests for transactions, the BIP-143 signature
//! hash and PSBTs against rust-bitcoin 0.32.
//!
//! `QOIMA_DIFF_SCALE` multiplies the case counts.

use bitcoin::hashes::Hash;
use proptest::prelude::*;
use qoima_core::psbt::Psbt;
use qoima_core::sighash;
use qoima_core::tx::{OutPoint, Transaction, TxIn, TxOut, Txid};

fn cfg(cases: u32) -> ProptestConfig {
    let scale: u32 = std::env::var("QOIMA_DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    ProptestConfig { cases: cases * scale, failure_persistence: None, ..ProptestConfig::default() }
}

fn to_btc_tx(tx: &Transaction) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version(tx.version),
        lock_time: bitcoin::absolute::LockTime::from_consensus(tx.lock_time),
        input: tx
            .inputs
            .iter()
            .map(|i| bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array(i.previous_output.txid.0),
                    vout: i.previous_output.vout,
                },
                script_sig: bitcoin::ScriptBuf::from_bytes(i.script_sig.clone()),
                sequence: bitcoin::Sequence(i.sequence),
                witness: bitcoin::Witness::from_slice(&i.witness),
            })
            .collect(),
        output: tx
            .outputs
            .iter()
            .map(|o| bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(o.value),
                script_pubkey: bitcoin::ScriptBuf::from_bytes(o.script_pubkey.clone()),
            })
            .collect(),
    }
}

fn arb_script() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..60),
        any::<[u8; 20]>().prop_map(|h| qoima_core::script::p2pkh(&h)),
        any::<[u8; 20]>().prop_map(|h| qoima_core::script::p2sh(&h)),
        (0u8..=16, proptest::collection::vec(any::<u8>(), 0..45)).prop_map(|(v, p)| {
            let mut s = vec![if v == 0 { 0 } else { 0x50 + v }, p.len() as u8];
            s.extend(p);
            s
        }),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(|d| {
            let mut s = vec![0x6a];
            s.extend(d);
            s
        }),
    ]
}

fn arb_tx(max_in: usize, witness: bool) -> impl Strategy<Value = Transaction> {
    let input = (
        any::<[u8; 32]>(),
        any::<u32>(),
        proptest::collection::vec(any::<u8>(), 0..8),
        any::<u32>(),
        proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..80), 0..4),
    )
        .prop_map(move |(txid, vout, script_sig, sequence, wit)| TxIn {
            previous_output: OutPoint { txid: Txid(txid), vout },
            script_sig,
            sequence,
            witness: if witness { wit } else { Vec::new() },
        });
    let output = (any::<u64>(), arb_script()).prop_map(|(value, script_pubkey)| TxOut { value, script_pubkey });
    (any::<i32>(), proptest::collection::vec(input, 1..=max_in), proptest::collection::vec(output, 0..4), any::<u32>())
        .prop_map(|(version, inputs, outputs, lock_time)| Transaction { version, inputs, outputs, lock_time })
}

proptest! {
    #![proptest_config(cfg(512))]

    #[test]
    fn transaction_encoding_matches(tx in arb_tx(4, true)) {
        let btx = to_btc_tx(&tx);
        let bytes = tx.encode();
        prop_assert_eq!(&bytes, &bitcoin::consensus::encode::serialize(&btx));
        prop_assert_eq!(tx.txid().0, btx.compute_txid().to_byte_array());
        prop_assert_eq!(tx.weight(), btx.weight().to_wu());
        prop_assert_eq!(Transaction::decode(&bytes).unwrap(), tx);
    }

    /// Arbitrary bytes and corrupted transactions: whenever both decoders
    /// accept, they agree, and we never accept what rust-bitcoin rejects.
    #[test]
    fn transaction_decoding_agrees(tx in arb_tx(3, true), pos in any::<usize>(), byte in any::<u8>(), cut in any::<bool>()) {
        let mut bytes = tx.encode();
        let i = pos % bytes.len();
        if cut { bytes.truncate(i) } else { bytes[i] = byte }
        let theirs: Result<bitcoin::Transaction, _> = bitcoin::consensus::encode::deserialize(&bytes);
        if let Ok(ours) = Transaction::decode(&bytes) {
            let theirs = theirs.expect("rust-bitcoin rejects what we accept");
            prop_assert_eq!(bitcoin::consensus::encode::serialize(&to_btc_tx(&ours)), bitcoin::consensus::encode::serialize(&theirs));
        }
    }

    #[test]
    fn segwit_v0_sighash_matches(tx in arb_tx(4, false), idx in any::<usize>(), code in arb_script(),
                                 amount in any::<u64>(), ty in 0usize..6) {
        let hash_type = [0x01u32, 0x02, 0x03, 0x81, 0x82, 0x83][ty];
        let idx = idx % tx.inputs.len();
        let ours = sighash::segwit_v0(&tx, idx, &code, amount, hash_type).unwrap();
        let btx = to_btc_tx(&tx);
        let mut cache = bitcoin::sighash::SighashCache::new(&btx);
        let theirs = cache
            .p2wsh_signature_hash(idx, &bitcoin::ScriptBuf::from_bytes(code), bitcoin::Amount::from_sat(amount),
                                  bitcoin::EcdsaSighashType::from_consensus(hash_type))
            .unwrap();
        prop_assert_eq!(ours, theirs.to_byte_array());
    }
}

fn arb_keysource() -> impl Strategy<Value = (Vec<u8>, bitcoin::bip32::KeySource)> {
    (1u64..u64::MAX, any::<[u8; 4]>(), proptest::collection::vec(any::<u32>(), 0..6)).prop_map(|(k, fp, path)| {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&k.to_be_bytes());
        let sk = bitcoin::secp256k1::SecretKey::from_slice(&b).unwrap();
        let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &sk);
        let path: bitcoin::bip32::DerivationPath = path.into_iter().map(bitcoin::bip32::ChildNumber::from).collect();
        (pk.serialize().to_vec(), (bitcoin::bip32::Fingerprint::from(fp), path))
    })
}

fn arb_psbt() -> impl Strategy<Value = bitcoin::psbt::Psbt> {
    (
        arb_tx(3, false),
        proptest::collection::vec(
            (
                proptest::option::of(arb_tx(2, true)),
                proptest::option::of((any::<u64>(), arb_script())),
                proptest::option::of(any::<u32>()),
                proptest::option::of(arb_script()),
                proptest::collection::vec(arb_keysource(), 0..3),
                proptest::collection::vec(
                    (
                        0x20u8..0xfc,
                        proptest::collection::vec(any::<u8>(), 0..10),
                        proptest::collection::vec(any::<u8>(), 0..10),
                    ),
                    0..2,
                ),
            ),
            3,
        ),
        proptest::collection::vec(proptest::collection::vec(arb_keysource(), 0..3), 4),
    )
        .prop_map(|(mut tx, ins, outs)| {
            for i in tx.inputs.iter_mut() {
                i.script_sig.clear();
            }
            let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(to_btc_tx(&tx)).unwrap();
            for (pin, (nwu, wu, sh, ws, derivs, unknown)) in psbt.inputs.iter_mut().zip(ins) {
                pin.non_witness_utxo = nwu.map(|t| to_btc_tx(&t));
                pin.witness_utxo = wu.map(|(v, s)| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(v),
                    script_pubkey: bitcoin::ScriptBuf::from_bytes(s),
                });
                pin.sighash_type = sh.map(bitcoin::psbt::PsbtSighashType::from_u32);
                pin.witness_script = ws.map(bitcoin::ScriptBuf::from_bytes);
                for (pk, ks) in derivs {
                    pin.bip32_derivation.insert(bitcoin::secp256k1::PublicKey::from_slice(&pk).unwrap(), ks);
                }
                for (t, k, v) in unknown {
                    pin.unknown.insert(bitcoin::psbt::raw::Key { type_value: t, key: k }, v);
                }
            }
            for (pout, derivs) in psbt.outputs.iter_mut().zip(outs) {
                for (pk, ks) in derivs {
                    pout.bip32_derivation.insert(bitcoin::secp256k1::PublicKey::from_slice(&pk).unwrap(), ks);
                }
            }
            psbt
        })
}

proptest! {
    #![proptest_config(cfg(256))]

    /// rust-bitcoin writes a PSBT, we parse and re-serialize it, and
    /// rust-bitcoin reads back the same PSBT.
    #[test]
    fn psbt_round_trip_matches(p in arb_psbt()) {
        let bytes = p.serialize();
        let ours = Psbt::parse(&bytes).unwrap();
        let again = bitcoin::psbt::Psbt::deserialize(&ours.serialize()).unwrap();
        prop_assert_eq!(again, p);
    }

    /// Corrupted PSBTs: whatever rust-bitcoin accepts, we accept and
    /// re-serialize to the same PSBT. (We may reject more; see psbt.rs.)
    #[test]
    fn psbt_parse_agrees(p in arb_psbt(), pos in any::<usize>(), byte in any::<u8>(), cut in any::<bool>()) {
        let mut bytes = p.serialize();
        let i = pos % bytes.len();
        if cut { bytes.truncate(i) } else { bytes[i] = byte }
        let ours = Psbt::parse(&bytes);
        if let Ok(theirs) = bitcoin::psbt::Psbt::deserialize(&bytes) {
            let ours = ours.unwrap_or_else(|e| panic!("we reject what rust-bitcoin accepts: {e}"));
            let again = bitcoin::psbt::Psbt::deserialize(&ours.serialize()).unwrap();
            prop_assert_eq!(again, theirs);
        }
    }
}
