//! PSBT review and signing: what is shown, what is refused, and that the
//! signatures verify independently (rust-bitcoin sighash, libsecp256k1,
//! miniscript's finalizer and interpreter).

mod common;
use common::tally;

use bitcoin::hashes::Hash;
use miniscript::psbt::PsbtExt;
use qoima_core::account::{Account, Chain, WatchOnly};
use qoima_core::bip32::{ChildNumber, KeySource};
use qoima_core::bip39::Mnemonic;
use qoima_core::network::Network;
use qoima_core::psbt::{Input, Output, Psbt};
use qoima_core::review::{self, Destination, Owner, Policy, Refusal, SignError, Warning};
use qoima_core::script;
use qoima_core::tx::{OutPoint, Transaction, TxIn, TxOut, Txid};

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn account(net: Network) -> Account {
    let seed = Mnemonic::parse(PHRASE).unwrap().to_seed("").unwrap();
    Account::from_seed(&seed.0, net, 0).unwrap()
}

fn stranger(net: Network) -> Account {
    let seed = Mnemonic::from_entropy(&[7u8; 16]).unwrap().to_seed("").unwrap();
    Account::from_seed(&seed.0, net, 0).unwrap()
}

fn origin(w: &WatchOnly, chain: Chain, index: u32) -> (Vec<u8>, KeySource) {
    (w.public_key(chain, index).unwrap().serialize().to_vec(), w.key_source(chain, index).unwrap())
}

/// A PSBT spending one coin per `(amount, chain, index)` of `w` to
/// `outputs`. Each coin comes from its own funding transaction, given in
/// full and as a witness UTXO, with our key origin.
fn build(w: &WatchOnly, coins: &[(u64, Chain, u32)], outputs: &[(u64, Vec<u8>)]) -> Psbt {
    let mut inputs = Vec::new();
    let mut txins = Vec::new();
    for (k, &(amount, chain, index)) in coins.iter().enumerate() {
        let prev = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: Txid([k as u8 + 1; 32]), vout: 0 },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![],
            }],
            outputs: vec![
                TxOut { value: 5_000, script_pubkey: script::p2wpkh(&[0xee; 20]) },
                TxOut { value: amount, script_pubkey: w.script_pubkey(chain, index).unwrap() },
            ],
            lock_time: 0,
        };
        txins.push(TxIn {
            previous_output: OutPoint { txid: prev.txid(), vout: 1 },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        });
        inputs.push(Input {
            witness_utxo: Some(prev.outputs[1].clone()),
            non_witness_utxo: Some(prev),
            bip32_derivation: vec![origin(w, chain, index)],
            ..Default::default()
        });
    }
    let unsigned_tx = Transaction {
        version: 2,
        inputs: txins,
        outputs: outputs.iter().map(|(v, s)| TxOut { value: *v, script_pubkey: s.clone() }).collect(),
        lock_time: 0,
    };
    Psbt { unsigned_tx, xpubs: vec![], unknown: vec![], inputs, outputs: vec![Output::default(); outputs.len()] }
}

fn external() -> Vec<u8> {
    script::p2wpkh(&[0x11; 20])
}

/// Two coins, one payment, one change output with our origin.
fn payment(w: &WatchOnly) -> Psbt {
    let mut p = build(
        w,
        &[(100_000, Chain::Receive, 0), (50_000, Chain::Receive, 3)],
        &[(120_000, external()), (29_000, w.script_pubkey(Chain::Change, 2).unwrap())],
    );
    p.outputs[1].bip32_derivation.push(origin(w, Chain::Change, 2));
    p
}

#[test]
fn shows_payment_change_and_fee() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let r = review::review(payment(w), w).unwrap();
    assert_eq!(r.network, Network::Regtest);
    assert_eq!(r.inputs.len(), 2);
    assert_eq!((r.inputs[1].chain, r.inputs[1].index), (Chain::Receive, 3));
    assert_eq!(r.outputs[0].owner, Owner::External);
    assert_eq!(
        r.outputs[0].destination,
        Destination::Address(qoima_core::address::from_script(&external(), Network::Regtest).unwrap())
    );
    assert_eq!(r.outputs[1].owner, Owner::Change(2));
    assert_eq!(
        (r.total_in, r.total_external, r.total_change, r.total_self, r.fee),
        (150_000, 120_000, 29_000, 0, 1_000)
    );
    // 154 bytes without witnesses, marker and flag, two 108-unit witnesses.
    assert_eq!(r.vsize, (154 * 4 + 2 + 2 * 108_u64).div_ceil(4));
    assert_eq!(r.fee_rate, 1_000_000 / r.vsize);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert!(r.rbf);
    assert_eq!(r.lock_time, None);
}

#[test]
fn signatures_verify_independently() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let psbt = payment(w);
    let signed = review::review(psbt.clone(), w).unwrap().approve().sign(&acct).unwrap();
    // Only partial signatures were added.
    let mut stripped = signed.clone();
    for i in &mut stripped.inputs {
        assert_eq!(i.partial_sigs.len(), 1);
        i.partial_sigs.clear();
    }
    assert_eq!(stripped, psbt);

    // rust-bitcoin parses it; its BIP-143 sighash and libsecp256k1 verify
    // each signature.
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut theirs = bitcoin::psbt::Psbt::deserialize(&signed.serialize()).unwrap();
    let tx = theirs.unsigned_tx.clone();
    let mut cache = bitcoin::sighash::SighashCache::new(&tx);
    for (n, input) in theirs.inputs.iter().enumerate() {
        let utxo = input.witness_utxo.as_ref().unwrap();
        let (pk, sig) = input.partial_sigs.iter().next().unwrap();
        assert_eq!(sig.sighash_type, bitcoin::EcdsaSighashType::All);
        let hash =
            cache.p2wpkh_signature_hash(n, &utxo.script_pubkey, utxo.value, bitcoin::EcdsaSighashType::All).unwrap();
        let msg = bitcoin::secp256k1::Message::from_digest(hash.to_byte_array());
        secp.verify_ecdsa(&msg, &sig.signature, &pk.inner).unwrap();
    }
    // miniscript finalizes it and its interpreter accepts every input.
    let secp = bitcoin::secp256k1::Secp256k1::new();
    theirs.finalize_mut(&secp).unwrap();
    let final_tx = theirs.extract_tx().unwrap();
    assert_eq!(final_tx.compute_txid().to_byte_array(), signed.unsigned_tx.txid().0);
}

#[test]
fn signing_is_deterministic() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let a = review::review(payment(w), w).unwrap().approve().sign(&acct).unwrap();
    let b = review::review(payment(w), w).unwrap().approve().sign(&acct).unwrap();
    assert_eq!(a, b);
}

/// A change output that claims our change path but pays someone else's
/// key is shown as an external payment, with a warning.
#[test]
fn foreign_change_is_shown_as_external() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let theirs = stranger(Network::Regtest);
    let foreign_script = theirs.watch_only().script_pubkey(Chain::Change, 2).unwrap();

    // Our origin and our key listed, but the script pays the stranger.
    let mut p = build(w, &[(100_000, Chain::Receive, 0)], &[(60_000, external()), (39_000, foreign_script.clone())]);
    p.outputs[1].bip32_derivation.push(origin(w, Chain::Change, 2));
    let r = review::review(p, w).unwrap();
    assert_eq!(r.outputs[1].owner, Owner::External);
    assert_eq!(r.warnings, vec![Warning::FalseOwnershipClaim { output: 1 }]);
    assert_eq!((r.total_external, r.total_change), (99_000, 0));

    // Our origin with the stranger's key.
    let mut p = build(w, &[(100_000, Chain::Receive, 0)], &[(60_000, external()), (39_000, foreign_script)]);
    let their_key = theirs.watch_only().public_key(Chain::Change, 2).unwrap().serialize().to_vec();
    p.outputs[1].bip32_derivation.push((their_key, w.key_source(Chain::Change, 2).unwrap()));
    let r = review::review(p, w).unwrap();
    assert_eq!(r.outputs[1].owner, Owner::External);
    assert_eq!(r.warnings, vec![Warning::FalseOwnershipClaim { output: 1 }]);
}

#[test]
fn change_without_origin_is_external() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let p = build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, w.script_pubkey(Chain::Change, 0).unwrap())]);
    let r = review::review(p, w).unwrap();
    assert_eq!(r.outputs[0].owner, Owner::External);
    assert!(r.warnings.is_empty());
}

#[test]
fn payment_to_own_receive_address() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let mut p = build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, w.script_pubkey(Chain::Receive, 5).unwrap())]);
    p.outputs[0].bip32_derivation.push(origin(w, Chain::Receive, 5));
    let r = review::review(p, w).unwrap();
    assert_eq!(r.outputs[0].owner, Owner::Receive(5));
    assert_eq!(r.total_self, 99_000);
}

#[test]
fn warnings() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();

    let mut p = build(
        w,
        &[(100_000, Chain::Receive, 0)],
        &[(50_000, external()), (39_000, w.script_pubkey(Chain::Change, 5000).unwrap())],
    );
    p.outputs[1].bip32_derivation.push(origin(w, Chain::Change, 5000));
    let r = review::review(p, w).unwrap();
    assert_eq!(r.warnings, vec![Warning::HighFee, Warning::HighChangeIndex { output: 1, index: 5000 }]);

    let p = build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, external()), (500, vec![0x6a, 0x02, 0xbe, 0xef])]);
    let r = review::review(p, w).unwrap();
    assert_eq!(r.outputs[1].destination, Destination::NullData(vec![0x02, 0xbe, 0xef]));
    assert_eq!(r.warnings, vec![Warning::BurnsCoins { output: 1 }]);

    let future = script::witness(2, &[0x22; 20]).unwrap();
    let p = build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, future)]);
    let r = review::review(p, w).unwrap();
    assert_eq!(r.warnings, vec![Warning::FutureWitnessVersion { output: 0 }]);

    // A stricter policy turns a normal fee into a warning.
    let strict = Policy { high_fee_rate: 1_000, ..Policy::default() };
    let r = review::review_with_policy(payment(w), w, &strict).unwrap();
    assert_eq!(r.warnings, vec![Warning::HighFee]);
}

/// Reviews `p`, expects a refusal, and counts the case.
fn refuse(p: Psbt, w: &WatchOnly, cases: &mut usize) -> Refusal {
    *cases += 1;
    review::review(p, w).unwrap_err()
}

#[test]
fn refusals() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let mut n = 0;
    let base = || build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, external())]);

    let mut p = base();
    p.inputs[0].non_witness_utxo = None;
    assert_eq!(refuse(p, w, &mut n), Refusal::MissingPreviousTx(0));

    let mut p = base();
    p.inputs[0].non_witness_utxo.as_mut().unwrap().lock_time = 1;
    assert_eq!(refuse(p, w, &mut n), Refusal::PreviousTxMismatch(0));

    let mut p = base();
    p.unsigned_tx.inputs[0].previous_output.vout = 7;
    assert_eq!(refuse(p, w, &mut n), Refusal::PreviousOutputMissing(0));

    let mut p = base();
    p.inputs[0].witness_utxo.as_mut().unwrap().value = 1;
    assert_eq!(refuse(p, w, &mut n), Refusal::WitnessUtxoMismatch(0));

    let mut p = base();
    p.inputs[0].bip32_derivation.clear();
    assert_eq!(refuse(p, w, &mut n), Refusal::NotOurs(0));

    // Our fingerprint and path, the stranger's key.
    let mut p = base();
    p.inputs[0].bip32_derivation[0].0 =
        stranger(Network::Regtest).watch_only().public_key(Chain::Receive, 0).unwrap().serialize().to_vec();
    assert_eq!(refuse(p, w, &mut n), Refusal::NotOurs(0));

    // Right key, but the origin names another index.
    let mut p = base();
    p.inputs[0].bip32_derivation[0].1 = w.key_source(Chain::Receive, 1).unwrap();
    assert_eq!(refuse(p, w, &mut n), Refusal::NotOurs(0));

    // Coin of the stranger with the stranger's origin.
    let p = build(stranger(Network::Regtest).watch_only(), &[(100_000, Chain::Receive, 0)], &[(99_000, external())]);
    assert_eq!(refuse(p, w, &mut n), Refusal::NotOurs(0));

    let mut p = base();
    p.inputs[0].sighash_type = Some(0x02);
    assert_eq!(refuse(p, w, &mut n), Refusal::UnsupportedSighash(0));

    let mut p = base();
    p.inputs[0].witness_script = Some(vec![0x51]);
    assert_eq!(refuse(p, w, &mut n), Refusal::UnexpectedScript(0));

    let mut p = base();
    p.inputs[0].final_script_witness = Some(vec![vec![1]]);
    assert_eq!(refuse(p, w, &mut n), Refusal::AlreadyFinalized(0));

    // Spending a Taproot output.
    let mut p = base();
    let prev = p.inputs[0].non_witness_utxo.as_mut().unwrap();
    prev.outputs[1].script_pubkey = script::witness(1, &[0x33; 32]).unwrap();
    let txid = prev.txid();
    p.inputs[0].witness_utxo = Some(prev.outputs[1].clone());
    p.unsigned_tx.inputs[0].previous_output.txid = txid;
    assert_eq!(refuse(p, w, &mut n), Refusal::UnsupportedInputScript(0));

    let mut p = base();
    p.unsigned_tx.outputs[0].script_pubkey = vec![0x51, 0x52];
    assert_eq!(refuse(p, w, &mut n), Refusal::UnsupportedOutput(0));

    let mut p = base();
    p.unsigned_tx.outputs[0].value = 100_001;
    assert_eq!(refuse(p, w, &mut n), Refusal::NegativeFee);

    let mut p = base();
    p.unsigned_tx.outputs[0].value = 21_000_000 * 100_000_000 + 1;
    assert_eq!(refuse(p, w, &mut n), Refusal::AmountOutOfRange);

    let mut p = base();
    let dup = p.unsigned_tx.inputs[0].clone();
    p.unsigned_tx.inputs.push(dup);
    p.inputs.push(p.inputs[0].clone());
    assert_eq!(refuse(p, w, &mut n), Refusal::DuplicateInput);

    let mut p = base();
    p.unsigned_tx.outputs.clear();
    p.outputs.clear();
    assert_eq!(refuse(p, w, &mut n), Refusal::NoOutputs);
    tally("PSBT review", "refusals", n);
}

#[test]
fn mixed_networks_are_refused() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let mut n = 0;
    let main = account(Network::Bitcoin);
    let base = || build(w, &[(100_000, Chain::Receive, 0)], &[(99_000, external())]);

    // An extra origin with our fingerprint on the mainnet coin type.
    let mut p = base();
    p.inputs[0].bip32_derivation.push(origin(main.watch_only(), Chain::Receive, 0));
    assert_eq!(refuse(p, w, &mut n), Refusal::MixedNetworks);

    let mut p = base();
    p.outputs[0].bip32_derivation.push(origin(main.watch_only(), Chain::Change, 0));
    assert_eq!(refuse(p, w, &mut n), Refusal::MixedNetworks);

    // A mainnet global xpub.
    let mut p = base();
    let mut ks = main.watch_only().key_source(Chain::Receive, 0).unwrap();
    ks.path.0.truncate(3);
    p.xpubs.push((main.watch_only().xpub().clone(), ks));
    assert_eq!(refuse(p, w, &mut n), Refusal::MixedNetworks);

    // Our own testnet xpub as global xpub is fine.
    let mut p = base();
    let mut ks = w.key_source(Chain::Receive, 0).unwrap();
    ks.path.0.truncate(3);
    p.xpubs.push((w.xpub().clone(), ks));
    assert!(review::review(p, w).is_ok());

    // A path with hardened change level is not ours.
    let mut p = base();
    p.inputs[0].bip32_derivation[0].1.path.0[3] = ChildNumber::hardened(0).unwrap();
    assert_eq!(refuse(p, w, &mut n), Refusal::NotOurs(0));
    tally("PSBT review", "mixed_networks_are_refused", n);
}

#[test]
fn only_the_reviewed_account_can_sign() {
    let acct = account(Network::Regtest);
    let w = acct.watch_only();
    let r = review::review(payment(w), w).unwrap();
    assert_eq!(r.approve().sign(&stranger(Network::Regtest)).unwrap_err(), SignError::WrongAccount);
    let r = review::review(payment(w), w).unwrap();
    assert_eq!(r.approve().sign(&account(Network::Testnet)).unwrap_err(), SignError::WrongAccount);
}

#[test]
fn debug_output_has_no_secrets() {
    let acct = account(Network::Regtest);
    let text = format!("{acct:?}");
    assert!(text.contains("Xpriv(..)"), "{text}");
    let secret = hex::encode(acct.xpriv().secret_key().to_bytes());
    assert!(!text.contains(&secret));
    assert!(!text.contains(&hex::encode(acct.xpriv().chain_code())));
}
