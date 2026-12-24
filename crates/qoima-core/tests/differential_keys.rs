//! Differential property tests for encodings and keys: base58, BIP-39
//! and BIP-32 against rust-bitcoin 0.32 and the bip39 crate.
//!
//! `QOIMA_DIFF_SCALE` multiplies the case counts.

use proptest::prelude::*;
use qoima_core::bip32::{ChildNumber, Xpriv, Xpub};
use qoima_core::network::NetworkKind;
use qoima_core::{base58, bip39};

fn cfg(cases: u32) -> ProptestConfig {
    let scale: u32 = std::env::var("QOIMA_DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    ProptestConfig { cases: cases * scale, failure_persistence: None, ..ProptestConfig::default() }
}

proptest! {
    #![proptest_config(cfg(512))]

    #[test]
    fn base58_matches(data in proptest::collection::vec(any::<u8>(), 0..80)) {
        let ours = base58::encode(&data);
        prop_assert_eq!(&ours, &bitcoin::base58::encode(&data));
        prop_assert_eq!(base58::decode(&ours).unwrap(), data.clone());
        prop_assert_eq!(base58::encode_check(&data), bitcoin::base58::encode_check(&data));
    }

    #[test]
    fn base58_decode_agrees(s in "[1-9A-HJ-NP-Za-km-z0OIl]{0,40}") {
        prop_assert_eq!(base58::decode(&s).ok(), bitcoin::base58::decode(&s).ok());
        prop_assert_eq!(base58::decode_check(&s).ok(), bitcoin::base58::decode_check(&s).ok());
    }

}

proptest! {
    #![proptest_config(cfg(32))]

    #[test]
    fn bip39_matches(len in 0usize..5, entropy in any::<[u8; 32]>(), pass in "[ -~]{0,20}") {
        let e = &entropy[..16 + 4 * len];
        let ours = bip39::Mnemonic::from_entropy(e).unwrap();
        let theirs = ::bip39::Mnemonic::from_entropy(e).unwrap();
        let phrase = ours.phrase();
        prop_assert_eq!(phrase.as_str(), theirs.to_string());
        prop_assert_eq!(ours.to_seed(&pass).unwrap().0, theirs.to_seed(&pass));
    }
}

proptest! {
    #![proptest_config(cfg(256))]

    /// Phrases with one word replaced: same accept/reject decision.
    #[test]
    fn bip39_parse_agrees(entropy in any::<[u8; 16]>(), pos in 0usize..12, word in 0usize..2048) {
        let m = bip39::Mnemonic::from_entropy(&entropy).unwrap();
        let mut words: Vec<&str> = m.phrase().as_str().split(' ').map(|w| qoima_core::wordlist::ENGLISH[qoima_core::bip39::word_index(w).unwrap() as usize]).collect();
        words[pos] = qoima_core::wordlist::ENGLISH[word];
        let s = words.join(" ");
        let ours = bip39::Mnemonic::parse(&s).ok().map(|m| m.entropy().to_vec());
        let theirs = ::bip39::Mnemonic::parse_in(::bip39::Language::English, &s).ok().map(|m| m.to_entropy());
        prop_assert_eq!(ours, theirs);
    }

    #[test]
    fn bip32_matches(seed in proptest::collection::vec(any::<u8>(), 16..=64),
                     path in proptest::collection::vec(any::<u32>(), 0..6), test in any::<bool>()) {
        let kind = if test { NetworkKind::Test } else { NetworkKind::Main };
        let btc_kind = if test { bitcoin::NetworkKind::Test } else { bitcoin::NetworkKind::Main };
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let steps: Vec<ChildNumber> = path.iter().map(|&r| ChildNumber::from_raw(r)).collect();
        let btc_path: bitcoin::bip32::DerivationPath = path.iter().map(|&r| bitcoin::bip32::ChildNumber::from(r)).collect();
        let ours = Xpriv::new_master(kind, &seed).unwrap().derive_priv(&steps).unwrap();
        let theirs = bitcoin::bip32::Xpriv::new_master(btc_kind, &seed).unwrap().derive_priv(&secp, &btc_path).unwrap();
        let prv = ours.to_base58_secret();
        prop_assert_eq!(prv.as_str(), theirs.to_string());
        let theirs_pub = bitcoin::bip32::Xpub::from_priv(&secp, &theirs);
        prop_assert_eq!(ours.to_xpub().to_base58(), theirs_pub.to_string());
        // Public derivation of two more normal steps.
        let a = ChildNumber::normal(path.first().copied().unwrap_or(0) >> 1).unwrap();
        let ours_child = ours.to_xpub().derive_pub(&[a, a]).unwrap();
        let theirs_child = theirs_pub.derive_pub(&secp, &[bitcoin::bip32::ChildNumber::from(a.raw()); 2]).unwrap();
        prop_assert_eq!(ours_child.to_base58(), theirs_child.to_string());
    }

    /// Serialized extended public keys with one byte changed: we accept
    /// only what rust-bitcoin accepts, and decode it the same way.
    #[test]
    fn xpub_decode_agrees(seed in any::<[u8; 32]>(), pos in 0usize..78, byte in any::<u8>()) {
        let xpub = Xpriv::new_master(NetworkKind::Main, &seed).unwrap().ckd_priv(ChildNumber::from_raw(1)).unwrap().to_xpub();
        let mut raw = xpub.encode();
        raw[pos] = byte;
        let s = base58::encode_check(&raw);
        if let Ok(ours) = Xpub::from_base58(&s) {
            let theirs = s.parse::<bitcoin::bip32::Xpub>().expect("rust-bitcoin rejects what we accept");
            prop_assert_eq!(ours.to_base58(), theirs.to_string());
        }
    }
}
