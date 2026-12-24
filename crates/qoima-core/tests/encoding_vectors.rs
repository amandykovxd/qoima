//! Official test vectors for the encodings and keys: the BIP-39 wordlist
//! and vectors, BIP-32 vectors 1 to 5, and the Bech32/Bech32m string
//! vectors of BIP-173 and BIP-350.

mod common;
use common::*;

use qoima_core::bech32::{self, Variant};
use qoima_core::bip32::{DerivationPath, Xpriv, Xpub};
use qoima_core::bip39::{Bip39Error, Mnemonic};
use qoima_core::network::NetworkKind;
use qoima_core::wordlist::ENGLISH;

#[test]
fn wordlist_is_the_official_file() {
    let mut joined = ENGLISH.join("\n");
    joined.push('\n');
    assert_eq!(joined, read("english.txt"));
    tally("BIP-39 wordlist", "bips/bip-0039/english.txt, byte for byte", 2048);
}

/// Trezor's python-mnemonic `vectors.json`, passphrase "TREZOR".
#[test]
fn bip39_trezor_vectors() {
    let v = json("bip39_vectors.json");
    let cases = v["english"].as_array().unwrap();
    for c in cases {
        let entropy = h(c[0].as_str().unwrap());
        let phrase = c[1].as_str().unwrap();
        let m = Mnemonic::from_entropy(&entropy).unwrap();
        assert_eq!(m.phrase().as_str(), phrase);
        let parsed = Mnemonic::parse(phrase).unwrap();
        assert_eq!(parsed.entropy(), entropy.as_slice());
        let seed = parsed.to_seed("TREZOR").unwrap();
        assert_eq!(hex::encode(seed.0), c[2].as_str().unwrap());
        let master = Xpriv::new_master(NetworkKind::Main, &seed.0).unwrap();
        assert_eq!(master.to_base58_secret().as_str(), c[3].as_str().unwrap());
    }
    tally("BIP-39", "trezor/python-mnemonic vectors.json (passphrase TREZOR)", cases.len());
}

#[test]
fn bip39_rejects_bad_phrases() {
    let ok = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    assert!(Mnemonic::parse(ok).is_ok());
    assert!(Mnemonic::parse(&ok.to_uppercase()).is_ok());
    let bad_checksum =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert_eq!(Mnemonic::parse(bad_checksum).unwrap_err(), Bip39Error::BadChecksum);
    let unknown = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abouts";
    assert_eq!(Mnemonic::parse(unknown).unwrap_err(), Bip39Error::UnknownWord(11));
    assert_eq!(Mnemonic::parse("abandon about").unwrap_err(), Bip39Error::InvalidWordCount);
    assert_eq!(Mnemonic::from_entropy(&[0u8; 15]).unwrap_err(), Bip39Error::InvalidEntropyLength);
}

/// BIP-32 test vectors 1 to 4, derived both privately and, where the
/// last steps are normal, publicly.
#[test]
fn bip32_vectors_1_to_4() {
    let v = json("bip32_vectors.json");
    let mut n = 0;
    for vector in v["vectors"].as_array().unwrap() {
        let seed = h(vector["seed"].as_str().unwrap());
        let master = Xpriv::new_master(NetworkKind::Main, &seed).unwrap();
        for chain in vector["chains"].as_array().unwrap() {
            let path = DerivationPath::parse(chain["path"].as_str().unwrap()).unwrap();
            let k = master.derive_priv(path.as_slice()).unwrap();
            let prv = chain["prv"].as_str().unwrap();
            let public = chain["pub"].as_str().unwrap();
            assert_eq!(k.to_base58_secret().as_str(), prv, "{path}");
            assert_eq!(k.to_xpub().to_base58(), public, "{path}");
            assert_eq!(Xpub::from_base58(public).unwrap().to_base58(), public);
            assert_eq!(Xpriv::from_base58(prv).unwrap().to_base58_secret().as_str(), prv);
            // Public derivation of the trailing normal steps.
            let steps = path.as_slice();
            let split = steps.iter().rposition(|c| c.is_hardened()).map_or(0, |i| i + 1);
            if split < steps.len() {
                let parent = master.derive_priv(&steps[..split]).unwrap().to_xpub();
                assert_eq!(parent.derive_pub(&steps[split..]).unwrap().to_base58(), public, "{path} public");
            }
            n += 1;
        }
    }
    tally("BIP-32", "BIP-32 test vectors 1-4", n);
}

/// BIP-32 test vector 5: invalid extended keys.
#[test]
fn bip32_vector_5_invalid_keys() {
    let v = json("bip32_vectors.json");
    let cases = v["invalid"].as_array().unwrap();
    for c in cases {
        let key = c["key"].as_str().unwrap();
        assert!(Xpub::from_base58(key).is_err(), "{}", c["reason"]);
        assert!(Xpriv::from_base58(key).is_err(), "{}", c["reason"]);
    }
    tally("BIP-32", "BIP-32 test vector 5 (invalid keys)", cases.len());
}

fn bech32_strings(name: &str, want: Variant) -> usize {
    let v = json("bech32_vectors.json");
    let s = &v[name];
    let mut n = 0;
    for c in s["valid_str"].as_array().unwrap() {
        let text = c["s"].as_str().unwrap();
        let d = bech32::decode(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(d.variant, want, "{text}");
        assert_eq!(bech32::encode(&d.hrp, &d.data, d.variant), text.to_lowercase());
        n += 1;
    }
    for c in s["invalid_str"].as_array().unwrap() {
        let text = c["s"].as_str().unwrap();
        match bech32::decode(text) {
            Err(_) => {}
            Ok(d) => assert_ne!(d.variant, want, "{text} should fail as {want:?}: {}", c["reason"]),
        }
        n += 1;
    }
    n
}

#[test]
fn bip173_strings() {
    tally("Bech32", "BIP-173 test vectors (strings)", bech32_strings("bip173", Variant::Bech32));
}

#[test]
fn bip350_strings() {
    tally("Bech32m", "BIP-350 test vectors (strings)", bech32_strings("bip350", Variant::Bech32m));
}
