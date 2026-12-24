//! Official test vectors for addresses and accounts: the SegWit address
//! vectors of BIP-173 and BIP-350, BIP-84 and the BIP-380 checksums.

mod common;
use common::*;

use qoima_core::account::{Account, Chain};
use qoima_core::bech32::{self, Variant};
use qoima_core::bip32::Xpriv;
use qoima_core::bip39::Mnemonic;
use qoima_core::network::{Network, NetworkKind};
use qoima_core::{address, descriptor, script};

/// BIP-84 section "Test vectors".
#[test]
fn bip84_vectors() {
    let m = Mnemonic::parse(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    let seed = m.to_seed("").unwrap();
    let master = Xpriv::new_master(NetworkKind::Main, &seed.0).unwrap();
    let kind = NetworkKind::Main;
    assert_eq!(
        master.to_base58_secret_with_version(kind.bip84_prv_version()).as_str(),
        "zprvAWgYBBk7JR8Gjrh4UJQ2uJdG1r3WNRRfURiABBE3RvMXYSrRJL62XuezvGdPvG6GFBZduosCc1YP5wixPox7zhZLfiUm8aunE96BBa4Kei5"
    );
    let acct = Account::from_seed(&seed.0, Network::Bitcoin, 0).unwrap();
    assert_eq!(
        acct.xpriv().to_base58_secret_with_version(kind.bip84_prv_version()).as_str(),
        "zprvAdG4iTXWBoARxkkzNpNh8r6Qag3irQB8PzEMkAFeTRXxHpbF9z4QgEvBRmfvqWvGp42t42nvgGpNgYSJA9iefm1yYNZKEm7z6qUWCroSQnE"
    );
    let w = acct.watch_only();
    assert_eq!(
        w.slip132(),
        "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
    );
    let cases = [
        (
            Chain::Receive,
            0,
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        ),
        (
            Chain::Receive,
            1,
            "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
            "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
        ),
        (
            Chain::Change,
            0,
            "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
            "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el",
        ),
    ];
    for (chain, i, pubkey, addr) in cases {
        assert_eq!(hex::encode(w.public_key(chain, i).unwrap().serialize()), pubkey);
        assert_eq!(w.address(chain, i).unwrap(), addr);
        assert_eq!(address::to_script(addr, Network::Bitcoin).unwrap(), w.script_pubkey(chain, i).unwrap());
    }
    // m/84'/0'/0'/0/0 private key, compared with its WIF in the BIP.
    let sk = acct.secret_key(Chain::Receive, 0).unwrap();
    let mut wif = vec![0x80];
    wif.extend_from_slice(&sk.to_bytes());
    wif.push(0x01);
    assert_eq!(qoima_core::base58::encode_check(&wif), "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d");
    tally("BIP-84", "BIP-84 test vectors (keys, WIF, addresses)", 3 + 2 * cases.len() + 1);
}

fn segwit_addresses(name: &str, want: Variant) -> usize {
    let v = json("bech32_vectors.json");
    let s = &v[name];
    let mut n = 0;
    for c in s["valid_addr"].as_array().unwrap() {
        let text = c["s"].as_str().unwrap();
        let hrp = &text[..text.rfind('1').unwrap()].to_lowercase();
        if want == Variant::Bech32 && !c["spk"].as_str().unwrap().starts_with("00") {
            // BIP-350 replaced Bech32 with Bech32m for witness versions 1+,
            // so these BIP-173 addresses are now invalid.
            assert_eq!(bech32::decode_segwit(hrp, text), Err(bech32::Bech32Error::WrongVariant), "{text}");
            n += 1;
            continue;
        }
        let (version, program) = bech32::decode_segwit(hrp, text).unwrap_or_else(|e| panic!("{text}: {e}"));
        let spk = script::witness(version, &program).unwrap();
        assert_eq!(hex::encode(&spk), c["spk"].as_str().unwrap(), "{text}");
        assert_eq!(bech32::encode_segwit(hrp, version, &program).unwrap(), text.to_lowercase());
        let network = if hrp == "bc" { Network::Bitcoin } else { Network::Testnet };
        assert_eq!(address::to_script(text, network).unwrap(), spk);
        assert_eq!(address::from_script(&spk, network).unwrap(), text.to_lowercase());
        n += 1;
    }
    for c in s["invalid_addr"].as_array().unwrap() {
        let text = c["s"].as_str().unwrap();
        for hrp in ["bc", "tb", "bcrt"] {
            assert!(bech32::decode_segwit(hrp, text).is_err(), "{text}: {}", c["reason"]);
        }
        for net in Network::ALL {
            assert!(address::to_script(text, net).is_err(), "{text}");
        }
        n += 1;
    }
    n
}

#[test]
fn bip173_addresses() {
    tally("SegWit addresses", "BIP-173 test vectors (addresses)", segwit_addresses("bip173", Variant::Bech32));
}

#[test]
fn bip350_addresses() {
    tally("SegWit addresses", "BIP-350 test vectors (addresses)", segwit_addresses("bip350", Variant::Bech32m));
}

/// BIP-380 section "Test Vectors", checksum part.
#[test]
fn bip380_checksums() {
    assert!(descriptor::verify("raw(deadbeef)#89f8spxm"));
    assert_eq!(descriptor::checksum("raw(deadbeef)").unwrap(), "89f8spxm");
    let invalid = [
        "raw(deadbeef)",
        "raw(deadbeef)#",
        "raw(deadbeef)#89f8spxmx",
        "raw(deadbeef)#89f8spx",
        "raw(deedbeef)#89f8spxm",
        "raw(deedbeef)##9f8spxm",
        "raw(Ü)#00000000",
    ];
    for d in invalid {
        assert!(!descriptor::verify(d), "{d}");
    }
    tally("Descriptor checksum", "BIP-380 test vectors", 1 + invalid.len());
}
