//! Property tests of the transport code on its own: round trips, and
//! damage that must be caught.

use proptest::prelude::*;
use qoima_core::Network;
use qoima_core::account::Account as Bip84;
use qoima_transport::bytewords::{self, Style};
use qoima_transport::cbor::Value;
use qoima_transport::fountain::{self, Decoder, Encoder, Part};
use qoima_transport::registry::{self, Account, Output};
use qoima_transport::ur;

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(Value::Uint),
        any::<u64>().prop_map(Value::Nint),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(Value::Bytes),
        ".{0,20}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
    ];
    leaf.prop_recursive(6, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..8).prop_map(Value::Array),
            proptest::collection::vec((inner.clone(), inner.clone()), 0..6).prop_map(Value::Map),
            (any::<u64>(), inner).prop_map(|(t, v)| Value::Tag(t, Box::new(v))),
        ]
    })
}

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig { cases, ..ProptestConfig::default() }
}

proptest! {
    #![proptest_config(cfg(256))]

    #[test]
    fn cbor_round_trip(v in value()) {
        let enc = v.encode();
        prop_assert_eq!(Value::decode(&enc).unwrap(), v);
    }

    #[test]
    fn cbor_accepts_only_its_own_encoding(data in proptest::collection::vec(any::<u8>(), 0..64)) {
        // Whatever decodes must encode back to the same bytes: one
        // encoding per value, so no two byte strings mean the same thing.
        if let Ok(v) = Value::decode(&data) {
            prop_assert_eq!(v.encode(), data);
        }
    }

    #[test]
    fn bytewords_round_trip(data in proptest::collection::vec(any::<u8>(), 0..200)) {
        for style in [Style::Standard, Style::Uri, Style::Minimal] {
            prop_assert_eq!(bytewords::decode(&bytewords::encode(&data, style), style).unwrap(), data.clone());
        }
    }

    #[test]
    fn bytewords_catch_a_changed_letter(data in proptest::collection::vec(any::<u8>(), 1..100),
                                        pos in any::<prop::sample::Index>(), letter in b'a'..=b'z') {
        let mut text = bytewords::encode(&data, Style::Minimal).into_bytes();
        let i = pos.index(text.len());
        prop_assume!(text[i] != letter);
        text[i] = letter;
        // Either the pair is not a word, or the CRC catches the changed byte.
        prop_assert!(bytewords::decode(core::str::from_utf8(&text).unwrap(), Style::Minimal).is_err());
    }

    #[test]
    fn fountain_recovers_from_lost_and_reordered_parts(data in proptest::collection::vec(any::<u8>(), 1..4000),
                                                       max in 10usize..500, loss in 0u32..60, seed in any::<u64>()) {
        let mut enc = Encoder::new(&data, max, 10);
        let mut dec = Decoder::new();
        let mut rng = seed | 1;
        let mut held = Vec::new();
        let mut sent = 0usize;
        while !dec.is_complete() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let part = enc.next_part();
            sent += 1;
            prop_assert!(sent < 50 * enc.seq_len() + 100, "no progress");
            if (rng % 100) < u64::from(loss) {
                continue;
            }
            // Hold back every third part and deliver it later.
            if rng % 3 == 0 {
                held.push(part);
                continue;
            }
            dec.receive(&part).unwrap();
            if held.len() > 4 {
                let p = held.remove(0);
                dec.receive(&p).unwrap();
            }
        }
        prop_assert_eq!(dec.result().unwrap().as_ref().unwrap(), &data);
    }

    #[test]
    fn fountain_part_cbor_round_trip(data in proptest::collection::vec(any::<u8>(), 1..2000), max in 10usize..300) {
        let mut enc = Encoder::new(&data, max, 10);
        for _ in 0..enc.seq_len() + 3 {
            let p = enc.next_part();
            prop_assert_eq!(Part::from_cbor(&p.to_cbor()).unwrap(), p);
        }
    }

    #[test]
    fn multi_part_ur_round_trip(data in proptest::collection::vec(any::<u8>(), 1..3000), max in 10usize..400) {
        let mut enc = ur::Encoder::new("crypto-psbt", &data, max);
        let mut dec = ur::Decoder::new();
        let mut n = 0;
        while !dec.is_complete() {
            dec.receive(&enc.next_part().to_uppercase()).unwrap();
            n += 1;
            prop_assert!(n <= enc.seq_len(), "first seq_len parts must suffice");
        }
        let (t, m) = dec.result().unwrap().unwrap();
        prop_assert_eq!(t, "crypto-psbt");
        prop_assert_eq!(m, &data[..]);
    }

    #[test]
    fn account_export_round_trip(seed in proptest::collection::vec(any::<u8>(), 16..=64),
                                 net in 0usize..4, account in 0u32..1000) {
        let network = Network::ALL[net];
        let a = Bip84::from_seed(&seed, network, account).unwrap();
        let w = a.watch_only();
        let parsed = Account::from_cbor(&Account::for_account(w).to_cbor()).unwrap();
        prop_assert_eq!(parsed.master_fingerprint, u32::from_be_bytes(w.master_fingerprint().0));
        prop_assert_eq!(&parsed.outputs[0].key.to_xpub().unwrap(), w.xpub());
        let out = Output::from_cbor(&Output::for_account(w).to_cbor()).unwrap();
        prop_assert_eq!(&out.key.to_xpub().unwrap(), w.xpub());
        let ur_text = ur::encode(registry::CRYPTO_ACCOUNT, &Account::for_account(w).to_cbor());
        let (t, cbor) = ur::decode(&ur_text).unwrap();
        prop_assert_eq!(t, registry::CRYPTO_ACCOUNT);
        prop_assert_eq!(Account::from_cbor(&cbor).unwrap(), parsed);
    }

    #[test]
    fn psbt_payload_round_trip(psbt in proptest::collection::vec(any::<u8>(), 0..1000)) {
        let cbor = registry::psbt_to_cbor(&psbt);
        prop_assert_eq!(registry::psbt_from_ur(registry::CRYPTO_PSBT, &cbor).unwrap(), psbt.clone());
        prop_assert_eq!(registry::psbt_from_ur(registry::PSBT, &cbor).unwrap(), psbt);
        prop_assert_eq!(registry::psbt_from_ur("crypto-account", &cbor), Err(registry::RegistryError::WrongType));
    }
}

#[test]
fn decoder_refuses_mixed_types_and_sequences() {
    let data = vec![9u8; 500];
    let mut a = ur::Encoder::new("crypto-psbt", &data, 100);
    let mut b = ur::Encoder::new("bytes", &data, 100);
    let mut dec = ur::Decoder::new();
    dec.receive(&a.next_part()).unwrap();
    assert_eq!(dec.receive(&b.next_part()), Err(ur::UrError::TypeMismatch));
    // A single-part UR after parts of a sequence is refused.
    assert_eq!(dec.receive(&ur::encode("crypto-psbt", &data)), Err(ur::UrError::SequenceMismatch));
    // The n-m in the text must agree with the part.
    let part = a.next_part();
    let forged = part.replacen("/2-", "/3-", 1);
    assert_eq!(ur::parse(&forged), Err(ur::UrError::SequenceMismatch));
}

#[test]
fn malformed_urs() {
    for t in [
        "",
        "ur:",
        "ur:/aeaeaeae",
        "ur:Crypto_psbt/aeaeaeae",
        "xr:bytes/aeaeaeae",
        "ur:bytes/1-/aeaeaeae",
        "ur:bytes/0-1/aeaeaeae",
        "ur:bytes/1-2-3/aeaeaeae",
        "ur:bytes/+1-2/aeaeaeae",
        "ur:bytes/a/b/c",
        "ur:bytes/\u{e9}",
    ] {
        assert!(ur::parse(t).is_err(), "{t:?}");
    }
    // The empty CBOR payload decodes at the UR layer; registry decoding
    // then fails.
    let (t, cbor) = ur::decode("ur:bytes/aeaeaeae").unwrap();
    assert_eq!((t.as_str(), cbor.len()), ("bytes", 0));
    assert!(registry::psbt_from_ur("crypto-psbt", &cbor).is_err());
    assert!(fountain::Part::from_cbor(&cbor).is_err());
}
