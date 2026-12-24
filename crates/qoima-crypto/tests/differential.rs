//! Differential tests: the same input goes to our code and to an
//! established implementation (libsecp256k1, RustCrypto), and the outputs,
//! including accept/reject decisions, must be identical.
//!
//! Those crates are dev-dependencies only; the library itself has none.

use proptest::prelude::*;

use qoima_crypto::HashFunction;

/// `cases` per property, scaled by `QOIMA_DIFF_SCALE` (default 1) for
/// longer local runs.
fn cfg(cases: u32) -> ProptestConfig {
    let scale: u32 = std::env::var("QOIMA_DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    // No regression files: a failure prints the minimal input, which goes
    // into a unit test by hand.
    ProptestConfig { cases: cases * scale, failure_persistence: None, ..ProptestConfig::default() }
}

// ---------------------------------------------------------------- hashes

proptest! {
    #![proptest_config(cfg(512))]

    #[test]
    fn sha256_matches(data in proptest::collection::vec(any::<u8>(), 0..600), split in 0usize..600) {
        use sha2::Digest;
        let theirs = sha2::Sha256::digest(&data);
        let ours = qoima_crypto::sha256::sha256(&data);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());
        // Same digest when fed in two pieces.
        let s = split.min(data.len());
        let mut h = qoima_crypto::sha256::Sha256::new();
        h.update(&data[..s]);
        h.update(&data[s..]);
        let streamed = h.finalize();
        prop_assert_eq!(streamed.as_slice(), theirs.as_slice());
    }

    #[test]
    fn sha512_matches(data in proptest::collection::vec(any::<u8>(), 0..700), split in 0usize..700) {
        use sha2::Digest;
        let theirs = sha2::Sha512::digest(&data);
        let ours = qoima_crypto::sha512::sha512(&data);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());
        let s = split.min(data.len());
        let mut h = qoima_crypto::sha512::Sha512::new();
        h.update(&data[..s]);
        h.update(&data[s..]);
        let streamed = h.finalize();
        prop_assert_eq!(streamed.as_slice(), theirs.as_slice());
    }

    #[test]
    fn ripemd160_matches(data in proptest::collection::vec(any::<u8>(), 0..400)) {
        use ripemd::Digest;
        let theirs = ripemd::Ripemd160::digest(&data);
        let ours = qoima_crypto::ripemd160::ripemd160(&data);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());
    }

    #[test]
    fn blake2b_matches(data in proptest::collection::vec(any::<u8>(), 0..600),
                       key in proptest::collection::vec(any::<u8>(), 1..=64)) {
        use blake2::Digest;
        let theirs = blake2::Blake2b512::digest(&data);
        let ours = qoima_crypto::blake2b::blake2b512(&data);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());

        let theirs = blake2::Blake2b::<blake2::digest::consts::U32>::digest(&data);
        let mut ours = [0u8; 32];
        let mut h = qoima_crypto::blake2b::Blake2b::new(32).unwrap();
        h.update(&data);
        h.finalize_into(&mut ours);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());

        use blake2::digest::{Mac, Update};
        let mut mac = blake2::Blake2bMac512::new_with_salt_and_personal(Some(&key), &[], &[]).unwrap();
        Update::update(&mut mac, &data);
        let theirs = mac.finalize().into_bytes();
        let mut ours = [0u8; 64];
        let mut h = qoima_crypto::blake2b::Blake2b::new_keyed(64, &key).unwrap();
        h.update(&data);
        h.finalize_into(&mut ours);
        prop_assert_eq!(ours.as_slice(), theirs.as_slice());
    }

    #[test]
    fn hmac_matches(key in proptest::collection::vec(any::<u8>(), 0..300),
                    data in proptest::collection::vec(any::<u8>(), 0..300)) {
        use hmac::{KeyInit, Mac};
        let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
        m.update(&data);
        let (a, b) = (qoima_crypto::hmac::hmac_sha256(&key, &data), m.finalize().into_bytes());
        prop_assert_eq!(a.as_slice(), b.as_slice());
        let mut m = <hmac::Hmac<sha2::Sha512> as KeyInit>::new_from_slice(&key).unwrap();
        m.update(&data);
        let (a, b) = (qoima_crypto::hmac::hmac_sha512(&key, &data), m.finalize().into_bytes());
        prop_assert_eq!(a.as_slice(), b.as_slice());
    }
}

proptest! {
    #![proptest_config(cfg(64))]

    #[test]
    fn pbkdf2_matches(pw in proptest::collection::vec(any::<u8>(), 0..200),
                      salt in proptest::collection::vec(any::<u8>(), 0..64),
                      iters in 1u32..40, len in 1usize..200) {
        let mut ours = vec![0u8; len];
        let mut theirs = vec![0u8; len];
        qoima_crypto::pbkdf2::pbkdf2_hmac_sha512(&pw, &salt, iters, &mut ours);
        pbkdf2::pbkdf2_hmac::<sha2::Sha512>(&pw, &salt, iters, &mut theirs);
        prop_assert_eq!(ours, theirs);
    }

    #[test]
    fn argon2id_matches(pw in proptest::collection::vec(any::<u8>(), 0..64),
                        salt in proptest::collection::vec(any::<u8>(), 8..32),
                        secret in proptest::collection::vec(any::<u8>(), 0..32),
                        ad in proptest::collection::vec(any::<u8>(), 0..32),
                        lanes in 1u32..4, extra_mem in 0u32..64, t in 1u32..4,
                        tag_len in 4usize..100) {
        let m = 8 * lanes + extra_mem;
        let params = qoima_crypto::argon2::Params { m_cost: m, t_cost: t, lanes };
        let mut mem = vec![[0u64; 128]; params.blocks()];
        let mut ours = vec![0u8; tag_len];
        qoima_crypto::argon2::argon2id(&params, &pw, &salt, &secret, &ad, &mut mem, &mut ours).unwrap();

        let mut b = argon2::ParamsBuilder::new();
        b.m_cost(m).t_cost(t).p_cost(lanes).output_len(tag_len)
            .data(argon2::AssociatedData::new(&ad).unwrap());
        let p = b.build().unwrap();
        let a = argon2::Argon2::new_with_secret(&secret, argon2::Algorithm::Argon2id, argon2::Version::V0x13, p).unwrap();
        let mut theirs = vec![0u8; tag_len];
        a.hash_password_into(&pw, &salt, &mut theirs).unwrap();
        prop_assert_eq!(ours, theirs);
    }
}

// ----------------------------------------------------------------- AEADs

proptest! {
    #![proptest_config(cfg(256))]

    #[test]
    fn chacha20poly1305_matches(key in any::<[u8; 32]>(), nonce in any::<[u8; 12]>(),
                                aad in proptest::collection::vec(any::<u8>(), 0..100),
                                msg in proptest::collection::vec(any::<u8>(), 0..300),
                                flip in any::<(usize, u8)>()) {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let c = chacha20poly1305::ChaCha20Poly1305::new(&key.into());
        let n: chacha20poly1305::Nonce = nonce.into();
        let theirs = c.encrypt(&n, Payload { msg: &msg, aad: &aad }).unwrap();
        let mut buf = msg.clone();
        let tag = qoima_crypto::aead::chacha20poly1305_seal(&key, &nonce, &aad, &mut buf).unwrap();
        buf.extend_from_slice(&tag);
        prop_assert_eq!(&buf, &theirs);

        // A modified ciphertext or tag: both reject.
        let mut bad = theirs.clone();
        let i = flip.0 % bad.len();
        bad[i] ^= flip.1 | 1;
        let rejected = c.decrypt(&n, Payload { msg: &bad, aad: &aad }).is_err();
        prop_assert!(rejected);
        let (ct, tg) = bad.split_at(bad.len() - 16);
        let mut ct = ct.to_vec();
        let r = qoima_crypto::aead::chacha20poly1305_open(&key, &nonce, &aad, &mut ct, tg.try_into().unwrap());
        prop_assert!(r.is_err());
    }

    #[test]
    fn xchacha20poly1305_matches(key in any::<[u8; 32]>(), nonce in any::<[u8; 24]>(),
                                 aad in proptest::collection::vec(any::<u8>(), 0..100),
                                 msg in proptest::collection::vec(any::<u8>(), 0..300)) {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let c = chacha20poly1305::XChaCha20Poly1305::new(&key.into());
        let n: chacha20poly1305::XNonce = nonce.into();
        let theirs = c.encrypt(&n, Payload { msg: &msg, aad: &aad }).unwrap();
        let mut buf = msg.clone();
        let tag = qoima_crypto::aead::xchacha20poly1305_seal(&key, &nonce, &aad, &mut buf).unwrap();
        buf.extend_from_slice(&tag);
        prop_assert_eq!(&buf, &theirs);
        let (ct, tg) = theirs.split_at(theirs.len() - 16);
        let mut ct = ct.to_vec();
        qoima_crypto::aead::xchacha20poly1305_open(&key, &nonce, &aad, &mut ct, tg.try_into().unwrap()).unwrap();
        prop_assert_eq!(ct, msg);
    }
}

// ------------------------------------------------------------- secp256k1

use qoima_crypto::secp256k1 as ours;

/// Any 32 bytes; about half of the edge-heavy strategies land near 0 or n.
fn key_bytes() -> impl Strategy<Value = [u8; 32]> {
    prop_oneof![
        8 => any::<[u8; 32]>(),
        1 => (0u8..4).prop_map(|b| { let mut k = [0u8; 32]; k[31] = b; k }),
        1 => (0u8..4).prop_map(|b| {
            let mut k = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap();
            k[31] = k[31].wrapping_sub(b);
            <[u8; 32]>::try_from(k).unwrap()
        }),
        1 => Just([0xff; 32]),
    ]
}

proptest! {
    #![proptest_config(cfg(256))]

    #[test]
    fn secret_key_validity_and_pubkey_match(k in key_bytes()) {
        let o = ours::SecretKey::from_bytes(&k);
        let t = secp256k1::SecretKey::from_secret_bytes(k);
        prop_assert_eq!(o.is_ok(), t.is_ok());
        if let (Ok(o), Ok(t)) = (o, t) {
            let tp = secp256k1::PublicKey::from_secret_key(&t);
            prop_assert_eq!(o.public_key().serialize(), tp.serialize());
            prop_assert_eq!(o.public_key().serialize_uncompressed(), tp.serialize_uncompressed());
        }
    }

    #[test]
    fn ecdsa_sign_matches(k in key_bytes(), msg in any::<[u8; 32]>()) {
        let (Ok(o), Ok(t)) = (ours::SecretKey::from_bytes(&k), secp256k1::SecretKey::from_secret_bytes(k)) else {
            return Ok(());
        };
        let os = ours::sign(&o, &msg);
        let ts = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(msg), &t);
        prop_assert_eq!(os.to_compact(), ts.serialize_compact());
        let (od, td) = (os.to_der(), ts.serialize_der());
        prop_assert_eq!(od.as_ref(), &td[..]);
        prop_assert!(ours::verify_low_s(&o.public_key(), &msg, &os));
    }

    /// Verification of mangled signatures: both libraries must agree.
    #[test]
    fn ecdsa_verify_agrees(k in 1u64..u64::MAX, msg in any::<[u8; 32]>(),
                           other in any::<[u8; 32]>(), mangle in 0u8..6, pos in any::<usize>(), byte in any::<u8>()) {
        let mut kb = [0u8; 32];
        kb[24..].copy_from_slice(&k.to_be_bytes());
        kb[0] = byte & 0x7f;
        let (Ok(o), Ok(t)) = (ours::SecretKey::from_bytes(&kb), secp256k1::SecretKey::from_secret_bytes(kb)) else {
            return Ok(());
        };
        let tp = secp256k1::PublicKey::from_secret_key(&t);
        let sig = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(msg), &t);
        let mut der = sig.serialize_der().to_vec();
        let mut m = msg;
        match mangle {
            0 => {}
            1 => { let i = pos % der.len(); der[i] ^= byte | 1; }
            2 => { der.truncate(pos % der.len()); }
            3 => { der.push(byte); }
            4 => { m = other; }
            _ => {
                // High-S form of a valid signature: libsecp256k1 rejects it
                // in verify, as does our Bitcoin (low-S) rule.
                let mut c = sig.serialize_compact();
                let s = ours::Signature::from_compact(&c).unwrap();
                let hs = ours::Signature::from_compact(&{
                    // n - s
                    let n = hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141").unwrap();
                    let mut out = [0u8; 32];
                    let mut borrow = 0i32;
                    for i in (0..32).rev() {
                        let v = n[i] as i32 - c[32 + i] as i32 - borrow;
                        out[i] = v.rem_euclid(256) as u8;
                        borrow = (v < 0) as i32;
                    }
                    c[32..].copy_from_slice(&out);
                    c
                }).unwrap();
                prop_assert!(s.is_low_s());
                der = hs.to_der().as_ref().to_vec();
            }
        }
        let theirs = secp256k1::ecdsa::Signature::from_der(&der)
            .map(|s| secp256k1::ecdsa::verify(&s, secp256k1::Message::from_digest(m), &tp).is_ok())
            .unwrap_or(false);
        let mine = ours::Signature::from_der(&der)
            .map(|s| ours::verify_low_s(&o.public_key(), &m, &s))
            .unwrap_or(false);
        prop_assert_eq!(mine, theirs, "der {}", hex::encode(&der));
    }

    /// Public key parsing of arbitrary 33- and 65-byte strings.
    #[test]
    fn pubkey_parse_agrees(x in any::<[u8; 32]>(), y in any::<[u8; 32]>(), tag in 0u8..8, compressed in any::<bool>()) {
        let mut enc = vec![tag];
        enc.extend_from_slice(&x);
        if !compressed { enc.extend_from_slice(&y); }
        let o = ours::PublicKey::from_slice(&enc);
        let t = secp256k1::PublicKey::from_slice(&enc);
        // libsecp256k1 accepts hybrid (0x06/0x07) encodings; we do not, and
        // a random y is never on the curve anyway, so only compare the
        // non-hybrid tags.
        if tag != 6 && tag != 7 {
            prop_assert_eq!(o.is_ok(), t.is_ok());
        }
        if let (Ok(o), Ok(t)) = (o, t) {
            prop_assert_eq!(o.serialize(), t.serialize());
        }
    }

    /// Point decompression for valid points, both parities.
    #[test]
    fn decompress_matches(k in 1u64..u64::MAX) {
        let mut kb = [0u8; 32];
        kb[24..].copy_from_slice(&k.to_be_bytes());
        let t = secp256k1::PublicKey::from_secret_key(&secp256k1::SecretKey::from_secret_bytes(kb).unwrap());
        let c = t.serialize();
        let o = ours::PublicKey::from_slice(&c).unwrap();
        prop_assert_eq!(o.serialize_uncompressed(), t.serialize_uncompressed());
        let mut flipped = c;
        flipped[0] ^= 1;
        let o2 = ours::PublicKey::from_slice(&flipped).unwrap();
        let t2 = secp256k1::PublicKey::from_slice(&flipped).unwrap();
        prop_assert_eq!(o2.serialize_uncompressed(), t2.serialize_uncompressed());
    }

    /// BIP-32 style tweaks: (k + t) mod n and K + tG.
    #[test]
    fn tweaks_match(k in key_bytes(), tw in key_bytes()) {
        let (Ok(o), Ok(t)) = (ours::SecretKey::from_bytes(&k), secp256k1::SecretKey::from_secret_bytes(k)) else {
            return Ok(());
        };
        let ts = secp256k1::Scalar::from_be_bytes(tw);
        let or = o.add_tweak(&tw);
        match ts {
            Err(_) => prop_assert!(or.is_err()),
            Ok(s) => {
                let tr = t.add_tweak(&s);
                prop_assert_eq!(or.is_ok(), tr.is_ok());
                if let (Ok(a), Ok(b)) = (&or, &tr) {
                    prop_assert_eq!(a.to_bytes(), b.to_secret_bytes());
                }
                let op = o.public_key().add_exp_tweak(&tw);
                let tp = secp256k1::PublicKey::from_secret_key(&t).add_exp_tweak(&s);
                prop_assert_eq!(op.is_ok(), tp.is_ok());
                if let (Ok(a), Ok(b)) = (op, tp) {
                    prop_assert_eq!(a.serialize(), b.serialize());
                }
            }
        }
    }

    /// ECDH x-coordinate: x(d * Q).
    #[test]
    fn ecdh_matches(d in key_bytes(), q in key_bytes()) {
        let (Ok(od), Ok(td)) = (ours::SecretKey::from_bytes(&d), secp256k1::SecretKey::from_secret_bytes(d)) else {
            return Ok(());
        };
        let Ok(tq) = secp256k1::SecretKey::from_secret_bytes(q) else { return Ok(()) };
        let tqp = secp256k1::PublicKey::from_secret_key(&tq);
        let oqp = ours::PublicKey::from_slice(&tqp.serialize()).unwrap();
        let theirs = secp256k1::ecdh::shared_secret_point(&tqp, &td);
        let mine = oqp.ecdh_x(&od);
        prop_assert_eq!(mine.as_slice(), &theirs[..32]);
    }
}
