//! Known-answer tests for Argon2id, ChaCha20, Poly1305, the AEADs and
//! HMAC_DRBG.

mod common;
use common::*;

use qoima_crypto::aead::*;
use qoima_crypto::argon2::{Params, argon2id};
use qoima_crypto::chacha20::{apply_keystream, block, hchacha20};
use qoima_crypto::drbg::HmacDrbg;
use qoima_crypto::poly1305::poly1305;

/// RFC 9106 section 5.3.
#[test]
fn argon2id_rfc9106() {
    let params = Params { m_cost: 32, t_cost: 3, lanes: 4 };
    let mut mem = vec![[0u64; 128]; params.blocks()];
    let mut tag = [0u8; 32];
    argon2id(&params, &[0x01; 32], &[0x02; 16], &[0x03; 8], &[0x04; 12], &mut mem, &mut tag).unwrap();
    assert_eq!(hex::encode(tag), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    assert!(mem.iter().all(|b| b.iter().all(|w| *w == 0)), "work area erased");
    tally("Argon2id", "RFC 9106 section 5.3", 1);
}

#[test]
fn argon2id_rejects_bad_params() {
    let mut mem = vec![[0u64; 128]; 64];
    let mut tag = [0u8; 32];
    let p = |m, t, l| Params { m_cost: m, t_cost: t, lanes: l };
    assert!(argon2id(&p(64, 0, 1), b"pw", b"saltsalt", b"", b"", &mut mem, &mut tag).is_err());
    assert!(argon2id(&p(7, 1, 1), b"pw", b"saltsalt", b"", b"", &mut mem, &mut tag).is_err());
    assert!(argon2id(&p(64, 1, 0), b"pw", b"saltsalt", b"", b"", &mut mem, &mut tag).is_err());
    assert!(argon2id(&p(64, 1, 1), b"pw", b"short", b"", b"", &mut mem, &mut tag).is_err());
    assert!(argon2id(&p(128, 1, 1), b"pw", b"saltsalt", b"", b"", &mut mem, &mut tag).is_err());
    assert!(argon2id(&p(64, 1, 1), b"pw", b"saltsalt", b"", b"", &mut mem, &mut tag[..3]).is_err());
}

fn appendix() -> serde_json::Value {
    json("rfc8439_appendix_a.json")
}

/// RFC 8439 Appendix A.1: the ChaCha20 block function.
#[test]
fn chacha20_block_rfc8439_a1() {
    let v = appendix();
    let mut n = 0;
    for t in v["A1"].as_array().unwrap() {
        let out = block(&arr(&hs(&t["Key"])), t["counter"].as_u64().unwrap() as u32, &arr(&hs(&t["Nonce"])));
        assert_eq!(out.to_vec(), hs(&t["Keystream"]), "A.1 #{}", t["n"]);
        n += 1;
    }
    assert_eq!(n, 5);
    tally("ChaCha20 block", "RFC 8439 appendix A.1", n);
}

/// RFC 8439 Appendix A.2: ChaCha20 encryption.
#[test]
fn chacha20_encrypt_rfc8439_a2() {
    let v = appendix();
    for t in v["A2"].as_array().unwrap() {
        let mut buf = hs(&t["Plaintext"]);
        apply_keystream(&arr(&hs(&t["Key"])), t["counter"].as_u64().unwrap() as u32, &arr(&hs(&t["Nonce"])), &mut buf)
            .unwrap();
        assert_eq!(buf, hs(&t["Ciphertext"]), "A.2 #{}", t["n"]);
    }
    tally("ChaCha20 encryption", "RFC 8439 appendix A.2", v["A2"].as_array().unwrap().len());
}

/// RFC 8439 Appendix A.3: Poly1305, including the reduction edge cases
/// of test vectors 5-11.
#[test]
fn poly1305_rfc8439_a3() {
    let v = appendix();
    let mut n = 0;
    for t in v["A3"].as_array().unwrap() {
        let (key, msg, tag) = if t.get("R").is_some() {
            let mut k = hs(&t["R"]);
            k.extend(hs(&t["S"]));
            (k, hs(&t["data"]), hs(&t["tag"]))
        } else {
            (hs(&t["One-time Poly1305 Key"]), hs(&t["Text to MAC"]), hs(&t["Tag"]))
        };
        assert_eq!(poly1305(&arr(&key), &msg).to_vec(), tag, "A.3 #{}", t["n"]);
        n += 1;
    }
    assert_eq!(n, 11);
    tally("Poly1305", "RFC 8439 appendix A.3", n);
}

/// RFC 8439 Appendix A.4: Poly1305 key generation.
#[test]
fn poly1305_keygen_rfc8439_a4() {
    let v = appendix();
    for t in v["A4"].as_array().unwrap() {
        let b = block(&arr(&hs(&t["The ChaCha20 Key"])), 0, &arr(&hs(&t["The nonce"])));
        assert_eq!(b[..32].to_vec(), hs(&t["Poly1305 one-time key"]));
    }
    tally("Poly1305 key generation", "RFC 8439 appendix A.4", v["A4"].as_array().unwrap().len());
}

/// RFC 8439 Appendix A.5: AEAD decryption.
#[test]
fn aead_decrypt_rfc8439_a5() {
    let v = appendix();
    let t = &v["A5"][0];
    let key = arr(&hs(&t["The ChaCha20 Key"]));
    let nonce = arr(&hs(&t["The nonce"]));
    let aad = hs(&t["The AAD"]);
    let mut buf = hs(&t["Ciphertext"]);
    let tag = arr(&hs(&t["Received Tag"]));
    chacha20poly1305_open(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, hs(&t["Plaintext"]));
    let mut again = buf.clone();
    let tag2 = chacha20poly1305_seal(&key, &nonce, &aad, &mut again).unwrap();
    assert_eq!(again, hs(&t["Ciphertext"]));
    assert_eq!(tag2, tag);
    tally("ChaCha20-Poly1305", "RFC 8439 appendix A.5", 1);
}

/// draft-irtf-cfrg-xchacha-03 section 2.2.1.
#[test]
fn hchacha20_draft_vector() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce = arr(&h("000000090000004a0000000031415927"));
    assert_eq!(
        hex::encode(hchacha20(&key, &nonce)),
        "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    );
    tally("HChaCha20", "draft-irtf-cfrg-xchacha-03 section 2.2.1", 1);
}

/// Runs a Wycheproof AEAD file. Nonces of the wrong size are expected to be
/// rejected; our API takes fixed-size arrays, so those cases are counted as
/// rejected by construction.
fn wycheproof_aead(file: &str, nonce_len: usize) -> (usize, usize) {
    let v = json(file);
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let id = &t["tcId"];
            let key = arr::<32>(&hs(&t["key"]));
            let iv = hs(&t["iv"]);
            let aad = hs(&t["aad"]);
            let msg = hs(&t["msg"]);
            let ct = hs(&t["ct"]);
            let tag = hs(&t["tag"]);
            let result = t["result"].as_str().unwrap();
            if iv.len() != nonce_len {
                assert_eq!(result, "invalid", "{file} tc {id}");
                invalid += 1;
                continue;
            }
            let seal = |buf: &mut Vec<u8>| -> [u8; 16] {
                if nonce_len == 12 {
                    chacha20poly1305_seal(&key, &arr(&iv), &aad, buf).unwrap()
                } else {
                    xchacha20poly1305_seal(&key, &arr(&iv), &aad, buf).unwrap()
                }
            };
            let open = |buf: &mut Vec<u8>, tag: &[u8; 16]| -> Result<(), AeadError> {
                if nonce_len == 12 {
                    chacha20poly1305_open(&key, &arr(&iv), &aad, buf, tag)
                } else {
                    xchacha20poly1305_open(&key, &arr(&iv), &aad, buf, tag)
                }
            };
            match result {
                "valid" => {
                    let mut buf = msg.clone();
                    let t2 = seal(&mut buf);
                    assert_eq!(buf, ct, "{file} tc {id} ciphertext");
                    assert_eq!(t2.to_vec(), tag, "{file} tc {id} tag");
                    let mut buf = ct.clone();
                    open(&mut buf, &arr(&tag)).unwrap();
                    assert_eq!(buf, msg);
                    valid += 1;
                }
                "invalid" => {
                    let mut buf = ct.clone();
                    let r = if tag.len() == 16 { open(&mut buf, &arr(&tag)) } else { Err(AeadError::Authentication) };
                    assert_eq!(r, Err(AeadError::Authentication), "{file} tc {id}");
                    assert_eq!(buf, ct, "buffer untouched on failure");
                    invalid += 1;
                }
                r => panic!("{r}"),
            }
        }
    }
    (valid, invalid)
}

#[test]
fn chacha20poly1305_wycheproof() {
    let r = wycheproof_aead("wycheproof/chacha20_poly1305_test.json", 12);
    tally("ChaCha20-Poly1305", "Wycheproof chacha20_poly1305_test", r.0 + r.1);
}

#[test]
fn xchacha20poly1305_wycheproof() {
    let r = wycheproof_aead("wycheproof/xchacha20_poly1305_test.json", 24);
    tally("XChaCha20-Poly1305", "Wycheproof xchacha20_poly1305_test", r.0 + r.1);
}

/// NIST CAVP HMAC_DRBG, SHA-256, no reseed: instantiate, generate twice,
/// compare the second output.
#[test]
fn hmac_drbg_cavp_no_reseed() {
    let recs = rsp("nist/HMAC_DRBG_SHA256_no_reseed.rsp", "COUNT");
    for r in &recs {
        let mut d =
            HmacDrbg::new_unchecked(&h(r.get("EntropyInput")), &h(r.get("Nonce")), &h(r.get("PersonalizationString")));
        let bits: usize = r.sect("ReturnedBitsLen").unwrap().parse().unwrap();
        let mut out = vec![0u8; bits / 8];
        let add = r.all("AdditionalInput");
        d.generate(&mut out, &h(add[0])).unwrap();
        d.generate(&mut out, &h(add[1])).unwrap();
        assert_eq!(hex::encode(&out), r.get("ReturnedBits"), "COUNT {}", r.get("COUNT"));
    }
    tally("HMAC_DRBG (SHA-256)", "NIST CAVP DRBGVS, no reseed", recs.len());
    assert!(recs.len() >= 200);
}

/// NIST CAVP HMAC_DRBG, SHA-256, prediction resistance off: instantiate,
/// reseed, generate twice, compare the second output.
#[test]
fn hmac_drbg_cavp_pr_false() {
    let recs = rsp("nist/HMAC_DRBG_SHA256_pr_false.rsp", "COUNT");
    for r in &recs {
        let mut d =
            HmacDrbg::new_unchecked(&h(r.get("EntropyInput")), &h(r.get("Nonce")), &h(r.get("PersonalizationString")));
        d.reseed_unchecked(&h(r.get("EntropyInputReseed")), &h(r.get("AdditionalInputReseed")));
        let bits: usize = r.sect("ReturnedBitsLen").unwrap().parse().unwrap();
        let mut out = vec![0u8; bits / 8];
        let add = r.all("AdditionalInput");
        d.generate(&mut out, &h(add[0])).unwrap();
        d.generate(&mut out, &h(add[1])).unwrap();
        assert_eq!(hex::encode(&out), r.get("ReturnedBits"), "COUNT {}", r.get("COUNT"));
    }
    tally("HMAC_DRBG (SHA-256)", "NIST CAVP DRBGVS, reseed, no prediction resistance", recs.len());
    assert!(recs.len() >= 200);
}

#[test]
fn drbg_limits() {
    assert!(HmacDrbg::new(&[0u8; 31], b"", b"").is_err());
    let mut d = HmacDrbg::new(&[7u8; 32], b"nonce", b"").unwrap();
    let mut big = vec![0u8; qoima_crypto::drbg::MAX_REQUEST + 1];
    assert!(d.generate(&mut big, b"").is_err());
    let mut ok = [0u8; 64];
    d.generate(&mut ok, b"").unwrap();
    assert_ne!(ok, [0u8; 64]);
}
