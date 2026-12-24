//! Known-answer and Wycheproof tests for secp256k1 and ECDSA.

mod common;
use common::*;

use qoima_crypto::secp256k1::{PublicKey, SecretKey, Signature, sign, verify, verify_low_s};
use qoima_crypto::sha256::sha256;
use qoima_crypto::sha512::sha512;

#[derive(Clone, Copy, PartialEq)]
enum Encoding {
    Der,
    P1363,
}

/// Runs a Wycheproof ECDSA verification file. `low_s` applies the Bitcoin
/// rule; `hash` maps the message to the 32-byte value signed (bits2int of
/// the digest, i.e. its leftmost 256 bits).
fn wycheproof_ecdsa(file: &str, enc: Encoding, low_s: bool, hash: fn(&[u8]) -> [u8; 32]) -> (usize, usize, usize) {
    let v = json(file);
    let (mut valid, mut invalid, mut acceptable) = (0, 0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let pk = PublicKey::from_slice(&hs(&g["publicKey"]["uncompressed"])).expect("group key parses");
        for t in g["tests"].as_array().unwrap() {
            let id = &t["tcId"];
            let msg = hash(&hs(&t["msg"]));
            let sig_bytes = hs(&t["sig"]);
            let sig = match enc {
                Encoding::Der => Signature::from_der(&sig_bytes),
                Encoding::P1363 => Signature::from_compact(&sig_bytes),
            };
            let ok = match sig {
                Ok(s) => {
                    if low_s {
                        verify_low_s(&pk, &msg, &s)
                    } else {
                        verify(&pk, &msg, &s)
                    }
                }
                Err(_) => false,
            };
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert!(ok, "{file} tc {id} should verify: {}", t["comment"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!ok, "{file} tc {id} should fail: {}", t["comment"]);
                    invalid += 1;
                }
                // "acceptable" cases are legal but discouraged encodings
                // (BER lengths and the like). Strict DER rejects them.
                "acceptable" => {
                    assert!(!ok, "{file} tc {id} acceptable case accepted: {}", t["comment"]);
                    acceptable += 1;
                }
                r => panic!("{r}"),
            }
        }
    }
    (valid, invalid, acceptable)
}

fn sha256_32(m: &[u8]) -> [u8; 32] {
    sha256(m)
}

fn sha512_left256(m: &[u8]) -> [u8; 32] {
    arr(&sha512(m)[..32])
}

#[test]
fn ecdsa_wycheproof_sha256_der() {
    let r = wycheproof_ecdsa("wycheproof/ecdsa_secp256k1_sha256_test.json", Encoding::Der, false, sha256_32);
    tally("ECDSA verify", "Wycheproof ecdsa_secp256k1_sha256_test", r.0 + r.1 + r.2);
}

#[test]
fn ecdsa_wycheproof_sha256_bitcoin() {
    let r = wycheproof_ecdsa("wycheproof/ecdsa_secp256k1_sha256_bitcoin_test.json", Encoding::Der, true, sha256_32);
    tally("ECDSA verify (low-S)", "Wycheproof ecdsa_secp256k1_sha256_bitcoin_test", r.0 + r.1 + r.2);
}

#[test]
fn ecdsa_wycheproof_sha512_der() {
    let r = wycheproof_ecdsa("wycheproof/ecdsa_secp256k1_sha512_test.json", Encoding::Der, false, sha512_left256);
    tally("ECDSA verify", "Wycheproof ecdsa_secp256k1_sha512_test", r.0 + r.1 + r.2);
}

#[test]
fn ecdsa_wycheproof_sha256_p1363() {
    let r = wycheproof_ecdsa("wycheproof/ecdsa_secp256k1_sha256_p1363_test.json", Encoding::P1363, false, sha256_32);
    tally("ECDSA verify (P1363)", "Wycheproof ecdsa_secp256k1_sha256_p1363_test", r.0 + r.1 + r.2);
}

/// Wycheproof ECDH (WebCrypto/JWK form): decodes the public point, rejects
/// points off the curve or on another curve, and checks x(d * Q).
#[test]
fn ecdh_wycheproof_webcrypto() {
    let v = json("wycheproof/ecdh_secp256k1_webcrypto_test.json");
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let id = &t["tcId"];
            let public = &t["public"];
            let d = b64url(t["private"]["d"].as_str().unwrap());
            let mut d32 = [0u8; 32];
            d32[32 - d.len()..].copy_from_slice(&d);
            let sk = SecretKey::from_bytes(&d32).expect("private key valid");
            let parsed = if public["crv"] != "P-256K" {
                None
            } else {
                let x = b64url(public["x"].as_str().unwrap());
                let y = b64url(public["y"].as_str().unwrap());
                if x.len() != 32 || y.len() != 32 {
                    None
                } else {
                    let mut enc = vec![0x04];
                    enc.extend(x);
                    enc.extend(y);
                    PublicKey::from_slice(&enc).ok()
                }
            };
            match t["result"].as_str().unwrap() {
                "valid" => {
                    let pk = parsed.unwrap_or_else(|| panic!("tc {id} public key should parse"));
                    assert_eq!(pk.ecdh_x(&sk).to_vec(), hs(&t["shared"]), "tc {id}: {}", t["comment"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(parsed.is_none(), "tc {id} public key should be rejected: {}", t["comment"]);
                    invalid += 1;
                }
                r => panic!("{r}"),
            }
        }
    }
    tally("Point decoding, scalar mult", "Wycheproof ecdh_secp256k1_webcrypto_test", valid + invalid);
}

/// Small private keys give the multiples of G listed in SEC 2 / widely
/// published tables: 1G = G, 2G, 3G.
#[test]
fn small_multiples_of_g() {
    let cases = [
        (1u8, "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        (2, "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"),
        (3, "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"),
    ];
    for (k, expected) in cases {
        let mut b = [0u8; 32];
        b[31] = k;
        let pk = SecretKey::from_bytes(&b).unwrap().public_key();
        assert_eq!(hex::encode(pk.serialize()), expected);
    }
    // n - 1 gives -G: same x as G, odd y.
    let nm1 = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
    let pk = SecretKey::from_bytes(&arr(&nm1)).unwrap().public_key();
    assert_eq!(hex::encode(pk.serialize()), "0379be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    tally("Scalar mult k*G", "SEC 2 generator: 1G, 2G, 3G, (n-1)G", 4);
}

#[test]
fn secret_key_range() {
    assert!(SecretKey::from_bytes(&[0u8; 32]).is_err());
    let n = h("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    assert!(SecretKey::from_bytes(&arr(&n)).is_err());
    assert!(SecretKey::from_bytes(&[0xff; 32]).is_err());
    assert_eq!(format!("{:?}", SecretKey::from_bytes(&[1u8; 32]).unwrap()), "SecretKey(..)");
}

/// RFC 6979 deterministic signatures on secp256k1 (low-S), from the
/// bitcoinjs-lib v3.3.2 fixtures `test/fixtures/ecdsa.json`, which list the
/// nonce k and the DER signature for each key and message (SHA-256 hashed).
#[test]
fn rfc6979_known_signatures() {
    let cases: [(&str, &str, &str, &str); 7] = [
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "Everything should be made as simple as possible, but not simpler.",
            "ec633bd56a5774a0940cb97e27a9e4e51dc94af737596a0c5cbb3d30332d92a5",
            "3044022033a69cd2065432a30f3d1ce4eb0d59b8ab58c74f27c41a7fdb5696ad4e6108c902206f807982866f785d3f6418d24163ddae117b7db4d5fdf0071de069fa54342262",
        ),
        (
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
            "Equations are more important to me, because politics is for the present, but an equation is something for eternity.",
            "9dc74cbfd383980fb4ae5d2680acddac9dac956dca65a28c80ac9c847c2374e4",
            "3044022054c4a33c6423d689378f160a7ff8b61330444abb58fb470f96ea16d99d4a2fed022007082304410efa6b2943111b6a4e0aaa7b7db55a07e9861d1fb3cb1f421044a5",
        ),
        (
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
            "Not only is the Universe stranger than we think, it is stranger than we can think.",
            "fd27071f01648ebbdd3e1cfbae48facc9fa97edc43bbbc9a7fdc28eae13296f5",
            "3045022100ff466a9f1b7b273e2f4c3ffe032eb2e814121ed18ef84665d0f515360dab3dd002206fc95f5132e5ecfdc8e5e6e616cc77151455d46ed48f5589b7db7771a332b283",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "How wonderful that we have met with a paradox. Now we have some hope of making progress.",
            "f0cd2ba5fc7c183de589f6416220a36775a146740798756d8d949f7166dcc87f",
            "3045022100c0dafec8251f1d5010289d210232220b03202cba34ec11fec58b3e93a85b91d3022075afdc06b7d6322a590955bf264e7aaa155847f614d80078a90292fe205064d3",
        ),
        (
            "69ec59eaa1f4f2e36b639716b7c30ca86d9a5375c7b38d8918bd9c0ebc80ba64",
            "Computer science is no more about computers than astronomy is about telescopes.",
            "6bb4a594ad57c1aa22dbe991a9d8501daf4688bf50a4892ef21bd7c711afda97",
            "304402207186363571d65e084e7f02b0b77c3ec44fb1b257dee26274c38c928986fea45d02200de0b38e06807e46bda1f1e293f4f6323e854c86d58abdd00c46c16441085df6",
        ),
        (
            "00000000000000000000000000007246174ab1e92e9149c6e446fe194d072637",
            "...if you aren't, at any given time, scandalized by code you wrote five or even three years ago, you're not learning anywhere near enough",
            "097b5c8ee22c3ea78a4d3635e0ff6fe85a1eb92ce317ded90b9e71aab2b861cb",
            "3045022100fbfe5076a15860ba8ed00e75e9bd22e05d230f02a936b653eb55b61c99dda48702200e68880ebb0050fe4312b1b1eb0899e1b82da89baa5b895f612619edf34cbd37",
        ),
        (
            "000000000000000000000000000000000000000000056916d0f9b31dc9b637f3",
            "The question of whether computers can think is like the question of whether submarines can swim.",
            "19355c36c8cbcdfb2382e23b194b79f8c97bf650040fc7728dfbf6b39a97c25b",
            "3045022100cde1302d83f8dd835d89aef803c74a119f561fbaef3eb9129e45f30de86abbf9022006ce643f5049ee1f27890467b77a6a8e11ec4661cc38cd8badf90115fbd03cef",
        ),
    ];
    for (d, m, _k, expected_der) in cases {
        let sk = SecretKey::from_bytes(&arr(&h(d))).unwrap();
        let msg = sha256(m.as_bytes());
        let sig = sign(&sk, &msg);
        assert_eq!(hex::encode(sig.to_der().as_ref()), expected_der, "key {d}");
        assert!(verify_low_s(&sk.public_key(), &msg, &sig));
        let back = Signature::from_der(sig.to_der().as_ref()).unwrap();
        assert_eq!(back.to_compact(), sig.to_compact());
    }
    tally("ECDSA sign (RFC 6979, low-S)", "bitcoinjs-lib 3.3.2 fixtures", cases.len());
}
