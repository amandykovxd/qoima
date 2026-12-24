//! Known-answer tests for the hash functions, HMAC and PBKDF2.

mod common;
use common::*;

use qoima_crypto::HashFunction;
use qoima_crypto::blake2b::{Blake2b, blake2b512};
use qoima_crypto::hmac::{hmac_sha256, hmac_sha512, verify};
use qoima_crypto::pbkdf2::pbkdf2_hmac_sha512;
use qoima_crypto::ripemd160::ripemd160;
use qoima_crypto::sha256::{Sha256, sha256};
use qoima_crypto::sha512::{Sha512, sha512};

fn cavp_msg(r: &Record) -> Vec<u8> {
    let len: usize = r.get("Len").parse().unwrap();
    let m = h(r.get("Msg"));
    assert_eq!(len % 8, 0);
    m[..len / 8].to_vec()
}

fn run_cavp<F: Fn(&[u8]) -> Vec<u8>>(file: &str, f: F) -> usize {
    let recs = rsp(file, "Len");
    assert!(!recs.is_empty());
    for r in &recs {
        let msg = cavp_msg(r);
        assert_eq!(hex::encode(f(&msg)), r.get("MD").to_lowercase(), "{file} Len={}", r.get("Len"));
    }
    recs.len()
}

/// NIST CAVP SHAVS Monte Carlo test (SHAVS section 6.4).
fn run_monte<F: Fn(&[u8]) -> Vec<u8>>(file: &str, f: F) -> usize {
    let text = read(file);
    let seed = text.lines().find_map(|l| l.strip_prefix("Seed = ")).expect("seed");
    let expected: Vec<&str> = text.lines().filter_map(|l| l.strip_prefix("MD = ")).collect();
    assert_eq!(expected.len(), 100);
    let mut seed = h(seed);
    for exp in &expected {
        let mut md = [seed.clone(), seed.clone(), seed.clone()];
        for _ in 3..1003 {
            let m: Vec<u8> = md.concat();
            let next = f(&m);
            md = [md[1].clone(), md[2].clone(), next];
        }
        seed = md[2].clone();
        assert_eq!(hex::encode(&seed), exp.to_lowercase());
    }
    expected.len()
}

#[test]
fn sha256_nist_cavp() {
    let n = run_cavp("nist/SHA256ShortMsg.rsp", |m| sha256(m).to_vec())
        + run_cavp("nist/SHA256LongMsg.rsp", |m| sha256(m).to_vec())
        + run_monte("nist/SHA256Monte.rsp", |m| sha256(m).to_vec());
    tally("SHA-256", "NIST CAVP SHAVS byte-oriented: ShortMsg, LongMsg, Monte Carlo", n);
}

#[test]
fn sha512_nist_cavp() {
    let n = run_cavp("nist/SHA512ShortMsg.rsp", |m| sha512(m).to_vec())
        + run_cavp("nist/SHA512LongMsg.rsp", |m| sha512(m).to_vec())
        + run_monte("nist/SHA512Monte.rsp", |m| sha512(m).to_vec());
    tally("SHA-512", "NIST CAVP SHAVS byte-oriented: ShortMsg, LongMsg, Monte Carlo", n);
}

/// FIPS 180-4 example messages, also fed byte by byte to exercise buffering.
#[test]
fn sha2_fips_examples_streaming() {
    let m2 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let mut s = Sha512::new();
    for b in m2.iter() {
        s.update(&[*b]);
    }
    assert_eq!(
        hex::encode(s.finalize()),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );
    let mut s = Sha256::new();
    for b in b"abc" {
        s.update(&[*b]);
    }
    assert_eq!(hex::encode(s.finalize()), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let mut s = Sha512::new();
    for _ in 0..1000 {
        s.update(&[b'a'; 1000]);
    }
    assert_eq!(
        hex::encode(s.finalize()),
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
    );
    tally("SHA-256, SHA-512", "FIPS 180-4 examples, fed byte by byte", 3);
}

/// Reference values published with the RIPEMD-160 paper
/// (https://homes.esat.kuleuven.be/~bosselae/ripemd160.html).
#[test]
fn ripemd160_reference() {
    let cases: [(&[u8], &str); 8] = [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (b"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (b"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"),
        (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b"),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "b0e20b6e3116640286ed3a87a5713079b21f5189"),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
        ),
    ];
    for (m, d) in cases {
        assert_eq!(hex::encode(ripemd160(m)), d);
    }
    let million = vec![b'a'; 1_000_000];
    assert_eq!(hex::encode(ripemd160(&million)), "52783243c1697bdbe16d37f97f68f08325dc1528");
    tally("RIPEMD-160", "Bosselaers et al. reference values", cases.len() + 1);
}

/// RFC 4231 section 4, test cases 1-7 for HMAC-SHA-256 and HMAC-SHA-512.
#[test]
fn hmac_rfc4231() {
    let key6 = vec![0xaa; 131];
    let data7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
    let cases: Vec<(Vec<u8>, Vec<u8>, &str, &str)> = vec![
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
        ),
        (
            h("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            vec![0xcd; 50],
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
        ),
        (
            key6.clone(),
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
        (
            key6,
            data7.to_vec(),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
        ),
    ];
    for (k, d, t256, t512) in &cases {
        assert_eq!(hex::encode(hmac_sha256(k, d)), *t256);
        assert_eq!(hex::encode(hmac_sha512(k, d)), *t512);
    }
    // Test case 5: output truncated to 128 bits.
    let k5 = vec![0x0c; 20];
    let d5 = b"Test With Truncation";
    assert_eq!(hex::encode(&hmac_sha256(&k5, d5)[..16]), "a3b6167473100ee06e0c796c2955552b");
    assert_eq!(hex::encode(&hmac_sha512(&k5, d5)[..16]), "415fad6271580a531d4179bc891d87a6");
    assert!(verify::<Sha256>(&k5, d5, &h("a3b6167473100ee06e0c796c2955552b")).declassify());
    assert!(!verify::<Sha256>(&k5, d5, &h("a3b6167473100ee06e0c796c2955552c")).declassify());
    tally("HMAC-SHA256, HMAC-SHA512", "RFC 4231 section 4, cases 1-7", 2 * cases.len() + 2);
}

fn wycheproof_mac(file: &str, f: impl Fn(&[u8], &[u8]) -> Vec<u8>) -> (usize, usize) {
    let v = json(file);
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let tag_bits = g["tagSize"].as_u64().unwrap() as usize;
        for t in g["tests"].as_array().unwrap() {
            let key = hs(&t["key"]);
            let msg = hs(&t["msg"]);
            let tag = hs(&t["tag"]);
            let full = f(&key, &msg);
            let ours = &full[..tag_bits / 8];
            let matches = ours == tag.as_slice();
            match t["result"].as_str().unwrap() {
                "valid" => {
                    assert!(matches, "{file} tc {}", t["tcId"]);
                    valid += 1;
                }
                "invalid" => {
                    assert!(!matches, "{file} tc {}", t["tcId"]);
                    invalid += 1;
                }
                r => panic!("unexpected result {r}"),
            }
        }
    }
    (valid, invalid)
}

#[test]
fn hmac_wycheproof() {
    let a = wycheproof_mac("wycheproof/hmac_sha256_test.json", |k, m| hmac_sha256(k, m).to_vec());
    let b = wycheproof_mac("wycheproof/hmac_sha512_test.json", |k, m| hmac_sha512(k, m).to_vec());
    tally("HMAC-SHA256", "Wycheproof hmac_sha256_test", a.0 + a.1);
    tally("HMAC-SHA512", "Wycheproof hmac_sha512_test", b.0 + b.1);
}

#[test]
fn pbkdf2_wycheproof() {
    let v = json("wycheproof/pbkdf2_hmacsha512_test.json");
    let mut n = 0;
    for g in v["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            let mut out = vec![0u8; t["dkLen"].as_u64().unwrap() as usize];
            pbkdf2_hmac_sha512(
                &hs(&t["password"]),
                &hs(&t["salt"]),
                t["iterationCount"].as_u64().unwrap() as u32,
                &mut out,
            );
            assert_eq!(t["result"], "valid");
            assert_eq!(out, hs(&t["dk"]), "tc {}", t["tcId"]);
            n += 1;
        }
    }
    tally("PBKDF2-HMAC-SHA512", "Wycheproof pbkdf2_hmacsha512_test", n);
}

/// RFC 7693 Appendix A.
#[test]
fn blake2b_rfc7693() {
    assert_eq!(
        hex::encode(blake2b512(b"abc")),
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
    );
    // Empty input, from the BLAKE2 reference KAT (unkeyed, 64-byte output).
    assert_eq!(
        hex::encode(blake2b512(b"")),
        "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
    );
    // Short output and streaming across the block boundary.
    let data: Vec<u8> = (0..=255u8).collect();
    let mut a = [0u8; 20];
    let mut s = Blake2b::new(20).unwrap();
    for c in data.chunks(7) {
        s.update(c);
    }
    s.finalize_into(&mut a);
    let mut b = [0u8; 20];
    let mut s = Blake2b::new(20).unwrap();
    s.update(&data);
    s.finalize_into(&mut b);
    assert_eq!(a, b);
    tally("BLAKE2b", "RFC 7693 appendix A and the BLAKE2 reference KAT", 2);
}
