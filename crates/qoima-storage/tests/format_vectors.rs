//! Test vectors for the stored format (`tests/vectors/storage_format.json`).
//!
//! * `our_code_reproduces_the_vectors`: with the same PIN, device secret
//!   and random bytes (HMAC_DRBG from a fixed seed), qoima-storage writes
//!   exactly the bytes in the file.
//! * `rustcrypto_reads_the_vectors`: the file is decrypted and parsed
//!   following `docs/format.md` alone, with RustCrypto's argon2, hmac, sha2
//!   and chacha20poly1305. This checks the document, not just our code.
//!
//! `cargo test -p qoima-storage --test format_vectors -- --ignored` rewrites
//! the file.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::Mac;
use qoima_crypto::drbg::HmacDrbg;
use qoima_storage::device::{MemStore, Settings, Slot, Store};
use qoima_storage::entry::{Entry, SeedNetwork};
use qoima_storage::format::KdfParams;
use qoima_storage::{Device, Text};
use serde_json::{Value, json};
use std::path::PathBuf;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/storage_format.json")
}

const PIN: &str = "482916";
const DEVICE_SECRET: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x0f, 0x1e, 0x2d,
    0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
];
const DRBG_SEED: &[u8] = b"qoima storage format vectors, v1";
const KDF: KdfParams = KdfParams { m_cost: 256, t_cost: 2, lanes: 1 };

fn entries() -> Vec<Entry> {
    vec![
        Entry::BankAccount {
            name: Text::new("Salary account"),
            bank: Text::new("Example Bank"),
            number: Text::new("KZ86 125K ZT50 0410 0100"),
            card: Text::new("4111 1111 1111 1111"),
            notes: Text::new("Branch: Almaty"),
        },
        Entry::Password {
            title: Text::new("Mail"),
            username: Text::new("me@example.org"),
            password: Text::new("correct horse battery staple"),
            url: Text::new("https://mail.example.org"),
            notes: Text::new(""),
        },
        Entry::Note { title: Text::new("Қойма"), text: Text::new("Unicode is stored as UTF-8.") },
    ]
}

fn seed() -> Entry {
    Entry::seed(SeedNetwork::Regtest, 0, &[0x0c; 16], "").unwrap()
}

/// Runs the documented sequence: initialize, store the seed, add entries.
fn build() -> MemStore {
    let mut rng = HmacDrbg::new(&DRBG_SEED[..32], b"", b"").unwrap();
    let mut d = Device::new(MemStore::new());
    {
        let mut u =
            d.initialize(PIN.as_bytes(), &DEVICE_SECRET, &Settings { kdf: KDF, max_failures: 10 }, &mut rng).unwrap();
        u.set_seed(&seed(), &mut rng).unwrap();
        for e in entries() {
            u.add(&e, &mut rng).unwrap();
        }
    }
    d.into_store()
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn read() -> Value {
    serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap()
}

#[test]
#[ignore = "rewrites the vector file"]
fn write_vectors() {
    let s = build();
    let mut records = Vec::new();
    for id in s.entry_ids().unwrap() {
        records.push(json!({"id": id, "hex": h(&s.read(Slot::Entry(id)).unwrap().unwrap())}));
    }
    let v = json!({
        "description": "qoima storage format v1. Inputs, then the stored blobs. See docs/format.md.",
        "pin": PIN,
        "device_secret": h(&DEVICE_SECRET),
        "drbg": "HMAC_DRBG(SHA-256), entropy = first 32 bytes of drbg_seed, empty nonce and personalization",
        "drbg_seed": h(DRBG_SEED),
        "kdf": {"m_cost": KDF.m_cost, "t_cost": KDF.t_cost, "lanes": KDF.lanes},
        "max_failures": 10,
        "keys": h(&s.read(Slot::Keys).unwrap().unwrap()),
        "counter": h(&s.read(Slot::Counter).unwrap().unwrap()),
        "records": records,
    });
    std::fs::write(path(), serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
}

#[test]
fn our_code_reproduces_the_vectors() {
    let v = read();
    let s = build();
    assert_eq!(h(&s.read(Slot::Keys).unwrap().unwrap()), v["keys"]);
    assert_eq!(h(&s.read(Slot::Counter).unwrap().unwrap()), v["counter"]);
    let recs = v["records"].as_array().unwrap();
    assert_eq!(s.entry_ids().unwrap().len(), recs.len());
    for r in recs {
        let id = r["id"].as_u64().unwrap() as u32;
        assert_eq!(h(&s.read(Slot::Entry(id)).unwrap().unwrap()), r["hex"], "record {id}");
    }
    eprintln!("QOIMA-TALLY|Storage format|qoima vectors, reproduced|{}", recs.len() + 2);
}

fn u32le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

/// Splits a payload into its length-prefixed fields.
fn fields(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let n = u16::from_le_bytes([b[0], b[1]]) as usize;
        out.push(b[2..2 + n].to_vec());
        b = &b[2 + n..];
    }
    out
}

#[test]
fn rustcrypto_reads_the_vectors() {
    let v = read();
    let keys = hex::decode(v["keys"].as_str().unwrap()).unwrap();
    // Header: magic, version, type 0x01, id 0.
    assert_eq!(&keys[..10], b"QOIM\x01\x01\x00\x00\x00\x00");
    assert_eq!(keys.len(), 114);
    let (m, t, p, max) = (u32le(&keys, 10), u32le(&keys, 14), u32le(&keys, 18), u32le(&keys, 22));
    assert_eq!((m, t, p, max), (256, 2, 1, 10));
    let salt = &keys[26..42];

    let mut b = argon2::ParamsBuilder::new();
    b.m_cost(m).t_cost(t).p_cost(p).output_len(32);
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, b.build().unwrap());
    let mut stretched = [0u8; 32];
    a2.hash_password_into(v["pin"].as_str().unwrap().as_bytes(), salt, &mut stretched).unwrap();
    let ds = hex::decode(v["device_secret"].as_str().unwrap()).unwrap();
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&ds).unwrap();
    mac.update(b"qoima/kek/v1");
    mac.update(&stretched);
    let kek = mac.finalize().into_bytes();

    let kek: [u8; 32] = kek.into();
    let aead = XChaCha20Poly1305::new(&kek.into());
    let dek = aead
        .decrypt(&XNonce::try_from(&keys[42..66]).unwrap(), Payload { msg: &keys[66..114], aad: &keys[..42] })
        .expect("key blob opens with the documented KEK");
    assert_eq!(dek.len(), 32);

    let counter = hex::decode(v["counter"].as_str().unwrap()).unwrap();
    assert_eq!(counter, b"QOIM\x01\x02\x00\x00\x00\x00\x00\x00\x00\x00");

    let dek: [u8; 32] = dek.try_into().unwrap();
    let data = XChaCha20Poly1305::new(&dek.into());
    let want = entries();
    for r in v["records"].as_array().unwrap() {
        let rec = hex::decode(r["hex"].as_str().unwrap()).unwrap();
        let id = r["id"].as_u64().unwrap() as u32;
        assert_eq!(&rec[..4], b"QOIM");
        assert_eq!(rec[4], 1);
        assert_eq!(u32le(&rec, 6), id);
        let pt = data
            .decrypt(&XNonce::try_from(&rec[10..34]).unwrap(), Payload { msg: &rec[34..], aad: &rec[..10] })
            .expect("record opens with the data key");
        match (rec[5], id) {
            (0x10, 0) => {
                assert_eq!(pt[0], 3, "regtest");
                assert_eq!(u32le(&pt, 1), 0, "account");
                assert_eq!(fields(&pt[5..]), vec![vec![0x0c; 16], vec![]]);
            }
            (kind, id) => {
                let e = &want[id as usize - 1];
                assert_eq!(kind, e.kind().record_type() as u8);
                let texts: Vec<Vec<u8>> = match e {
                    Entry::BankAccount { name, bank, number, card, notes } => vec![name, bank, number, card, notes],
                    Entry::Password { title, username, password, url, notes } => {
                        vec![title, username, password, url, notes]
                    }
                    Entry::Note { title, text } => vec![title, text],
                    Entry::Seed { .. } => unreachable!(),
                }
                .into_iter()
                .map(|t| t.as_str().as_bytes().to_vec())
                .collect();
                assert_eq!(fields(&pt), texts, "record {id}");
            }
        }
    }
    eprintln!(
        "QOIMA-TALLY|Storage format|qoima vectors, read with RustCrypto|{}",
        v["records"].as_array().unwrap().len() + 2
    );
}
