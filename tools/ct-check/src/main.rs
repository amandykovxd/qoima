//! dudect-style timing tests (Reparaz, Balasch, Verbauwhede, "Dude, is my
//! code constant time?", DATE 2017) for the operations that handle secrets.
//!
//! Each test runs one operation on two classes of secret input and compares
//! the timing distributions with Welch's t-test. |t| above about 5 suggests
//! a timing difference. Run on a quiet machine:
//!
//! ```text
//! cargo run --release -p ct-check -- --continuous scalar_mul_fixed_vs_random
//! cargo run --release -p ct-check
//! ```
//!
//! This only measures the host CPU. The firmware target needs its own
//! measurement on the RP2350 (cycle counter), see docs/threat-model.md.

use dudect_bencher::rand::{Rng, RngExt};
use dudect_bencher::{BenchRng, Class, CtRunner, ctbench_main};
use qoima_crypto::aead::{TAG_LEN, chacha20poly1305_open};
use qoima_crypto::ct::eq_bytes;
use qoima_crypto::secp256k1::{SecretKey, sign};

const SAMPLES: usize = 20_000;

fn random_key(rng: &mut BenchRng) -> SecretKey {
    loop {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        if let Ok(k) = SecretKey::from_bytes(&b) {
            return k;
        }
    }
}

/// Public key derivation d * G: a fixed low-weight scalar (d = 1) against
/// random scalars. A fixed window with masked table lookups should not care.
fn scalar_mul_fixed_vs_random(runner: &mut CtRunner, rng: &mut BenchRng) {
    let mut one = [0u8; 32];
    one[31] = 1;
    let fixed = SecretKey::from_bytes(&one).unwrap();
    let mut inputs = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        if rng.random::<bool>() {
            inputs.push((Class::Left, fixed.clone()));
        } else {
            inputs.push((Class::Right, random_key(rng)));
        }
    }
    for (class, k) in inputs {
        runner.run_one(class, || core::hint::black_box(k.public_key()));
    }
}

/// ECDSA signing with a fixed key and message against random ones.
fn ecdsa_sign_fixed_vs_random(runner: &mut CtRunner, rng: &mut BenchRng) {
    let mut one = [0u8; 32];
    one[31] = 1;
    let fixed = SecretKey::from_bytes(&one).unwrap();
    let mut inputs = Vec::with_capacity(SAMPLES / 4);
    for _ in 0..SAMPLES / 4 {
        let mut msg = [0u8; 32];
        if rng.random::<bool>() {
            inputs.push((Class::Left, fixed.clone(), msg));
        } else {
            rng.fill_bytes(&mut msg);
            inputs.push((Class::Right, random_key(rng), msg));
        }
    }
    for (class, k, msg) in inputs {
        runner.run_one(class, || core::hint::black_box(sign(&k, &msg)));
    }
}

/// Tag comparison: equal tags against tags that differ in the first byte.
/// A comparison that stops early would be faster for the second class.
fn tag_compare_equal_vs_first_byte(runner: &mut CtRunner, rng: &mut BenchRng) {
    let mut inputs = Vec::with_capacity(SAMPLES * 10);
    for _ in 0..SAMPLES * 10 {
        let mut a = [0u8; TAG_LEN];
        rng.fill_bytes(&mut a);
        let mut b = a;
        let class = if rng.random::<bool>() {
            Class::Left
        } else {
            b[0] ^= 0x80;
            Class::Right
        };
        inputs.push((class, a, b));
    }
    for (class, a, b) in inputs {
        runner.run_one(class, || core::hint::black_box(eq_bytes(&a, &b)));
    }
}

/// AEAD open with a forged tag: wrong in the first byte against wrong in
/// the last byte. Both are rejected; a compare that stops at the first
/// difference would reject the first class faster. (Valid against invalid
/// is not compared: a valid tag is followed by decryption, and whether the
/// tag was valid is the public result anyway.)
fn aead_open_forged_first_vs_last_byte(runner: &mut CtRunner, rng: &mut BenchRng) {
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    let mut msg = [0u8; 64];
    rng.fill_bytes(&mut msg);
    let mut ct = msg;
    let tag = qoima_crypto::aead::chacha20poly1305_seal(&key, &nonce, b"", &mut ct).unwrap();
    let mut inputs = Vec::with_capacity(SAMPLES * 2);
    for _ in 0..SAMPLES * 2 {
        let mut t = tag;
        let class = if rng.random::<bool>() {
            t[0] ^= 1;
            Class::Left
        } else {
            t[TAG_LEN - 1] ^= 1;
            Class::Right
        };
        inputs.push((class, t));
    }
    for (class, t) in inputs {
        runner.run_one(class, || {
            let mut buf = ct;
            core::hint::black_box(chacha20poly1305_open(&key, &nonce, b"", &mut buf, &t))
        });
    }
}

/// Control for the bench above: both classes get the same forged tag, so
/// any |t| it reaches is the bias of the harness and the machine at that
/// sample count, not a property of the code.
fn aead_open_control_identical_classes(runner: &mut CtRunner, rng: &mut BenchRng) {
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    let mut msg = [0u8; 64];
    rng.fill_bytes(&mut msg);
    let mut ct = msg;
    let mut tag = qoima_crypto::aead::chacha20poly1305_seal(&key, &nonce, b"", &mut ct).unwrap();
    tag[0] ^= 1;
    let mut inputs = Vec::with_capacity(SAMPLES * 2);
    for _ in 0..SAMPLES * 2 {
        let class = if rng.random::<bool>() { Class::Left } else { Class::Right };
        inputs.push((class, tag));
    }
    for (class, t) in inputs {
        runner.run_one(class, || {
            let mut buf = ct;
            core::hint::black_box(chacha20poly1305_open(&key, &nonce, b"", &mut buf, &t))
        });
    }
}

ctbench_main!(
    scalar_mul_fixed_vs_random,
    ecdsa_sign_fixed_vs_random,
    tag_compare_equal_vs_first_byte,
    aead_open_forged_first_vs_last_byte,
    aead_open_control_identical_classes
);
