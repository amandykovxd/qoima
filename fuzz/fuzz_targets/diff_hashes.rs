//! SHA-256, SHA-512, RIPEMD-160, BLAKE2b and HMAC against RustCrypto, with
//! the input also fed in two pieces to exercise buffering.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_crypto::HashFunction;

fuzz_target!(|data: &[u8]| {
    use sha2::Digest;
    let split = data.first().map(|b| *b as usize % (data.len() + 1)).unwrap_or(0);

    let theirs = sha2::Sha256::digest(data);
    let mut h = qoima_crypto::sha256::Sha256::new();
    h.update(&data[..split]);
    h.update(&data[split..]);
    assert_eq!(h.finalize().as_slice(), theirs.as_slice());

    let theirs = sha2::Sha512::digest(data);
    let mut h = qoima_crypto::sha512::Sha512::new();
    h.update(&data[..split]);
    h.update(&data[split..]);
    assert_eq!(h.finalize().as_slice(), theirs.as_slice());

    let theirs = ripemd::Ripemd160::digest(data);
    assert_eq!(qoima_crypto::ripemd160::ripemd160(data).as_slice(), theirs.as_slice());

    let theirs = blake2::Blake2b512::digest(data);
    let mut ours = [0u8; 64];
    let mut b = qoima_crypto::blake2b::Blake2b::new(64).unwrap();
    b.update(&data[..split]);
    b.update(&data[split..]);
    b.finalize_into(&mut ours);
    assert_eq!(ours.as_slice(), theirs.as_slice());

    use hmac::{KeyInit, Mac};
    let (key, msg) = data.split_at(split);
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(msg);
    assert_eq!(qoima_crypto::hmac::hmac_sha256(key, msg).as_slice(), m.finalize().into_bytes().as_slice());
    let mut m = <hmac::Hmac<sha2::Sha512> as KeyInit>::new_from_slice(key).unwrap();
    m.update(msg);
    assert_eq!(qoima_crypto::hmac::hmac_sha512(key, msg).as_slice(), m.finalize().into_bytes().as_slice());
});
