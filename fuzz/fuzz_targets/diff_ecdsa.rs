//! ECDSA against libsecp256k1: identical RFC 6979 signatures, and the same
//! verification verdict for arbitrary DER input (Bitcoin low-S rule).
#![no_main]

use libfuzzer_sys::fuzz_target;
use qoima_crypto::secp256k1 as ours;

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let k: [u8; 32] = data[..32].try_into().unwrap();
    let msg: [u8; 32] = data[32..64].try_into().unwrap();
    let der = &data[64..];

    let o = ours::SecretKey::from_bytes(&k);
    let t = secp256k1::SecretKey::from_secret_bytes(k);
    assert_eq!(o.is_ok(), t.is_ok());
    let (Ok(o), Ok(t)) = (o, t) else { return };

    let opk = o.public_key();
    let tpk = secp256k1::PublicKey::from_secret_key(&t);
    assert_eq!(opk.serialize(), tpk.serialize());

    let os = ours::sign(&o, &msg);
    let ts = secp256k1::ecdsa::sign(secp256k1::Message::from_digest(msg), &t);
    assert_eq!(os.to_compact(), ts.serialize_compact());

    let theirs = secp256k1::ecdsa::Signature::from_der(der)
        .map(|s| secp256k1::ecdsa::verify(&s, secp256k1::Message::from_digest(msg), &tpk).is_ok())
        .unwrap_or(false);
    let mine = ours::Signature::from_der(der).map(|s| ours::verify_low_s(&opk, &msg, &s)).unwrap_or(false);
    assert_eq!(mine, theirs);
});
