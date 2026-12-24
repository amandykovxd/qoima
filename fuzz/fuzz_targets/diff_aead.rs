//! ChaCha20-Poly1305 and XChaCha20-Poly1305 against RustCrypto: same
//! ciphertext and tag, and both reject the same forgeries.
#![no_main]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 24 + 2 {
        return;
    }
    let key: [u8; 32] = data[..32].try_into().unwrap();
    let nonce24: [u8; 24] = data[32..56].try_into().unwrap();
    let aad_len = data[56] as usize;
    let mode = data[57];
    let rest = &data[58..];
    let aad_len = aad_len.min(rest.len());
    let (aad, msg) = rest.split_at(aad_len);

    // Encrypt with both and compare.
    let nonce12: [u8; 12] = nonce24[..12].try_into().unwrap();
    let c = chacha20poly1305::ChaCha20Poly1305::new(&key.into());
    let theirs = c.encrypt(&nonce12.into(), Payload { msg, aad }).unwrap();
    let mut buf = msg.to_vec();
    let tag = qoima_crypto::aead::chacha20poly1305_seal(&key, &nonce12, aad, &mut buf).unwrap();
    buf.extend_from_slice(&tag);
    assert_eq!(buf, theirs);

    let xc = chacha20poly1305::XChaCha20Poly1305::new(&key.into());
    let xtheirs = xc.encrypt(&nonce24.into(), Payload { msg, aad }).unwrap();
    let mut xbuf = msg.to_vec();
    let xtag = qoima_crypto::aead::xchacha20poly1305_seal(&key, &nonce24, aad, &mut xbuf).unwrap();
    xbuf.extend_from_slice(&xtag);
    assert_eq!(xbuf, xtheirs);

    // Treat `msg` as a candidate ciphertext||tag and decrypt with both.
    if msg.len() >= 16 {
        let theirs = if mode & 1 == 0 {
            c.decrypt(&nonce12.into(), Payload { msg, aad }).ok()
        } else {
            xc.decrypt(&nonce24.into(), Payload { msg, aad }).ok()
        };
        let (ct, tg) = msg.split_at(msg.len() - 16);
        let mut ct = ct.to_vec();
        let tg: [u8; 16] = tg.try_into().unwrap();
        let ours = if mode & 1 == 0 {
            qoima_crypto::aead::chacha20poly1305_open(&key, &nonce12, aad, &mut ct, &tg)
        } else {
            qoima_crypto::aead::xchacha20poly1305_open(&key, &nonce24, aad, &mut ct, &tg)
        };
        assert_eq!(ours.is_ok(), theirs.is_some());
        if let Some(p) = theirs {
            assert_eq!(ct, p);
        }
    }
});
