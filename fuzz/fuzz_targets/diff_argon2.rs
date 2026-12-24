//! Argon2id against the RustCrypto argon2 crate, with small parameters.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let lanes = 1 + (data[0] % 3) as u32;
    let m = 8 * lanes + (data[1] % 32) as u32;
    let t = 1 + (data[2] % 3) as u32;
    let tag_len = 4 + (data[3] % 80) as usize;
    let rest = &data[8..];
    let cut = |i: u8, s: &[u8]| (i as usize % (s.len() + 1)).min(s.len());
    let (pw, rest) = rest.split_at(cut(data[4], rest));
    let (salt, rest) = rest.split_at(cut(data[5], rest));
    let (secret, ad) = rest.split_at(cut(data[6], rest).min(32));
    let ad = &ad[..ad.len().min(32)];

    let params = qoima_crypto::argon2::Params { m_cost: m, t_cost: t, lanes };
    let mut ours = vec![0u8; tag_len];
    let r = qoima_crypto::argon2::argon2id_alloc(&params, pw, salt, secret, ad, &mut ours);

    let mut b = argon2::ParamsBuilder::new();
    b.m_cost(m).t_cost(t).p_cost(lanes).output_len(tag_len).data(argon2::AssociatedData::new(ad).unwrap());
    let p = b.build().unwrap();
    let a = argon2::Argon2::new_with_secret(secret, argon2::Algorithm::Argon2id, argon2::Version::V0x13, p).unwrap();
    let mut theirs = vec![0u8; tag_len];
    let tr = a.hash_password_into(pw, salt, &mut theirs);
    assert_eq!(r.is_ok(), tr.is_ok(), "salt len {}", salt.len());
    if r.is_ok() {
        assert_eq!(ours, theirs);
    }
});
