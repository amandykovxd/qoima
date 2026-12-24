//! Differential tests against established implementations, which are
//! dev-dependencies only:
//!
//! * `ur` (Rust port of the Blockchain Commons reference): Bytewords,
//!   fountain parts and UR text must match byte for byte, and each side
//!   must decode what the other encodes.
//! * `qrcode`: for the same data, version and level, one of our eight
//!   masked symbols must equal its symbol module for module.
//! * `rqrr`: every symbol we make must decode back to the input, from the
//!   module grid and from a rendered image.
//!
//! `QOIMA_DIFF_SCALE` multiplies the case counts.

use proptest::prelude::*;
use qoima_transport::bytewords::{self, Style};
use qoima_transport::fountain;
use qoima_transport::qr::{self, EcLevel, Mode, Options, QrCode};
use qoima_transport::ur;

fn cfg(base: u32) -> ProptestConfig {
    let scale: u32 = std::env::var("QOIMA_DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    ProptestConfig { cases: base * scale, ..ProptestConfig::default() }
}

fn their_style(s: Style) -> ::ur::bytewords::Style {
    match s {
        Style::Standard => ::ur::bytewords::Style::Standard,
        Style::Uri => ::ur::bytewords::Style::Uri,
        Style::Minimal => ::ur::bytewords::Style::Minimal,
    }
}

fn ec_levels() -> impl Strategy<Value = EcLevel> {
    prop_oneof![Just(EcLevel::Low), Just(EcLevel::Medium), Just(EcLevel::Quartile), Just(EcLevel::High)]
}

fn their_ec(e: EcLevel) -> qrcode::EcLevel {
    match e {
        EcLevel::Low => qrcode::EcLevel::L,
        EcLevel::Medium => qrcode::EcLevel::M,
        EcLevel::Quartile => qrcode::EcLevel::Q,
        EcLevel::High => qrcode::EcLevel::H,
    }
}

/// Byte capacity of a version and level in byte mode.
fn byte_capacity(ver: usize, ec: EcLevel) -> usize {
    let bits = qr::data_codewords(ver, ec) * 8 - 4 - if ver <= 9 { 8 } else { 16 };
    bits / 8
}

fn rqrr_grid(q: &QrCode) -> Vec<u8> {
    let grid = rqrr::SimpleGrid::from_func(q.size(), |x, y| q.get(x, y));
    let mut out = Vec::new();
    let meta = rqrr::Grid::new(grid).decode_to(&mut out).expect("rqrr decodes our symbol");
    assert_eq!(meta.version.0, q.version() as usize);
    assert_eq!(meta.mask as u8, q.mask());
    out
}

proptest! {
    #![proptest_config(cfg(64))]

    #[test]
    fn bytewords_match_ur(data in proptest::collection::vec(any::<u8>(), 0..300),
                          style in prop_oneof![Just(Style::Standard), Just(Style::Uri), Just(Style::Minimal)]) {
        let ours = bytewords::encode(&data, style);
        let theirs = ::ur::bytewords::encode(&data, their_style(style));
        prop_assert_eq!(&ours, &theirs);
        prop_assert_eq!(bytewords::decode(&theirs, style).unwrap(), data.clone());
        prop_assert_eq!(::ur::bytewords::decode(&ours, their_style(style)).unwrap(), data);
    }

    #[test]
    fn single_part_ur_matches(data in proptest::collection::vec(any::<u8>(), 1..500)) {
        let ours = ur::encode("crypto-psbt", &data);
        let theirs = ::ur::encode(&data, &::ur::Type::Custom("crypto-psbt"));
        prop_assert_eq!(&ours, &theirs);
        let (kind, payload) = ::ur::decode(&ours).unwrap();
        prop_assert_eq!(kind, ::ur::ur::Kind::SinglePart);
        prop_assert_eq!(payload, data);
    }

    #[test]
    fn multi_part_ur_matches(data in proptest::collection::vec(any::<u8>(), 21..3000),
                             max in 20usize..400, extra in 0usize..30) {
        let mut ours = ur::Encoder::new("crypto-psbt", &data, max);
        prop_assume!(!ours.is_single_part());
        let mut theirs = ::ur::Encoder::new(&data, max, "crypto-psbt").unwrap();
        prop_assert_eq!(ours.seq_len(), theirs.fragment_count());
        for _ in 0..ours.seq_len() + extra {
            prop_assert_eq!(ours.next_part(), theirs.next_part().unwrap());
        }
    }

    #[test]
    fn each_side_decodes_the_other(data in proptest::collection::vec(any::<u8>(), 21..3000),
                                   max in 20usize..400, skip in 0usize..5, seed in any::<u64>()) {
        // Drop some frames, as a camera would, and start mid-sequence.
        let mut theirs = ::ur::Encoder::new(&data, max, "crypto-psbt").unwrap();
        let mut ours = ur::Decoder::new();
        let mut rng = seed;
        let mut n = 0;
        while !ours.is_complete() {
            let part = theirs.next_part().unwrap();
            rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            n += 1;
            if n > skip && (rng >> 62) != 0 {
                ours.receive(&part).unwrap();
            }
            prop_assert!(n < 20 * (data.len() / 10 + 10), "did not finish");
        }
        let (t, m) = ours.result().unwrap().unwrap();
        prop_assert_eq!(t, "crypto-psbt");
        prop_assert_eq!(m, &data[..]);

        let mut enc = ur::Encoder::new("crypto-psbt", &data, max);
        if enc.is_single_part() {
            // The ur crate's Decoder takes multi-part URs only.
            let (_, payload) = ::ur::decode(&enc.next_part()).unwrap();
            prop_assert_eq!(payload, data);
            return Ok(());
        }
        let mut dec = ::ur::Decoder::default();
        let mut n = 0;
        while !dec.complete() {
            let part = enc.next_part();
            n += 1;
            if n > skip {
                dec.receive(&part).unwrap();
            }
            prop_assert!(n < 20 * (data.len() / 10 + 10), "did not finish");
        }
        prop_assert_eq!(dec.message().unwrap().unwrap(), data);
    }

    #[test]
    fn fountain_parts_match_ur(data in proptest::collection::vec(any::<u8>(), 21..2000), max in 20usize..300) {
        // Same fragment choice and same mixed data, part by part.
        let mut ours = fountain::Encoder::new(&data, max, fountain::DEFAULT_MIN_FRAGMENT_LEN);
        let mut theirs = ::ur::fountain::Encoder::new(&data, max).unwrap();
        let chooser = fountain::FragmentChooser::new(ours.seq_len(), qoima_transport::crc32::crc32(&data));
        for _ in 0..ours.seq_len() * 2 {
            let (a, b) = (ours.next_part(), theirs.next_part());
            let mut their_indexes = b.indexes();
            their_indexes.sort_unstable();
            prop_assert_eq!(chooser.choose(a.seq_num), their_indexes);
            prop_assert_eq!(&a.data[..], b.data());
        }
    }
}

proptest! {
    #![proptest_config(cfg(16))]

    #[test]
    fn qr_symbols_match_qrcode(ver in 1usize..=40, ec in ec_levels(), fill in any::<u64>()) {
        let cap = byte_capacity(ver, ec);
        let len = (fill as usize % cap).max(1);
        let data: Vec<u8> = (0..len).map(|i| (fill.rotate_left(i as u32 % 64) as u8) ^ i as u8).collect();
        let mut bits = qrcode::bits::Bits::new(qrcode::Version::Normal(ver as i16));
        bits.push_byte_data(&data).unwrap();
        bits.push_terminator(their_ec(ec)).unwrap();
        let theirs = qrcode::QrCode::with_bits(bits, their_ec(ec)).unwrap();
        let their_modules: Vec<bool> = theirs.to_colors().iter().map(|c| *c == qrcode::Color::Dark).collect();
        let opts = Options { ec, min_version: ver as u8, max_version: ver as u8, mask: None };
        let auto = QrCode::encode(&data, Mode::Byte, opts).unwrap();
        prop_assert_eq!(auto.version() as usize, ver);
        let mut matched = None;
        for m in 0..8u8 {
            let q = QrCode::encode(&data, Mode::Byte, Options { mask: Some(m), ..opts }).unwrap();
            let ours: Vec<bool> = (0..q.size() * q.size()).map(|i| q.get(i % q.size(), i / q.size())).collect();
            if ours == their_modules {
                matched = Some(m);
            }
            prop_assert_eq!(rqrr_grid(&q), data.clone());
        }
        prop_assert!(matched.is_some(), "no mask reproduces the qrcode symbol");
    }

    #[test]
    fn qr_alphanumeric_urs_decode(data in proptest::collection::vec(any::<u8>(), 1..600), ec in ec_levels()) {
        let text = ur::encode("crypto-psbt", &data).to_uppercase();
        let opts = Options { ec, ..Options::default() };
        match QrCode::encode_text(&text, opts) {
            Ok(q) => {
                let back = rqrr_grid(&q);
                prop_assert_eq!(String::from_utf8(back).unwrap(), text.clone());
                // Alphanumeric is never larger than byte mode.
                if let Ok(b) = QrCode::encode(text.as_bytes(), Mode::Byte, opts) {
                    prop_assert!(q.version() <= b.version());
                }
            }
            Err(e) => prop_assert_eq!(e, qr::QrError::TooLong),
        }
    }
}

#[test]
fn every_version_and_level_decodes_at_capacity() {
    for ver in 1..=40usize {
        for ec in [EcLevel::Low, EcLevel::Medium, EcLevel::Quartile, EcLevel::High] {
            let cap = byte_capacity(ver, ec);
            let data: Vec<u8> = (0..cap).map(|i| (i * 7 + ver) as u8).collect();
            let opts = Options { ec, min_version: ver as u8, max_version: ver as u8, mask: None };
            let q = QrCode::encode(&data, Mode::Byte, opts).unwrap();
            assert_eq!(rqrr_grid(&q), data, "version {ver} {ec:?}");
            let over = vec![0u8; cap + 1];
            assert_eq!(QrCode::encode(&over, Mode::Byte, opts), Err(qr::QrError::TooLong));
        }
    }
}

#[test]
fn rendered_symbols_are_found_in_an_image() {
    // Draw the symbol at 4 pixels per module with a quiet zone and let
    // rqrr find it the way it would in a camera frame.
    for (len, ec) in [(20usize, EcLevel::Medium), (300, EcLevel::Low), (1200, EcLevel::Low)] {
        let text = ur::encode("crypto-psbt", &vec![0x5a; len]).to_uppercase();
        let q = QrCode::encode_text(&text, Options { ec, ..Options::default() }).unwrap();
        let scale = 4;
        let border = 4;
        let w = (q.size() + 2 * border) * scale;
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(w, w, |x, y| {
            let (mx, my) = (x / scale, y / scale);
            let dark = mx >= border && my >= border && q.get(mx - border, my - border);
            if dark { 0 } else { 255 }
        });
        let mut grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "version {}", q.version());
        let (_, content) = grids.remove(0).decode().unwrap();
        assert_eq!(content, text);
    }
}
