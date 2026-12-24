//! Test vectors from the Blockchain Commons specifications, copied
//! verbatim: BCR-2020-005 (UR), BCR-2020-010 (crypto-output), BCR-2020-012
//! (Bytewords), BCR-2020-015 (crypto-account) and BCR-2024-001 (multi-part
//! UR, in `vectors/mur.json`).

use qoima_core::Network;
use qoima_core::account::Account as Bip84;
use qoima_core::bip39::Mnemonic;
use qoima_transport::bytewords::{self, Style};
use qoima_transport::crc32::crc32;
use qoima_transport::fountain::{self, Decoder, Encoder, FragmentChooser, Part, Sampler};
use qoima_transport::registry::{self, Account, Output, PathComponent, Script};
use qoima_transport::ur::{self, Parsed};
use qoima_transport::xoshiro::Xoshiro256;
use serde_json::Value;

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn mur() -> Value {
    serde_json::from_str(include_str!("vectors/mur.json")).unwrap()
}

fn ints(v: &Value) -> Vec<u64> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect()
}

/// One line per group of vectors, read by tools/report.
fn tally(area: &str, source: &str, passed: usize) {
    eprintln!("QOIMA-TALLY|{area}|{source}|{passed}");
}

fn wolf_message(len: usize) -> Vec<u8> {
    Xoshiro256::from_seed(b"Wolf").next_data(len)
}

#[test]
fn bytewords_spec_vector() {
    let body = h("d99d6ca20150c7098580125e2ab0981253468b2dbc5202c11947da");
    assert_eq!(crc32(&body), 0xc904_f40b);
    let standard = "tuna next jazz oboe acid good slot axis limp lava brag holy door puff monk brag guru frog luau \
                    drop roof grim also safe chef fuel twin solo aqua work bald";
    let minimal = "tantjzoeadgdstaslplabghydrpfmkbggufgludprfgmaosecffltnsoaawkbd";
    assert_eq!(bytewords::encode(&body, Style::Standard), standard);
    assert_eq!(bytewords::encode(&body, Style::Uri), standard.replace(' ', "-"));
    assert_eq!(bytewords::encode(&body, Style::Minimal), minimal);
    assert_eq!(bytewords::decode(standard, Style::Standard).unwrap(), body);
    assert_eq!(bytewords::decode(&standard.replace(' ', "-"), Style::Uri).unwrap(), body);
    assert_eq!(bytewords::decode(minimal, Style::Minimal).unwrap(), body);
    assert_eq!(bytewords::decode(&minimal.to_uppercase(), Style::Minimal).unwrap(), body);
    tally("Bytewords", "BCR-2020-012", 7);
}

#[test]
fn crc32_vectors() {
    let v = mur();
    assert_eq!(format!("{:08x}", crc32(b"Wolf")), v["crc32_wolf"].as_str().unwrap());
    tally("CRC-32", "BCR-2024-001", 1);
}

#[test]
fn xoshiro_vectors() {
    let v = mur();
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..100).map(|_| r.next_u64() % 100).collect();
    assert_eq!(got, ints(&v["rng_wolf_mod100"]));
    let mut r = Xoshiro256::from_crc32(crc32(b"Wolf"));
    let got: Vec<u64> = (0..100).map(|_| r.next_u64() % 100).collect();
    assert_eq!(got, ints(&v["rng_crc32_wolf_mod100"]));
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..100).map(|_| r.next_int(1, 10)).collect();
    assert_eq!(got, ints(&v["rng_wolf_int_1_10"]));
    // BCR-2024-001 "Buffer XOR" vector.
    let mut r = Xoshiro256::from_seed(b"Wolf");
    assert_eq!(hex::encode(r.next_data(10)), "916ec65cf77cadf55cd7");
    assert_eq!(hex::encode(r.next_data(10)), "f9cda1a1030026ddd42e");
    tally("Xoshiro256**", "BCR-2024-001", 302);
}

#[test]
fn sampler_vector() {
    let v = mur();
    let s = Sampler::new(&[1.0, 2.0, 4.0, 8.0]);
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..500).map(|_| s.next(&mut r) as u64).collect();
    assert_eq!(got, ints(&v["sampler_1_2_4_8"]));
    tally("Alias sampler", "BCR-2024-001", 500);
}

#[test]
fn fragment_length_vectors() {
    assert_eq!(fountain::nominal_fragment_len(12_345, 1_005, 1_955), 1_764);
    assert_eq!(fountain::nominal_fragment_len(12_345, 1_005, 30_000), 12_345);
    tally("Fragment length", "BCR-2024-001", 2);
}

#[test]
fn partition_vector() {
    let v = mur();
    let message = wolf_message(1024);
    let len = fountain::nominal_fragment_len(message.len(), 10, 100);
    let fragments: Vec<String> = fountain::partition(&message, len).iter().map(hex::encode).collect();
    let expected: Vec<String> =
        v["partition_1024_10_100"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect();
    assert_eq!(fragments, expected);
    tally("Partition", "BCR-2024-001", 11);
}

#[test]
fn degree_vector() {
    let v = mur();
    let message = wolf_message(1024);
    let len = fountain::nominal_fragment_len(message.len(), 10, 100);
    let n = fountain::partition(&message, len).len();
    let chooser = FragmentChooser::new(n, 0);
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..1000).map(|_| chooser.degree(&mut r) as u64).collect();
    assert_eq!(got, ints(&v["degrees_1024"]));
    tally("Degree chooser", "BCR-2024-001", 1000);
}

#[test]
fn shuffle_vector() {
    let v = mur();
    let values: Vec<u64> = (1..=10).collect();
    for (count, expected) in (1..=10).zip(v["shuffle_wolf"].as_array().unwrap()) {
        let mut r = Xoshiro256::from_seed(b"Wolf");
        assert_eq!(fountain::shuffled(&values, &mut r, count), ints(expected));
    }
    tally("Shuffle", "BCR-2024-001", 10);
}

#[test]
fn fragment_chooser_vector() {
    let v = mur();
    let message = wolf_message(1024);
    let len = fountain::nominal_fragment_len(message.len(), 10, 100);
    let n = fountain::partition(&message, len).len();
    let chooser = FragmentChooser::new(n, crc32(&message));
    for (seq, expected) in (1..=50u32).zip(v["fragment_chooser_1024"].as_array().unwrap()) {
        let got: Vec<u64> = chooser.choose(seq).iter().map(|i| *i as u64).collect();
        assert_eq!(got, ints(expected), "part {seq}");
    }
    tally("Fragment chooser", "BCR-2024-001", 50);
}

#[test]
fn part_cbor_vector() {
    let p = Part { seq_num: 12, seq_len: 8, message_len: 100, checksum: 0x1234_5678, data: vec![1, 5, 3, 3, 5] };
    assert_eq!(hex::encode(p.to_cbor()), "850c0818641a12345678450105030305");
    // The vector's lengths are not consistent with each other (8
    // fragments of 5 bytes cannot hold 100), which the decoder checks.
    assert_eq!(Part::from_cbor(&p.to_cbor()), Err(fountain::FountainError::InvalidPart));
    tally("Fountain part CBOR", "BCR-2024-001", 1);
}

#[test]
fn encoder_vector() {
    let v = mur();
    let message = wolf_message(256);
    let mut enc = Encoder::new(&message, 30, 10);
    let got: Vec<String> = (0..20).map(|_| hex::encode(enc.next_part().to_cbor())).collect();
    let expected: Vec<String> =
        v["encoder_cbor_256_30"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_owned()).collect();
    assert_eq!(got, expected);
    tally("Fountain encoder", "BCR-2024-001", 20);
}

#[test]
fn encoder_is_complete_after_seq_len_parts() {
    let message = wolf_message(256);
    let mut enc = Encoder::new(&message, 30, 10);
    let mut n = 0;
    while !enc.is_complete() {
        enc.next_part();
        n += 1;
    }
    assert_eq!(n, enc.seq_len());
}

#[test]
fn decoder_vector() {
    // BCR-2024-001 testDecoder: 32767 bytes, fragments of at most 1000,
    // starting at part 101 so every part is mixed.
    let message = wolf_message(32_767);
    let mut enc = Encoder::new(&message, 1000, 10);
    for _ in 0..100 {
        enc.next_part();
    }
    let mut dec = Decoder::new();
    let mut parts = 0;
    while !dec.is_complete() {
        dec.receive(&enc.next_part()).unwrap();
        parts += 1;
        assert!(parts < 1000, "decoder did not finish");
    }
    assert_eq!(dec.result().unwrap().as_ref().unwrap(), &message);
    tally("Fountain decoder", "BCR-2024-001", 1);
}

#[test]
fn ur_spec_examples() {
    let cbor = h("a10150c7098580125e2ab0981253468b2dbc52");
    let text = "ur:seed/oyadgdstaslplabghydrpfmkbggufgludprfgmamdpwmox";
    assert_eq!(ur::encode("seed", &cbor), text);
    assert_eq!(ur::decode(text).unwrap(), ("seed".to_owned(), cbor.clone()));
    assert_eq!(ur::decode(&text.to_uppercase()).unwrap(), ("seed".to_owned(), cbor));

    let long = "ur:seed/oyadhdeynteelblrcygldwvarflojtcywyjytpdkfwprylienshnjnpluypmamtkmybsjkspvseesawmrltdlnlgkplfb\
                kqzzoglfeoyaegslobemohs";
    assert!(ur::decode(long).is_ok());

    let part = "ur:seed/1-3/lpadaxcsencylobemohsgmoyadhdeynteelblrcygldwvarflojtcywyjydmylgdsa";
    match ur::parse(part).unwrap() {
        Parsed::Multi { ur_type, part } => {
            assert_eq!(ur_type, "seed");
            assert_eq!((part.seq_num, part.seq_len), (1, 3));
        }
        other => panic!("{other:?}"),
    }
    tally("UR", "BCR-2020-005", 4);
}

const ACCOUNT_HEX: &str = "a2011a37b5eed40287d90134d90193d9012fa403582103eb3e2863911826374de86c231a4b76f0b89dfa174afb78d7f478199884d9dd320458206456a5df2db0f6d9af72b2a1af4b25f45200ed6fcc29c3440b311d4796b70b5b06d90130a20186182cf500f500f5021a37b5eed4081a99f9cdf7d90134d90190d90194d9012fa403582102c7e4823730f6ee2cf864e2c352060a88e60b51a84e89e4c8c75ec22590ad6b690458209d2f86043276f9251a4a4f577166a5abeb16b6ec61e226b5b8fa11038bfda42d06d90130a201861831f500f500f5021a37b5eed4081aa80f7cdbd90134d90194d9012fa403582103fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f04582072ede7334d5acf91c6fda622c205199c595a31f9218ed30792d301d5ee9e3a8806d90130a201861854f500f500f5021a37b5eed4081a0d5de1d7d90134d90190d9019ad9012fa4035821035ccd58b63a2cdc23d0812710603592e7457573211880cb59b1ef012e168e059a04582088d3299b448f87215d96b0c226235afc027f9e7dc700284f3e912a34daeb1a2306d90130a20182182df5021a37b5eed4081a37b5eed4d90134d90190d90191d9019ad9012fa4035821032c78ebfcabdac6d735a0820ef8732f2821b4fb84cd5d6b26526938f90c0507110458207953efe16a73e5d3f9f2d4c6e49bd88e22093bbd85be5a7e862a4b98a16e0ab606d90130a201881830f500f500f501f5021a37b5eed4081a59b69b2ad90134d90191d9019ad9012fa40358210260563ee80c26844621b06b74070baf0e23fb76ce439d0237e87502ebbd3ca3460458202fa0e41c9dc43dc4518659bfcef935ba8101b57dbc0812805dd983bc1d34b81306d90130a201881830f500f500f502f5021a37b5eed4081a59b69b2ad90134d90199d9012fa403582102bbb97cf9efa176b738efd6ee1d4d0fa391a973394fbc16e4c5e78e536cd14d2d0458204b4693e1f794206ed1355b838da24949a92b63d02e58910bf3bd3d9c242281e606d90130a201861856f500f500f5021a37b5eed4081acec7070c";

const ACCOUNT_UR: &str = "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";

fn shield_account() -> Bip84 {
    let m = Mnemonic::parse("shield group erode awake lock sausage cash glare wave crew flame glove").unwrap();
    let seed = m.to_seed("").unwrap();
    Bip84::from_seed(&seed.0, Network::Bitcoin, 0).unwrap()
}

#[test]
fn crypto_account_vector_decodes() {
    let (t, cbor) = ur::decode(ACCOUNT_UR).unwrap();
    assert_eq!(t, registry::CRYPTO_ACCOUNT);
    assert_eq!(cbor, h(ACCOUNT_HEX));
    let a = Account::from_cbor(&cbor).unwrap();
    assert_eq!(a.master_fingerprint, 0x37b5_eed4);
    let scripts: Vec<Vec<Script>> = a.outputs.iter().map(|o| o.scripts.clone()).collect();
    use Script::*;
    assert_eq!(
        scripts,
        vec![
            vec![Pkh],
            vec![Sh, Wpkh],
            vec![Wpkh],
            vec![Sh, Cosigner],
            vec![Sh, Wsh, Cosigner],
            vec![Wsh, Cosigner],
            vec![Tr]
        ]
    );
    // The wpkh entry is the BIP-84 account of the vector's seed.
    let wpkh = &a.outputs[2];
    let xpub = wpkh.key.to_xpub().unwrap();
    assert_eq!(
        xpub.to_base58(),
        "xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23"
    );
    assert_eq!(xpub, *shield_account().watch_only().xpub());
    // Encoding what we decoded gives the same bytes.
    assert_eq!(a.to_cbor(), cbor);
    tally("crypto-account", "BCR-2020-015", 1);
}

#[test]
fn crypto_account_export_matches_the_vector_entry() {
    let ours = Account::for_account(shield_account().watch_only());
    let cbor = ours.to_cbor();
    // Our export is the vector with only its wpkh entry.
    let entry = "d90134d90194d9012fa403582103fd433450b6924b4f7efdd5d1ed017d364be95ab2b592dc8bddb3b00c1c24f63f04582072ede7334d5acf91c6fda622c205199c595a31f9218ed30792d301d5ee9e3a8806d90130a201861854f500f500f5021a37b5eed4081a0d5de1d7";
    assert!(ACCOUNT_HEX.contains(entry));
    assert_eq!(hex::encode(&cbor), format!("a2011a37b5eed40281{entry}"));
    // And the crypto-output form is the same entry without tag 308.
    let out = Output::for_account(shield_account().watch_only()).to_cbor();
    assert_eq!(hex::encode(out), &entry[6..]);
    tally("crypto-account", "BCR-2020-015 (export)", 1);
}

#[test]
fn crypto_output_vector_with_children() {
    // BCR-2020-010 test vector 4: pkh with a partial origin and children 1/*.
    let hex = "d90193d9012fa503582102d2b36900396c9282fa14628566582f206a5dd0bcc8d5e892611806cafb0301f0045820637807030d55d01f9a0cb3a7839515d796bd07706386a6eddf06cc29a65a0e2906d90130a30186182cf500f500f5021ad34db33f030407d90130a1018401f480f4081a78412e3a";
    let text = "ur:crypto-output/taadmutaaddlonaxhdclaotdqdinaeesjzmolfzsbbidlpiyhddlcximhltirfsptlvsmohscsamsgzoaxadwtaahdcxiaksataxbtgotictnybnqdoslsmdbztsmtryatjoialnolweuramsfdtolhtbadtamtaaddyotadlncsdwykaeykaeykaocytegtqdfhaxaaattaaddyoyadlradwklawkaycyksfpdmftkiiozsfd";
    let (t, cbor) = ur::decode(text).unwrap();
    assert_eq!(t, registry::CRYPTO_OUTPUT);
    assert_eq!(cbor, h(hex));
    let o = Output::from_cbor(&cbor).unwrap();
    assert_eq!(o.scripts, vec![Script::Pkh]);
    let origin = o.key.origin.as_ref().unwrap();
    assert_eq!(origin.source_fingerprint, Some(0xd34d_b33f));
    assert_eq!(origin.depth, Some(4));
    assert_eq!(
        o.key.children.as_ref().unwrap().components,
        vec![PathComponent::Index { index: 1, hardened: false }, PathComponent::Wildcard { hardened: false }]
    );
    assert_eq!(o.key.parent_fingerprint, Some(2_017_537_594));
    assert_eq!(o.to_cbor(), cbor);
    tally("crypto-output", "BCR-2020-010", 1);
}

#[test]
fn crypto_output_with_a_bare_ec_key_is_unsupported() {
    // BCR-2020-010 test vector 1: pkh over a crypto-eckey, which qoima
    // has no use for.
    let text = "ur:crypto-output/taadmutaadeyoyaxhdclaoswaalbmwfpwekijndyfefzjtmdrtketphhktmngrlkwsfnospypsasrhhhjonnvwtsqzwljy";
    let (_, cbor) = ur::decode(text).unwrap();
    assert!(Output::from_cbor(&cbor).is_err());
    tally("crypto-output", "BCR-2020-010 (refused)", 1);
}
