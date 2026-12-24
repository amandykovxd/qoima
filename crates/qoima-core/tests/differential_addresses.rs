//! Differential property tests for scripts, addresses and descriptor
//! checksums against rust-bitcoin 0.32 and miniscript.
//!
//! `QOIMA_DIFF_SCALE` multiplies the case counts.

use proptest::prelude::*;
use qoima_core::network::Network;
use qoima_core::{address, descriptor};

fn cfg(cases: u32) -> ProptestConfig {
    let scale: u32 = std::env::var("QOIMA_DIFF_SCALE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    ProptestConfig { cases: cases * scale, failure_persistence: None, ..ProptestConfig::default() }
}

fn arb_script() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..60),
        any::<[u8; 20]>().prop_map(|h| qoima_core::script::p2pkh(&h)),
        any::<[u8; 20]>().prop_map(|h| qoima_core::script::p2sh(&h)),
        (0u8..=16, proptest::collection::vec(any::<u8>(), 0..45)).prop_map(|(v, p)| {
            let mut s = vec![if v == 0 { 0 } else { 0x50 + v }, p.len() as u8];
            s.extend(p);
            s
        }),
        proptest::collection::vec(any::<u8>(), 0..40).prop_map(|d| {
            let mut s = vec![0x6a];
            s.extend(d);
            s
        }),
    ]
}

proptest! {
    #![proptest_config(cfg(512))]

    #[test]
    fn address_from_script_matches(spk in arb_script(), net in 0usize..4) {
        let (ours_net, btc_net) = [
            (Network::Bitcoin, bitcoin::Network::Bitcoin),
            (Network::Testnet, bitcoin::Network::Testnet),
            (Network::Signet, bitcoin::Network::Signet),
            (Network::Regtest, bitcoin::Network::Regtest),
        ][net];
        let theirs = bitcoin::Address::from_script(&bitcoin::ScriptBuf::from_bytes(spk.clone()), btc_net)
            .ok()
            .map(|a| a.to_string());
        let ours = address::from_script(&spk, ours_net);
        prop_assert_eq!(&ours, &theirs);
        if let Some(a) = ours {
            prop_assert_eq!(address::to_script(&a, ours_net).unwrap(), spk);
        }
    }

    /// Valid addresses with one character changed, flipped case, or cut.
    #[test]
    fn address_parse_agrees(spk in arb_script(), pos in any::<usize>(), c in "[02-9ac-hj-np-zAC-HJ-NP-Z]", mode in 0u8..3) {
        let Some(addr) = address::from_script(&spk, Network::Bitcoin) else { return Ok(()) };
        let mut chars: Vec<char> = addr.chars().collect();
        let i = pos % chars.len();
        match mode {
            0 => chars[i] = c.chars().next().unwrap(),
            1 => chars[i] = if chars[i].is_ascii_lowercase() { chars[i].to_ascii_uppercase() } else { chars[i].to_ascii_lowercase() },
            _ => chars.truncate(i),
        }
        let s: String = chars.into_iter().collect();
        let ours = address::to_script(&s, Network::Bitcoin).ok();
        let theirs = s.parse::<bitcoin::Address<_>>().ok()
            .and_then(|a| a.require_network(bitcoin::Network::Bitcoin).ok())
            .map(|a| a.script_pubkey().into_bytes());
        prop_assert_eq!(ours, theirs, "{}", s);
    }

    #[test]
    fn descriptor_checksum_matches(s in "[0-9()\\[\\],'/*a-zA-Z@:$%{}&+.;<=>?!^_|~`#\"\\\\ -]{0,60}") {
        let theirs = miniscript::descriptor::checksum::desc_checksum(&s).ok();
        prop_assert_eq!(descriptor::checksum(&s), theirs);
    }

}
