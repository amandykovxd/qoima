//! The simulator's commands, driven through [`qoima_sim::run`] with
//! scripted input, against a data directory under the target directory.

use qoima_core::Network;
use qoima_core::account::{Account, Chain};
use qoima_core::bip39::Mnemonic;
use qoima_sim::{Io, SimError, run};
use qoima_transport::registry;
use qoima_transport::ur;
use std::path::{Path, PathBuf};

const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PIN: &str = "482916";

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("qoima-sim-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn sim(d: &Path, args: &[&str], input: &str) -> (Result<(), SimError>, String) {
    let mut full = vec!["--dir".to_string(), d.display().to_string(), "--no-qr".to_string()];
    full.extend(args.iter().map(|s| s.to_string()));
    let mut inp = input.as_bytes();
    let mut out = Vec::new();
    let r = run(&full, &mut Io::new(&mut inp, &mut out, false));
    (r, String::from_utf8(out).unwrap())
}

fn init(d: &Path) {
    let (r, out) = sim(d, &["init", "--restore", "--kdf", "test"], &format!("{WORDS}\n{PIN}\n{PIN}\n"));
    r.unwrap();
    assert!(out.contains("Set up for regtest, account 0, master fingerprint 73c5da0a."), "{out}");
}

fn regtest_account() -> Account {
    let seed = Mnemonic::parse(WORDS).unwrap().to_seed("").unwrap();
    Account::from_seed(&seed.0, Network::Regtest, 0).unwrap()
}

#[test]
fn init_receive_and_export() {
    let d = dir("receive");
    init(&d);
    let (r, out) = sim(&d, &["receive", "--index", "3"], &format!("{PIN}\n"));
    r.unwrap();
    let expected = regtest_account().watch_only().address(Chain::Receive, 3).unwrap();
    assert!(out.contains(&expected), "{out}");
    assert!(out.contains("Index: 3"));

    let (r, out) = sim(&d, &["export-account"], &format!("{PIN}\n"));
    r.unwrap();
    let line = out.lines().find(|l| l.starts_with("ur:crypto-account/")).expect("UR in output");
    let (t, cbor) = ur::decode(line).unwrap();
    assert_eq!(t, registry::CRYPTO_ACCOUNT);
    let a = registry::Account::from_cbor(&cbor).unwrap();
    assert_eq!(&a.outputs[0].key.to_xpub().unwrap(), regtest_account().watch_only().xpub());
    assert!(out.contains(&regtest_account().watch_only().multipath_descriptor()));

    // A second init is refused.
    let (r, _) = sim(&d, &["init", "--kdf", "test"], &format!("{PIN}\n{PIN}\n"));
    assert!(r.unwrap_err().0.contains("already set up"));
}

#[test]
fn new_wallet_shows_24_words() {
    let d = dir("new");
    let (r, out) = sim(&d, &["init", "--network", "signet", "--kdf", "test"], &format!("{PIN}\n{PIN}\n"));
    r.unwrap();
    let words: Vec<&str> = out
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()))
        .filter_map(|l| l.split_once(". ").map(|(_, w)| w))
        .collect();
    assert_eq!(words.len(), 24, "{out}");
    assert!(Mnemonic::parse(&words.join(" ")).is_ok());
    assert!(out.contains("Set up for signet"));
}

#[test]
fn mainnet_needs_its_own_flag() {
    let d = dir("mainnet");
    let (r, _) = sim(&d, &["init", "--network", "mainnet", "--kdf", "test"], "");
    assert!(r.unwrap_err().0.contains("--mainnet"));
    let (r, out) = sim(&d, &["init", "--mainnet", "--restore", "--kdf", "test"], &format!("{WORDS}\n{PIN}\n{PIN}\n"));
    r.unwrap();
    assert!(out.starts_with("WARNING: MAINNET"), "{out}");
    let (r, out) = sim(&d, &["receive"], &format!("{PIN}\n"));
    r.unwrap();
    assert!(out.contains("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"));
    assert!(out.contains("! MAINNET"));
}

#[test]
fn wrong_pins_count_down_and_wipe() {
    let d = dir("wipe");
    let (r, _) =
        sim(&d, &["init", "--restore", "--kdf", "test", "--max-failures", "3"], &format!("{WORDS}\n{PIN}\n{PIN}\n"));
    r.unwrap();
    let (r, _) = sim(&d, &["unlock"], "000000\n");
    assert!(r.unwrap_err().0.contains("2 attempt(s) left"));
    let (r, out) = sim(&d, &["unlock"], &format!("{PIN}\n"));
    r.unwrap();
    assert!(out.contains("PIN accepted"));
    for left in ["2", "1"] {
        let (r, _) = sim(&d, &["unlock"], "000000\n");
        assert!(r.unwrap_err().0.contains(&format!("{left} attempt(s) left")));
    }
    let (r, _) = sim(&d, &["unlock"], "000000\n");
    assert!(r.unwrap_err().0.contains("erased"));
    let (r, _) = sim(&d, &["unlock"], &format!("{PIN}\n"));
    assert!(r.unwrap_err().0.contains("not set up"));
}

#[test]
fn vault_add_list_show_remove() {
    let d = dir("vault");
    init(&d);
    let bank = format!("{PIN}\nSalary\nKaspi\nKZ86125KZT5004100100\n4400430012345678\nmain card\n");
    let (r, out) = sim(&d, &["vault", "add", "bank"], &bank);
    r.unwrap();
    assert!(out.contains("Added entry 1."));
    let (r, out) = sim(&d, &["vault", "add", "note"], &format!("{PIN}\nҚойма\nсәлем\n"));
    r.unwrap();
    assert!(out.contains("Added entry 2."));

    let (r, out) = sim(&d, &["vault", "list"], &format!("{PIN}\n"));
    r.unwrap();
    assert!(out.contains("1  bank      Salary") && out.contains("2  note      Қойма"), "{out}");

    let (r, out) = sim(&d, &["vault", "show", "1"], &format!("{PIN}\n"));
    r.unwrap();
    assert!(out.contains("Card: ************5678"), "{out}");
    assert!(!out.contains("4400430012345678"));
    let (r, out) = sim(&d, &["vault", "show", "1", "--reveal"], &format!("{PIN}\n"));
    r.unwrap();
    assert!(out.contains("Card: 4400430012345678"));

    let (r, _) = sim(&d, &["vault", "remove", "1"], &format!("{PIN}\nn\n"));
    assert!(r.is_err());
    let (r, _) = sim(&d, &["vault", "remove", "1"], &format!("{PIN}\ny\n"));
    r.unwrap();
    let (r, _) = sim(&d, &["vault", "show", "1"], &format!("{PIN}\n"));
    assert!(r.unwrap_err().0.contains("no entry"));

    // Nothing in the data directory contains the plaintext.
    for e in std::fs::read_dir(&d).unwrap() {
        let bytes = std::fs::read(e.unwrap().path()).unwrap();
        for needle in [&b"Kaspi"[..], b"KZ86125", "Қойма".as_bytes(), b"abandon"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        }
    }

    let (r, _) = sim(&d, &["wipe"], "no\n");
    assert!(r.is_err());
    let (r, out) = sim(&d, &["wipe"], "WIPE\n");
    r.unwrap();
    assert!(out.contains("Erased."));
}

#[test]
fn sign_refuses_garbage_and_unknown_ur_types() {
    let d = dir("sign");
    init(&d);
    let (r, _) = sim(&d, &["sign"], &format!("{PIN}\nnot base64 !!\n"));
    assert!(r.is_err());
    let acct_ur = ur::encode("crypto-account", &[0xa0]);
    let (r, _) = sim(&d, &["sign"], &format!("{PIN}\n{acct_ur}\n"));
    assert!(r.unwrap_err().0.contains("unexpected UR type"));
    let (r, _) = sim(&d, &["sign"], &format!("{PIN}\n"));
    assert!(r.unwrap_err().0.contains("no PSBT"));
}

#[test]
fn usage_and_unknown_commands() {
    let d = dir("usage");
    let (r, out) = sim(&d, &[], "");
    r.unwrap();
    assert!(out.contains("usage: qoima-sim"));
    let (r, _) = sim(&d, &["fly"], "");
    assert!(r.unwrap_err().0.contains("unknown command"));
    let (r, _) = sim(&d, &["receive", "--bogus"], "");
    assert!(r.unwrap_err().0.contains("unexpected argument"));
}
