//! The qoima simulator: the device's flows on a desktop, with the
//! terminal as its screen and a directory as its flash.
//!
//! [`run`] takes the arguments and the input and output streams, so the
//! binary and the end-to-end tests drive exactly the same code. Secrets
//! (PIN, passphrase, mnemonic) are read from the input; when the input is
//! a terminal, echo is turned off while they are typed.
//!
//! The simulator stands in for hardware that does not exist yet. Its
//! "device secret" is a file next to the data, so it adds nothing against
//! someone who can read that directory; on the RP2350 it will live in
//! OTP memory.

#![forbid(unsafe_code)]

pub mod rng;
pub mod store;

use qoima_core::Network;
use qoima_core::account::{Account, Chain, MAX_INDEX};
use qoima_core::bip39::Mnemonic;
use qoima_core::psbt::Psbt;
use qoima_core::review;
use qoima_core::screen::{Line, MAINNET_WARNING, Screen};
use qoima_crypto::drbg::HmacDrbg;
use qoima_crypto::zeroize::{Zeroize, Zeroizing};
use qoima_storage::device::{Device, Error as DeviceError, Settings, Unlocked};
use qoima_storage::entry::{Entry, Kind, SeedNetwork, Text, mask_card};
use qoima_storage::format::KdfParams;
use qoima_transport::qr::{EcLevel, Options, QrCode};
use qoima_transport::registry;
use qoima_transport::ur;
use std::fmt;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use store::FileStore;

/// Fragment size for animated QR codes: small enough for a terminal and
/// a phone camera, about version 12 at level L.
pub const DEFAULT_FRAGMENT_LEN: usize = 120;

/// A failed command. The message never contains secret data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimError(pub String);

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SimError {}

fn err<T>(msg: impl Into<String>) -> Result<T, SimError> {
    Err(SimError(msg.into()))
}

impl From<std::io::Error> for SimError {
    fn from(e: std::io::Error) -> Self {
        SimError(format!("I/O error: {e}"))
    }
}

impl From<DeviceError> for SimError {
    fn from(e: DeviceError) -> Self {
        SimError(match e {
            DeviceError::NotInitialized => String::from("not set up yet; run `init` first"),
            DeviceError::AlreadyInitialized => String::from("already set up; run `wipe` first to start over"),
            DeviceError::WrongPin { remaining } => {
                format!("wrong PIN; {remaining} attempt(s) left before everything is erased")
            }
            DeviceError::Wiped => String::from("too many wrong PINs: the keys and the vault have been erased"),
            DeviceError::Store => String::from("could not read or write the data directory"),
            DeviceError::Corrupt => String::from("stored data is damaged or was changed"),
            DeviceError::Entry(_) => String::from("invalid entry"),
            DeviceError::Settings => String::from("invalid settings"),
            DeviceError::NotFound => String::from("no entry with that id"),
        })
    }
}

/// Input and output for one command.
pub struct Io<'a> {
    input: &'a mut dyn BufRead,
    out: &'a mut dyn Write,
    tty: bool,
}

impl<'a> Io<'a> {
    /// Streams for a command. With `tty`, echo is turned off (with
    /// `stty`) while secrets are typed.
    pub fn new(input: &'a mut dyn BufRead, out: &'a mut dyn Write, tty: bool) -> Io<'a> {
        Io { input, out, tty }
    }

    fn print(&mut self, s: &str) -> Result<(), SimError> {
        self.out.write_all(s.as_bytes())?;
        self.out.flush()?;
        Ok(())
    }

    fn read_line(&mut self) -> Result<Option<String>, SimError> {
        let mut s = String::new();
        if self.input.read_line(&mut s)? == 0 {
            return Ok(None);
        }
        let trimmed = s.trim_end_matches(['\n', '\r']).to_string();
        s.into_bytes().zeroize();
        Ok(Some(trimmed))
    }

    fn line(&mut self, prompt: &str) -> Result<String, SimError> {
        self.print(prompt)?;
        self.read_line()?.ok_or_else(|| SimError(String::from("input ended")))
    }

    fn secret(&mut self, prompt: &str) -> Result<Zeroizing<Vec<u8>>, SimError> {
        self.print(prompt)?;
        let echo_off = self.tty && set_echo(false);
        let r = self.read_line();
        if echo_off {
            set_echo(true);
            self.print("\n")?;
        }
        let s = r?.ok_or_else(|| SimError(String::from("input ended")))?;
        Ok(Zeroizing::new(s.into_bytes()))
    }

    fn confirm(&mut self, prompt: &str) -> Result<bool, SimError> {
        let a = self.line(prompt)?;
        Ok(matches!(a.trim(), "y" | "Y" | "yes" | "YES"))
    }
}

fn set_echo(on: bool) -> bool {
    std::process::Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .stdin(std::process::Stdio::inherit())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Options that apply to every command.
#[derive(Clone, Debug)]
struct Global {
    dir: PathBuf,
    qr: bool,
    qr_light: bool,
    fragment_len: usize,
}

/// Command-line arguments after the global options.
struct Args {
    items: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        if let Some(i) = self.items.iter().position(|a| a == name) {
            self.items.remove(i);
            true
        } else {
            false
        }
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, SimError> {
        let Some(i) = self.items.iter().position(|a| a == name) else { return Ok(None) };
        if i + 1 >= self.items.len() {
            return err(format!("{name} needs a value"));
        }
        let v = self.items.remove(i + 1);
        self.items.remove(i);
        Ok(Some(v))
    }

    fn number<T: std::str::FromStr>(&mut self, name: &str) -> Result<Option<T>, SimError> {
        match self.value(name)? {
            Some(v) => v.parse().map(Some).map_err(|_| SimError(format!("{name}: not a valid number"))),
            None => Ok(None),
        }
    }

    fn positional(&mut self) -> Option<String> {
        if self.items.first().is_some_and(|a| !a.starts_with("--")) { Some(self.items.remove(0)) } else { None }
    }

    fn done(&self) -> Result<(), SimError> {
        match self.items.first() {
            Some(a) => err(format!("unexpected argument: {a}")),
            None => Ok(()),
        }
    }
}

/// Usage text.
pub const USAGE: &str = "\
qoima-sim: the qoima signer and vault, simulated on a desktop

usage: qoima-sim [--dir DIR] [--no-qr] [--qr-light] [--fragment N] COMMAND

commands:
  init [--restore] [--words 12|24] [--network regtest|signet|testnet]
       [--mainnet] [--account N] [--passphrase] [--max-failures N]
       [--kdf desktop|device|test]
  unlock                         check the PIN
  receive [--index N] [--change] show an address and its QR code
  export-account                 descriptor, zpub and ur:crypto-account
  sign [--file FILE]             read a PSBT (UR frames or base64), review, sign
  vault add bank|password|note
  vault list
  vault show ID [--reveal]
  vault remove ID
  wipe                           erase the keys and the vault

The data lives in DIR (default: $QOIMA_SIM_DIR, else ~/.qoima-sim).
Networks default to regtest; mainnet needs --mainnet.
";

/// Runs one command.
pub fn run(args: &[String], io: &mut Io<'_>) -> Result<(), SimError> {
    let mut a = Args { items: args.to_vec() };
    let dir = match a.value("--dir")? {
        Some(d) => PathBuf::from(d),
        None => default_dir(),
    };
    let g = Global {
        dir,
        qr: !a.flag("--no-qr"),
        qr_light: a.flag("--qr-light"),
        fragment_len: a.number("--fragment")?.unwrap_or(DEFAULT_FRAGMENT_LEN).clamp(20, 1000),
    };
    let Some(cmd) = a.positional() else {
        io.print(USAGE)?;
        return Ok(());
    };
    match cmd.as_str() {
        "init" => init(&g, &mut a, io),
        "unlock" => {
            a.done()?;
            let mut dev = device(&g)?;
            let secret = device_secret(&g.dir, false)?;
            let pin = io.secret("PIN: ")?;
            let u = dev.unlock(&pin, &secret)?;
            let n = u.list()?.len();
            io.print(&format!("PIN accepted. {n} vault entr{}.\n", if n == 1 { "y" } else { "ies" }))
        }
        "receive" => receive(&g, &mut a, io),
        "export-account" => export_account(&g, &mut a, io),
        "sign" => sign(&g, &mut a, io),
        "vault" => vault(&g, &mut a, io),
        "wipe" => {
            a.done()?;
            let mut dev = device(&g)?;
            if io.line("Type WIPE to erase the keys and the vault: ")? != "WIPE" {
                return err("not wiped");
            }
            dev.wipe()?;
            io.print("Erased.\n")
        }
        "help" | "--help" | "-h" => io.print(USAGE),
        other => err(format!("unknown command: {other}")),
    }
}

fn default_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("QOIMA_SIM_DIR") {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".qoima-sim")
}

fn device(g: &Global) -> Result<Device<FileStore>, SimError> {
    Ok(Device::new(FileStore::open(&g.dir)?))
}

/// The simulated device secret: 32 random bytes in `device.secret`.
fn device_secret(dir: &Path, create: bool) -> Result<Zeroizing<[u8; 32]>, SimError> {
    let path = dir.join("device.secret");
    match std::fs::read(&path) {
        Ok(mut b) => {
            let r = <[u8; 32]>::try_from(b.as_slice()).map(Zeroizing::new);
            b.zeroize();
            r.map_err(|_| SimError(String::from("device.secret is damaged")))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            let mut s = Zeroizing::new([0u8; 32]);
            qoima_storage::device::Rng::fill(&mut drbg()?, &mut *s);
            store::write_atomic(&path, &*s)?;
            Ok(s)
        }
        Err(_) => err("device.secret is missing; this directory was not set up by `init`"),
    }
}

fn drbg() -> Result<HmacDrbg, SimError> {
    rng::system_drbg().map_err(|_| SimError(String::from("cannot read /dev/urandom")))
}

fn to_seed_network(n: Network) -> SeedNetwork {
    match n {
        Network::Bitcoin => SeedNetwork::Bitcoin,
        Network::Testnet => SeedNetwork::Testnet,
        Network::Signet => SeedNetwork::Signet,
        Network::Regtest => SeedNetwork::Regtest,
    }
}

fn from_seed_network(n: SeedNetwork) -> Network {
    match n {
        SeedNetwork::Bitcoin => Network::Bitcoin,
        SeedNetwork::Testnet => Network::Testnet,
        SeedNetwork::Signet => Network::Signet,
        SeedNetwork::Regtest => Network::Regtest,
    }
}

fn init(g: &Global, a: &mut Args, io: &mut Io<'_>) -> Result<(), SimError> {
    let restore = a.flag("--restore");
    let words: usize = a.number("--words")?.unwrap_or(24);
    let mainnet = a.flag("--mainnet");
    let network = match a.value("--network")?.as_deref() {
        None => Network::Regtest,
        Some("mainnet" | "bitcoin") => return err("mainnet needs the --mainnet flag"),
        Some(n) => match Network::from_name(n) {
            Some(net) => net,
            None => return err(format!("unknown network: {n}")),
        },
    };
    let network = if mainnet { Network::Bitcoin } else { network };
    let account: u32 = a.number("--account")?.unwrap_or(0);
    if account > MAX_INDEX {
        return err("--account must be below 2^31");
    }
    let ask_passphrase = a.flag("--passphrase");
    let max_failures: u32 = a.number("--max-failures")?.unwrap_or(qoima_storage::device::DEFAULT_MAX_FAILURES);
    let kdf = match a.value("--kdf")?.as_deref() {
        None | Some("desktop") => Settings::DESKTOP.kdf,
        Some("device") => Settings::DEVICE.kdf,
        // Fast and weak, for automated tests only.
        Some("test") => KdfParams { m_cost: 64, t_cost: 1, lanes: 1 },
        Some(k) => return err(format!("unknown --kdf: {k}")),
    };
    a.done()?;
    if network == Network::Bitcoin {
        io.print(&format!("WARNING: {MAINNET_WARNING}\n"))?;
    }
    let mut dev = device(g)?;
    if dev.is_initialized()? {
        return Err(DeviceError::AlreadyInitialized.into());
    }
    let mut rng = drbg()?;
    let mnemonic = if restore {
        let phrase = io.secret("Mnemonic (words separated by spaces): ")?;
        let phrase = std::str::from_utf8(&phrase).map_err(|_| SimError(String::from("mnemonic is not text")))?;
        Mnemonic::parse(phrase).map_err(|_| SimError(String::from("not a valid BIP-39 mnemonic")))?
    } else {
        let len = match words {
            12 => 16,
            24 => 32,
            _ => return err("--words must be 12 or 24"),
        };
        let mut entropy = Zeroizing::new(vec![0u8; len]);
        qoima_storage::device::Rng::fill(&mut rng, &mut entropy);
        let m = Mnemonic::from_entropy(&entropy).map_err(|_| SimError(String::from("entropy")))?;
        io.print("Write these words down, in order. They are the only backup.\n")?;
        for i in 0..m.word_count() {
            io.print(&format!("  {:2}. {}\n", i + 1, m.word(i)))?;
        }
        m
    };
    let passphrase = if ask_passphrase {
        let p = io.secret("BIP-39 passphrase: ")?;
        let again = io.secret("Passphrase again: ")?;
        if *p != *again {
            return err("passphrases differ");
        }
        p
    } else {
        Zeroizing::new(Vec::new())
    };
    let passphrase_str =
        std::str::from_utf8(&passphrase).map_err(|_| SimError(String::from("passphrase is not text")))?;
    let pin = io.secret("New PIN (4 or more characters): ")?;
    if pin.len() < 4 {
        return err("PIN too short");
    }
    if *io.secret("PIN again: ")? != *pin {
        return err("PINs differ");
    }
    let entry = Entry::seed(to_seed_network(network), account, mnemonic.entropy(), passphrase_str)
        .map_err(|_| SimError(String::from("passphrase must be printable ASCII")))?;
    let seed = mnemonic.to_seed(passphrase_str).map_err(|_| SimError(String::from("seed")))?;
    let acct = Account::from_seed(&seed.0, network, account).map_err(|_| SimError(String::from("key derivation")))?;
    let secret = device_secret(&g.dir, true)?;
    let settings = Settings { kdf, max_failures };
    let mut u = dev.initialize(&pin, &secret, &settings, &mut rng)?;
    u.set_seed(&entry, &mut rng)?;
    let w = acct.watch_only();
    io.print(&format!(
        "Set up for {}, account {account}, master fingerprint {}.\n",
        network.name(),
        w.master_fingerprint()
    ))
}

/// Unlocks with a PIN from the input and rebuilds the account from the
/// stored seed.
fn open_wallet(g: &Global, io: &mut Io<'_>) -> Result<Account, SimError> {
    let mut dev = device(g)?;
    let secret = device_secret(&g.dir, false)?;
    let pin = io.secret("PIN: ")?;
    let u = dev.unlock(&pin, &secret)?;
    let entry = u.seed()?.ok_or_else(|| SimError(String::from("no seed stored")))?;
    let Entry::Seed { network, account, passphrase, .. } = &entry else {
        return err("stored seed is damaged");
    };
    let entropy = entry.entropy().ok_or_else(|| SimError(String::from("stored seed is damaged")))?;
    let m = Mnemonic::from_entropy(entropy).map_err(|_| SimError(String::from("stored seed is damaged")))?;
    let seed = m.to_seed(passphrase.as_str()).map_err(|_| SimError(String::from("stored seed is damaged")))?;
    let network = from_seed_network(*network);
    if network == Network::Bitcoin {
        io.print(&format!("WARNING: {MAINNET_WARNING}\n"))?;
    }
    Account::from_seed(&seed.0, network, *account).map_err(|_| SimError(String::from("key derivation")))
}

fn print_qr(g: &Global, io: &mut Io<'_>, text: &str) -> Result<(), SimError> {
    if !g.qr {
        return Ok(());
    }
    // Upper case lets the QR code use alphanumeric mode.
    let q = QrCode::encode_text(&text.to_ascii_uppercase(), Options { ec: EcLevel::Low, ..Options::default() })
        .map_err(|e| SimError(format!("QR code: {e}")))?;
    io.print(&q.to_terminal(!g.qr_light))
}

/// Prints a payload as UR frames: one UR if it fits, otherwise the first
/// `seq_len` parts of the fountain sequence, which are enough to decode.
fn print_ur(g: &Global, io: &mut Io<'_>, ur_type: &str, cbor: &[u8], fragment_len: usize) -> Result<(), SimError> {
    let mut enc = ur::Encoder::new(ur_type, cbor, fragment_len);
    let n = enc.seq_len();
    for i in 0..n {
        let part = enc.next_part();
        if n > 1 {
            io.print(&format!("Frame {}/{n}:\n", i + 1))?;
        }
        print_qr(g, io, &part)?;
        io.print(&format!("{part}\n"))?;
    }
    Ok(())
}

fn receive(g: &Global, a: &mut Args, io: &mut Io<'_>) -> Result<(), SimError> {
    let index: u32 = a.number("--index")?.unwrap_or(0);
    let chain = if a.flag("--change") { Chain::Change } else { Chain::Receive };
    a.done()?;
    if index > MAX_INDEX {
        return err("--index must be below 2^31");
    }
    let acct = open_wallet(g, io)?;
    let w = acct.watch_only();
    let addr = w.address(chain, index).map_err(|_| SimError(String::from("key derivation")))?;
    let mut screen = Screen::receive(w.network(), &addr, index);
    if chain == Chain::Change {
        screen.title = String::from("Change address");
    }
    io.print(&screen.to_text())?;
    print_qr(g, io, &addr)
}

fn export_account(g: &Global, a: &mut Args, io: &mut Io<'_>) -> Result<(), SimError> {
    a.done()?;
    let acct = open_wallet(g, io)?;
    let w = acct.watch_only();
    let screen = Screen::info(
        "Export account",
        vec![
            Line::Field { label: String::from("Network"), value: String::from(w.network().name()) },
            Line::Field { label: String::from("Fingerprint"), value: format!("{}", w.master_fingerprint()) },
            Line::Field { label: String::from("Descriptor"), value: w.multipath_descriptor() },
            Line::Field { label: String::from("Extended key"), value: w.slip132() },
        ],
    );
    io.print(&screen.to_text())?;
    // An account export is small enough for one QR code; one static code
    // is easier for the receiving wallet than an animation.
    let cbor = registry::Account::for_account(w).to_cbor();
    print_ur(g, io, registry::CRYPTO_ACCOUNT, &cbor, cbor.len().max(g.fragment_len))
}

/// Reads a PSBT: UR frames (one per line) until complete, or one line of
/// base64.
fn read_psbt(lines: &mut dyn FnMut() -> Result<Option<String>, SimError>) -> Result<Vec<u8>, SimError> {
    let mut dec = ur::Decoder::new();
    while let Some(line) = lines()? {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() > 3 && t[..3].eq_ignore_ascii_case("ur:") {
            dec.receive(t).map_err(|e| SimError(format!("{e}")))?;
            if let Some(r) = dec.result() {
                let (ur_type, cbor) = r.map_err(|e| SimError(format!("{e}")))?;
                return registry::psbt_from_ur(ur_type, cbor).map_err(|e| SimError(format!("{e}")));
            }
            continue;
        }
        return qoima_core::base64::decode(t).ok_or_else(|| SimError(String::from("not a UR or base64 PSBT")));
    }
    let (got, of) = dec.progress();
    match of {
        Some(n) => err(format!("input ended with {got} of {n} fragments")),
        None => err("no PSBT in the input"),
    }
}

fn sign(g: &Global, a: &mut Args, io: &mut Io<'_>) -> Result<(), SimError> {
    let file = a.value("--file")?;
    a.done()?;
    let acct = open_wallet(g, io)?;
    let bytes = match file {
        Some(f) => {
            let text = std::fs::read_to_string(&f)?;
            let mut it = text.lines().map(String::from);
            read_psbt(&mut || Ok(it.next()))?
        }
        None => {
            io.print("Paste the PSBT (UR frames, one per line, or base64):\n")?;
            read_psbt(&mut || io.read_line())?
        }
    };
    let psbt = Psbt::parse(&bytes).map_err(|e| SimError(format!("PSBT: {e:?}")))?;
    let r = match review::review(psbt, acct.watch_only()) {
        Ok(r) => r,
        Err(refusal) => return err(format!("refused: {refusal}")),
    };
    io.print(&Screen::review(&r).to_text())?;
    if !io.confirm("Sign? [y/N] ")? {
        return err("not signed");
    }
    let signed = r.approve().sign(&acct).map_err(|e| SimError(format!("signing failed: {e:?}")))?;
    let out = signed.serialize();
    io.print("Signed PSBT:\n")?;
    print_ur(g, io, registry::CRYPTO_PSBT, &registry::psbt_to_cbor(&out), g.fragment_len)?;
    io.print(&format!("base64: {}\n", signed.to_base64()))
}

fn vault(g: &Global, a: &mut Args, io: &mut Io<'_>) -> Result<(), SimError> {
    let sub = a.positional().ok_or_else(|| SimError(String::from("vault: add, list, show or remove")))?;
    match sub.as_str() {
        "add" => {
            let kind = a.positional().ok_or_else(|| SimError(String::from("vault add: bank, password or note")))?;
            a.done()?;
            with_vault(g, io, |u, io| {
                let t = |io: &mut Io<'_>, p: &str| io.line(p).map(|s| Text::new(&s));
                let s = |io: &mut Io<'_>, p: &str| {
                    io.secret(p).and_then(|b| {
                        std::str::from_utf8(&b).map(Text::new).map_err(|_| SimError(String::from("not text")))
                    })
                };
                let entry = match kind.as_str() {
                    "bank" => Entry::BankAccount {
                        name: t(io, "Name: ")?,
                        bank: t(io, "Bank: ")?,
                        number: s(io, "Account number or IBAN: ")?,
                        card: s(io, "Card number (empty for none): ")?,
                        notes: t(io, "Notes: ")?,
                    },
                    "password" => Entry::Password {
                        title: t(io, "Title: ")?,
                        username: t(io, "User name: ")?,
                        password: s(io, "Password: ")?,
                        url: t(io, "URL: ")?,
                        notes: t(io, "Notes: ")?,
                    },
                    "note" => Entry::Note { title: t(io, "Title: ")?, text: s(io, "Text: ")? },
                    _ => return err("vault add: bank, password or note"),
                };
                let id = u.add(&entry, &mut drbg()?)?;
                io.print(&format!("Added entry {id}.\n"))
            })
        }
        "list" => {
            a.done()?;
            with_vault(g, io, |u, io| {
                let items = u.list()?;
                if items.is_empty() {
                    return io.print("The vault is empty.\n");
                }
                for l in items {
                    let kind = match l.kind {
                        Kind::BankAccount => "bank",
                        Kind::Password => "password",
                        Kind::Note => "note",
                        Kind::Seed => "seed",
                    };
                    io.print(&format!("{:4}  {:8}  {}\n", l.id, kind, l.title))?;
                }
                Ok(())
            })
        }
        "show" => {
            let id = parse_id(a.positional())?;
            let reveal = a.flag("--reveal");
            a.done()?;
            with_vault(g, io, |u, io| {
                let e = u.get(id)?;
                let f = |label: &str, value: String| Line::Field { label: String::from(label), value };
                let hidden =
                    |t: &Text| if reveal { t.as_str().to_string() } else { String::from("(hidden, --reveal)") };
                let lines = match &e {
                    Entry::BankAccount { name, bank, number, card, notes } => vec![
                        f("Name", name.as_str().into()),
                        f("Bank", bank.as_str().into()),
                        f("Number", number.as_str().into()),
                        f("Card", if reveal { card.as_str().into() } else { mask_card(card.as_str()) }),
                        f("Notes", notes.as_str().into()),
                    ],
                    Entry::Password { title, username, password, url, notes } => vec![
                        f("Title", title.as_str().into()),
                        f("User", username.as_str().into()),
                        f("Password", hidden(password)),
                        f("URL", url.as_str().into()),
                        f("Notes", notes.as_str().into()),
                    ],
                    Entry::Note { title, text } => {
                        vec![f("Title", title.as_str().into()), f("Text", text.as_str().into())]
                    }
                    Entry::Seed { .. } => return err("no entry with that id"),
                };
                let mut screen = Screen::info(&format!("Entry {id}"), lines);
                io.print(&screen.to_text())?;
                // Overwrite the copies of the revealed text we made.
                for l in &mut screen.lines {
                    if let Line::Field { value, .. } = l {
                        std::mem::take(value).into_bytes().zeroize();
                    }
                }
                Ok(())
            })
        }
        "remove" => {
            let id = parse_id(a.positional())?;
            a.done()?;
            with_vault(g, io, |u, io| {
                let title = u.get(id)?.title().to_string();
                if !io.confirm(&format!("Remove entry {id} ({title})? [y/N] "))? {
                    return err("not removed");
                }
                u.remove(id)?;
                io.print("Removed.\n")
            })
        }
        other => err(format!("vault: unknown command {other}")),
    }
}

fn parse_id(s: Option<String>) -> Result<u32, SimError> {
    match s.and_then(|s| s.parse::<u32>().ok()) {
        Some(id) if id > 0 => Ok(id),
        _ => err("entry id must be a number from 1"),
    }
}

fn with_vault(
    g: &Global,
    io: &mut Io<'_>,
    f: impl FnOnce(&mut Unlocked<'_, FileStore>, &mut Io<'_>) -> Result<(), SimError>,
) -> Result<(), SimError> {
    let mut dev = device(g)?;
    let secret = device_secret(&g.dir, false)?;
    let pin = io.secret("PIN: ")?;
    let mut u = dev.unlock(&pin, &secret)?;
    f(&mut u, io)
}
