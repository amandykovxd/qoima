//! qoima firmware for the RP2350, skeleton.
//!
//! It boots, runs the known-answer self-tests and a round trip through
//! the storage and transport code, and reports with the on-board LED of a
//! Pico 2 (GPIO 25): slow blinking when every check passed, fast blinking
//! when one failed. There is no display, input or flash storage yet.

#![no_std]
#![no_main]
// The boot block and the heap need `link_section` and a `static mut`,
// which Rust counts as unsafe code. Nothing else here is unsafe.
#![allow(unsafe_code)]

extern crate alloc;

use cortex_m_rt::entry;
use embassy_rp::block::ImageDef;
use embassy_rp::gpio::{Level, Output};
use embedded_alloc::LlffHeap as Heap;
use panic_halt as _;
use qoima_core::Network;
use qoima_core::account::Account;
use qoima_core::bip39::Mnemonic;
use qoima_crypto::drbg::HmacDrbg;
use qoima_storage::device::{Device, Error, MemStore, Settings};
use qoima_storage::entry::{Entry, SeedNetwork};
use qoima_storage::format::KdfParams;
use qoima_transport::qr::{Options, QrCode};
use qoima_transport::registry;
use qoima_transport::ur;

/// Tells the boot ROM this is a secure Arm executable.
#[unsafe(link_section = ".start_block")]
#[used]
pub static IMAGE_DEF: ImageDef = ImageDef::secure_exe();

#[global_allocator]
static HEAP: Heap = Heap::empty();

/// Heap for the self-tests: Argon2id memory plus working buffers.
const HEAP_SIZE: usize = 192 * 1024;

/// System clock after `embassy_rp::init`: 150 MHz.
const CYCLES_PER_MS: u32 = 150_000;

/// Storage and transport round trip with a fixed, non-random seed. The
/// device will use the hardware TRNG; this only checks the code paths.
fn round_trip() -> Result<(), ()> {
    let mut rng = HmacDrbg::new(&[0x5a; 32], b"qoima-firmware", b"self-test").map_err(|_| ())?;
    let mut dev = Device::new(MemStore::new());
    let secret = [0x11u8; 32];
    let settings = Settings { kdf: KdfParams { m_cost: 64, t_cost: 1, lanes: 1 }, max_failures: 3 };
    let entry = Entry::seed(SeedNetwork::Regtest, 0, &[0x42; 16], "").map_err(|_| ())?;
    dev.initialize(b"2468", &secret, &settings, &mut rng)
        .map_err(|_| ())?
        .set_seed(&entry, &mut rng)
        .map_err(|_| ())?;
    if !matches!(dev.unlock(b"1357", &secret), Err(Error::WrongPin { remaining: 2 })) {
        return Err(());
    }
    let stored = dev.unlock(b"2468", &secret).map_err(|_| ())?.seed().map_err(|_| ())?.ok_or(())?;
    let entropy = stored.entropy().ok_or(())?;
    let seed = Mnemonic::from_entropy(entropy).map_err(|_| ())?.to_seed("").map_err(|_| ())?;
    let acct = Account::from_seed(&seed.0, Network::Regtest, 0).map_err(|_| ())?;

    let cbor = registry::Account::for_account(acct.watch_only()).to_cbor();
    let text = ur::encode(registry::CRYPTO_ACCOUNT, &cbor);
    let (t, back) = ur::decode(&text).map_err(|_| ())?;
    let parsed = registry::Account::from_cbor(&back).map_err(|_| ())?;
    if t != registry::CRYPTO_ACCOUNT || parsed.outputs[0].key.to_xpub().map_err(|_| ())? != *acct.watch_only().xpub() {
        return Err(());
    }
    QrCode::encode_text(&text.to_ascii_uppercase(), Options::default()).map_err(|_| ())?;
    Ok(())
}

#[entry]
fn main() -> ! {
    {
        use core::mem::MaybeUninit;
        static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
        // SAFETY: called once, before any allocation; the buffer is used
        // by nothing else.
        unsafe { HEAP.init(&raw mut HEAP_MEM as usize, HEAP_SIZE) }
    }
    let p = embassy_rp::init(Default::default());
    let mut led = Output::new(p.PIN_25, Level::High);

    let ok = qoima_core::selftest::run().is_ok() && round_trip().is_ok();
    let half_period_ms = if ok { 1000 } else { 100 };
    loop {
        led.toggle();
        cortex_m::asm::delay(half_period_ms * CYCLES_PER_MS);
    }
}
