<p align="center">
  <img src="docs/assets/banner.svg" alt="qoima: air-gapped Bitcoin signer and encrypted vault" width="100%">
</p>

<p align="center">
  <a href="https://github.com/qoima-wallet/qoima/actions/workflows/ci.yml"><img src="https://github.com/qoima-wallet/qoima/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-CC9130?style=flat-square&labelColor=0F1419" alt="Runtime dependencies: 0">
  <img src="https://img.shields.io/badge/Wycheproof-3280%2F3280-CC9130?style=flat-square&labelColor=0F1419" alt="Wycheproof: 3280 of 3280 cases">
  <img src="https://img.shields.io/badge/no__std-yes-CC9130?style=flat-square&labelColor=0F1419" alt="no_std">
  <img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-CC9130?style=flat-square&labelColor=0F1419" alt="License: MIT or Apache-2.0">
</p>

# qoima

qoima (Kazakh *қойма*, "storehouse") is an air-gapped Bitcoin signer with an
encrypted vault for bank details, built for an RP2350 board. The device has no
network and no USB data link: unsigned transactions come in and signatures go
out as QR codes, and the vault (account numbers, cards, passwords, notes) is
unlocked with a PIN on the device. The cryptography is implemented here from
the specifications, with no runtime dependencies, and is tested against
established libraries.

Status: pre-release (0.x). An independent security audit is planned before 1.0.

The cryptography crate and the Bitcoin layer (BIP-39/32/84, descriptors, PSBT
review and signing) are done. Encrypted storage, the desktop simulator and the
firmware come next.

## Why qoima

- **Keys that never touch a network.** No radio, no network, no USB data. The
  only way in or out is a QR code you can see.
- **Nothing borrowed where it matters.** SHA-2, RIPEMD-160, BLAKE2b, Argon2id,
  ChaCha20-Poly1305, secp256k1, ECDSA, BIP-32/39/84 and PSBT are written in
  this repository from the specifications. The signing core pulls in zero
  crates, and CI fails the day that changes.
- **Measured against the best.** Every primitive is fuzzed side by side with
  libsecp256k1, RustCrypto and rust-bitcoin, and runs through every one of
  Google's Wycheproof edge cases. Bitcoin Core accepts and broadcasts what
  qoima signs.
- **What you see is what you sign.** qoima works out the change from its own
  keys and shows every address, amount and fee before it signs. A wallet that
  lies about change gets flagged.
- **Coins and bank details in one vault.** The PIN-locked store (Argon2id and
  XChaCha20-Poly1305, landing in 0.1) keeps account numbers, IBANs, cards and
  bank passwords next to the seed.
- **Hardware anyone can buy.** Designed for the $5 Raspberry Pi Pico 2
  (RP2350) and a small screen with buttons.

## How it works

<img src="docs/assets/how-it-works.svg" alt="The online wallet builds a transaction, it crosses the air gap as a QR code, qoima shows it, signs after you confirm, and the signature goes back as a QR code" width="100%">

Your online wallet builds the transaction and holds no keys. qoima shows you
every output on its own screen, signs only after you confirm, and answers with
a QR code. Tested end to end with Bitcoin Core; Sparrow and other wallets come
with the QR transport in 0.1.

## Proof, not promises

qoima writes its own cryptography, so it has to prove it. Every number here
comes from a run of the test suite.

<img src="docs/assets/stats.svg" alt="0 runtime dependencies, 3,280 of 3,280 Wycheproof cases, 3,379 official test vectors, 117 million fuzz executions with 0 failures, 416,000 differential cases, 107 tests" width="100%">

<img src="docs/assets/fuzzing.svg" alt="Fuzz executions per target, from 78.7 million for diff_pubkey to 0.8 million for diff_ecdsa, all without failures" width="100%">

The full tables, with spec sections, vector sources and timing checks, are in
the reports: [cryptography](docs/reports/qoima-crypto-verification.pdf) and
[Bitcoin layer](docs/reports/qoima-bitcoin-verification.pdf) (PDF).

## Roadmap

<img src="docs/assets/roadmap.svg" alt="Done: cryptography core, Bitcoin layer and PSBT review, Bitcoin Core end to end. In progress: vault, QR codes, simulator. Planned: RP2350 firmware, Ethereum with EIP-712, Shamir backups and multisig, independent audit and 1.0" width="100%">

## Get in early

qoima is built in the open, one verified layer at a time, and the best moment
to shape a security project is before 1.0. If any of this is your thing,
jump in:

- **Break the crypto.** Read a primitive next to its spec and try to make it
  disagree with the reference libraries. Constant-time review is especially
  welcome.
- **Bring up the hardware.** Embedded Rust on the RP2350: display, buttons,
  microSD, secure boot.
- **Lend CPU time.** Run the fuzz targets for hours instead of minutes and
  report what falls out.
- **Make the screen impossible to misread.** The review screen is where users
  win or lose. Ideas and mockups are welcome.

```sh
cargo test    # vectors, Wycheproof, differential tests
```

Open an issue, send a pull request, or star the repository to follow the
build. Security problems go through private reporting, see
[SECURITY.md](SECURITY.md).

## License

MIT or Apache-2.0, at your option. Logo and graphics: `docs/assets/`,
regenerated from the reports by `tools/readme/make_graphics.py`.
