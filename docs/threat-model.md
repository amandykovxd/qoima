# Threat model

What qoima tries to protect, against whom, and where the protection ends.
The code is at 0.x and has not been audited, so everything below is a
design claim backed by tests, not a guarantee.

## What is protected

- The wallet seed (BIP-39 entropy and passphrase) and every key derived
  from it.
- The vault: bank account numbers, card numbers, passwords, notes.
- The decision to sign: nothing is signed unless the user saw the
  transaction on the device and pressed Sign.

## Assumptions

- The device's own firmware is the code in this repository, built by the
  owner. Firmware signing and reproducible builds are on the roadmap, not
  done.
- The online computer or phone is hostile. It can send any PSBT, any QR
  code, any number of frames. It never receives secret data, only PSBTs,
  signatures and public keys.
- There is no data link apart from QR codes (and, later, a microSD card).
  No USB data, no radio.
- The PIN is the only secret the user types. The device secret is
  32 random bytes that never leave the device (on the RP2350, OTP memory;
  in the simulator, a file next to the data, which protects nothing).

## Against a hostile host

- PSBT review refuses what it cannot verify: inputs without UTXO data,
  inputs that are not ours, script types other than P2WPKH, mixed
  networks. Change is recognised only when the device derives the same
  key on its change path; a PSBT's claim of ownership is not trusted
  (`review.rs`, tests in `crates/qoima-core/tests/review.rs` and the
  regtest end-to-end test).
- Parsers of untrusted input (PSBT, transactions, addresses, CBOR, UR,
  fountain parts, stored records) are fuzzed and refuse malformed or
  non-canonical input. The fountain decoder bounds message size
  (1 MiB), fragment count (4096) and the number of mixed parts it keeps.
- Exported data is public: the account's extended public key, its
  fingerprint and derivation path. A crypto-account UR with a private key
  is refused on input.

## Against theft of the device

- Seed and vault are encrypted with XChaCha20-Poly1305 under a random data
  key. That key is wrapped under a key derived from
  Argon2id(PIN, salt) and the device secret with HMAC-SHA256
  (`docs/format.md`). Reading the flash alone gives neither the PIN nor
  the data, as long as the device secret stays in OTP.
- The failure counter is written before the PIN is checked and reset
  only after a correct PIN, so cutting power during the check costs an
  attempt. After 10 wrong PINs in a row (configurable from 1 to 100) the
  key blob is erased first, which alone makes every record unreadable,
  then the records.
- Each record's type, id and format version are authenticated as
  associated data, so records cannot be swapped between slots or replayed
  as another type.

Someone who can read both flash and OTP (for example by decapping the
chip) gets an offline search over PINs, slowed only by Argon2id. A
six-digit PIN does not survive that. A longer PIN or passphrase does.

## Constant time

Every function in `qoima-crypto` that handles secret data documents its
timing behaviour in a `# Constant time` section. In short:

| Code | Claim |
|---|---|
| SHA-256, SHA-512, RIPEMD-160, BLAKE2b, HMAC, PBKDF2, HMAC_DRBG | No branches or memory indices depend on data; time depends on lengths only. |
| ChaCha20, Poly1305, XChaCha20-Poly1305 | Same. The tag is compared with `ct::eq_bytes` before anything is decrypted. |
| `ct::eq_bytes`, `ct::is_zero_*` | Constant time in contents; the accumulator passes through `core::hint::black_box` so the optimizer cannot add an early exit. That barrier is best effort, not a guarantee. |
| secp256k1 field and scalar arithmetic | Fixed limb loops, masks instead of branches. Inversion uses a public exponent. |
| `Point::mul` (signing nonce, public key from secret) | Fixed sequence of 64 windows; table entries are selected by scanning all 16 with masks. |
| ECDSA signing | RFC 6979 nonce, constant-time scalar multiplication and arithmetic on the key and nonce. |
| Argon2id | Data-independent addressing only in the first half of the first pass. After that, block addresses depend on the password, as RFC 9106 specifies. An attacker watching cache or memory access during unlock learns something about the PIN; combined with the device secret, that alone does not allow an offline search. |
| BIP-39 word lookup | Scans the whole 2048-word list with a constant-time compare, so which word matched does not show in the timing. Splitting the sentence and counting words is not constant time. |

Assumptions behind the table:

- Long multiplies take a fixed time. The secp256k1 code uses 64-bit
  limbs with 128-bit products; for thumbv8m these compile to `UMULL` and
  `UMLAL` with no library calls (checked in the generated assembly). We
  assume those take a fixed number of cycles on the Cortex-M33. Older
  cores such as the Cortex-M3 end long multiplies early, so this still
  has to be measured on the RP2350. On the host, the 64-bit multiply of
  current x86-64 and Apple CPUs is fixed-time.
- The only division instructions in `qoima-crypto` for thumbv8m are in
  Argon2id, where they work on public parameters in the data-independent
  half.
- The compiler does not turn mask selection back into branches. This is
  checked by statistical timing tests (dudect) on the development
  machine, not yet on the RP2350, and not by reading the generated code.
- Code that handles only public data (PSBT parsing, signature
  verification, address encoding, UR and QR) is allowed to be variable
  time.

The dudect results are in `docs/reports/`. AEAD open with a forged tag
crossed the usual threshold of |t| = 5 in two 3-minute sessions. After
the barrier went into `ct::eq_bytes`, two 15-minute sessions stayed below
3.2. Whether the barrier fixed a real leak or the early readings were
noise is not known.

## Zeroization

Secret buffers owned by the code (keys, seeds, PIN bytes, decrypted
records, mnemonic phrases) are overwritten with volatile writes when they
are dropped. Copies the compiler keeps in registers or spills to the
stack, and copies made by the standard library in the simulator (for
example while reading a line of input), are not erased.

## Known limits

- No secure element. Power analysis, electromagnetic probing and fault
  injection (glitching the clock or supply to skip the PIN check or
  corrupt a signature) are outside what the software can defend against.
  The RP2350 has some glitch detection; qoima does not rely on it yet.
- Signing covers single-key native SegWit only. Anything else is refused.
- The failure counter is stored next to the data. An attacker who can
  rewrite flash can restore an older counter and keep guessing on the
  device (each guess still pays for Argon2id). A monotonic counter in OTP
  would close this; it is not written yet.
- The simulator's device secret is a plain file. The simulator is for
  testing the flows, not for holding real funds.
- The firmware is a skeleton: it boots and runs self-tests. Display,
  buttons, camera or microSD input and flash storage are not written yet.
