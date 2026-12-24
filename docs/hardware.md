# Hardware plan

The first board is built from off-the-shelf modules on a Raspberry Pi
Pico 2. A custom PCB comes after the firmware works on the modules.

## Parts

Prices are rough retail estimates in US dollars; check current prices before ordering.

| Part | Why | Price |
|---|---|---|
| Raspberry Pi Pico 2 (RP2350A, 4 MiB flash) | Cortex-M33 at 150 MHz, 520 KiB RAM, OTP for the device secret, secure boot, TRNG, no radio | $5 |
| 2.0" or 2.4" IPS display, 240x320, ST7789, SPI | Large enough to show an address and an animated QR code that a phone can read | $8 to $12 |
| 4 tactile buttons (or a 5-way joystick) | Up, down, OK, back; no touch screen to keep the input path simple | $2 |
| microSD socket breakout (SPI) | Input of PSBTs and output of signed PSBTs, see below | $2 |
| 3.7 V LiPo cell with a charger board, or USB power only | Power. USB is used for power only; the data lines are not connected | $0 to $8 |
| Perfboard, headers, wires | Assembly | $5 |
| Camera module, OV2640 or GC0308 (later, optional) | QR input without a card | $6 to $10 |

Without the camera the parts cost about $25 to $35.

## Data in and out

Output is easy: the device shows the signed PSBT or the account export as
a QR code, animated when it does not fit in one frame. The phone or
computer reads it with its camera. qoima already produces those codes
(`qoima-transport`).

Input is the harder half. Two options:

- **Camera.** Most air-gapped wallets read QR codes with a camera. It is
  convenient, but QR decoding has to be done on the device: image
  capture, binarisation, finder pattern search, perspective correction
  and error correction. That is a large parser of untrusted input, and
  it needs RAM for frames (a 320x240 greyscale frame is 75 KiB).
- **microSD.** The host writes the PSBT to a card, the device reads it.
  The parser that faces untrusted input is a small FAT reader and the
  PSBT parser that already exists and is fuzzed. A card can also carry
  an encrypted backup of the vault.

The recommendation is **microSD first**, camera later. The reason is
attack surface: a FAT directory walk is far smaller than a camera driver
plus a QR decoder, and the first firmware should have as little code
facing hostile input as possible. The cost is convenience: the user moves
a card in one direction and scans a QR code in the other. The camera can
come once the rest of the firmware is stable, with the QR decoder fuzzed
the way the PSBT parser is.

The card is only a carrier for public data. The device never writes the
seed or vault keys to it unencrypted.

## Security notes

- The device secret goes into the RP2350's OTP memory during setup, with
  the OTP page locked against reads from non-secure code.
- Secure boot with a key in OTP, and later signed firmware logged in a
  transparency log, so the device refuses firmware the owner did not
  build.
- USB data lines are not connected on the board, so the device cannot be
  reached over USB even by a bug.
- The RP2350 has no secure element. Physical attacks are discussed in
  `docs/threat-model.md`.
