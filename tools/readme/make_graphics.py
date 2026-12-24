#!/usr/bin/env python3
"""Draws the logo and the README graphics into docs/assets/.

The numbers come from the verification reports in docs/reports/*.json, so
running this again after a new report keeps the README honest.

    python3 tools/readme/make_graphics.py
"""

import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / "docs" / "reports"
OUT = ROOT / "docs" / "assets"

INK = "#0F1419"
PANEL = "#151B22"
HAIR = "#2A3038"
PAPER = "#F3EFE6"
MUTED = "#9AA0A8"
GOLD = "#E0A030"  # logo accent
MARK = "#CC9130"  # chart marks, checked for contrast on INK
SANS = "'Space Grotesk', Inter, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def svg(w, h, body, label):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-label="{esc(label)}">\n'
        f"<title>{esc(label)}</title>\n{body}\n</svg>\n"
    )


def card(w, h):
    return f'<rect width="{w}" height="{h}" rx="20" fill="{INK}"/>'


def text(x, y, s, size, fill=PAPER, weight=400, anchor="start", family=SANS, extra=""):
    return (
        f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}"{extra}>{esc(s)}</text>'
    )


# The mark: the letter q whose tail splits into two ram's horns
# (qoshqar muiz, the ornament on the flag of Kazakhstan). 100x100 box.
def mark(stroke, accent=GOLD):
    return (
        f'<g fill="none" stroke-linecap="round" stroke-linejoin="round">'
        f'<circle cx="44" cy="40" r="20" stroke="{stroke}" stroke-width="9"/>'
        f'<path d="M64 40 V74" stroke="{stroke}" stroke-width="9"/>'
        f'<path d="M64 74 C64 86 76 90 81 83 C85 77 80 72 76 75" stroke="{accent}" stroke-width="7"/>'
        f'<path d="M64 74 C64 86 52 90 47 83 C43 77 48 72 52 75" stroke="{accent}" stroke-width="7"/>'
        f"</g>"
    )


# The wordmark, drawn from circles and straight strokes so it does not
# depend on a font. Units: x-height 44, the q is the mark at 0.9.
def wordmark(color=PAPER, accent=GOLD):
    s = f'stroke="{color}" stroke-width="8" fill="none" stroke-linecap="round"'
    return (
        f'<g transform="translate(-17.6 -14) scale(0.9)">{mark(color, accent)}</g>'
        f'<circle cx="78" cy="22" r="18" {s}/>'
        f'<path d="M116 4 V40" {s}/>'
        f'<circle cx="116" cy="-14" r="5" fill="{accent}"/>'
        f'<path d="M136 40 V4 M136 17 A13 13 0 0 1 162 17 V40 M162 17 A13 13 0 0 1 188 17 V40" {s}/>'
        f'<circle cx="226" cy="22" r="18" {s}/>'
        f'<path d="M244 4 V40" {s}/>'
    )


def load():
    crypto = json.loads((REPORTS / "qoima-crypto-verification.json").read_text())
    bitcoin = json.loads((REPORTS / "qoima-bitcoin-verification.json").read_text())
    transport = json.loads((REPORTS / "qoima-storage-transport-verification.json").read_text())
    return crypto, bitcoin, transport


def numbers(crypto, bitcoin, transport):
    kat = sum(t["passed"] for t in crypto["tallies"] if not t["source"].startswith("Wycheproof"))
    kat += sum(t["passed"] for t in bitcoin["tallies"] if t["area"] != "PSBT review")
    kat += sum(t["passed"] for t in transport["tallies"])
    wy = sum(sum(v.values()) for v in crypto["wycheproof"].values())
    fuzz = crypto["fuzz"] + bitcoin["fuzz"] + transport["fuzz"]
    e2e = bitcoin["e2e"]["passed"] + (1 if transport["e2e"].get("passed") is True else 0)
    return {
        "deps": len(crypto["runtime_dependencies"]),
        "wycheproof": wy,
        "kat": kat,
        "fuzz_runs": sum(f["runs"] for f in fuzz),
        "fuzz_crashes": sum(f["crashes"] for f in fuzz),
        "fuzz": fuzz,
        "fuzz_seconds": max(f["seconds"] for f in fuzz),
        "props": sum(p["cases"] for p in crypto["properties"] + bitcoin["properties"] + transport["properties"]),
        "tests": sum(s["passed"] for s in crypto["suites"] + bitcoin["suites"] + transport["suites"]) + e2e,
        "core": bitcoin["e2e"]["node"].removesuffix(".0"),
    }


def short(n):
    for div, suffix in ((1e9, "B"), (1e6, "M"), (1e3, "K")):
        if n >= div:
            v = n / div
            return f"{v:.0f}{suffix}" if v >= 100 else f"{v:.1f}{suffix}"
    return str(n)


def banner():
    w, h = 1280, 360
    ty = 180 - 25.5 * 2.3
    body = [card(w, h)]
    body.append(f'<g transform="translate(104 {ty:.2f}) scale(2.3)">{wordmark()}</g>')
    body.append(f'<path d="M730 96 V264" stroke="{HAIR}" stroke-width="2"/>')
    body.append(text(762, 150, "Air-gapped Bitcoin signer", 32, weight=600))
    body.append(text(762, 194, "and encrypted vault", 32, weight=600))
    body.append(text(762, 244, "Own cryptography. Zero runtime dependencies.", 19, MUTED))
    body.append(text(762, 274, "Rust · no_std · Raspberry Pi Pico 2 (RP2350)", 19, MUTED))
    return svg(w, h, "\n".join(body), "qoima: air-gapped Bitcoin signer and encrypted vault")


def stats(n):
    w, h = 1280, 312
    tiles = [
        (str(n["deps"]), "runtime dependencies in the signing core"),
        (f"{n['wycheproof']:,} / {n['wycheproof']:,}", "Wycheproof edge cases passed"),
        (f"{n['kat']:,}", "known-answer vectors: NIST, RFC, BIP, BCR"),
        (short(n["fuzz_runs"]), f"fuzz executions, {n['fuzz_crashes']} failures"),
        (f"{n['props']:,}", "property-test cases, mostly differential"),
        (str(n["tests"]), f"tests, including {n['core']} end to end"),
    ]
    body = [card(w, h)]
    col = (w - 96) / 3
    for i, (big, label) in enumerate(tiles):
        x = 48 + (i % 3) * col
        y = 44 + (i // 3) * 124
        body.append(f'<rect x="{x:.1f}" y="{y}" width="32" height="3" rx="1.5" fill="{MARK}"/>')
        body.append(text(round(x, 1), y + 56, big, 44, weight=600))
        body.append(text(round(x, 1), y + 88, label, 17, MUTED))
    return svg(w, h, "\n".join(body), "qoima verification in numbers: " + "; ".join(f"{a} {b}" for a, b in tiles))


ORACLE = {
    "diff_pubkey": "libsecp256k1",
    "diff_ecdsa": "libsecp256k1",
    "diff_aead": "RustCrypto",
    "diff_argon2": "RustCrypto",
    "diff_hashes": "RustCrypto",
    "tx_decode": "rust-bitcoin",
    "psbt_parse": "rust-bitcoin",
    "address_parse": "rust-bitcoin",
    "psbt_review": "invariants",
    "ur_decode": "ur crate",
    "cbor_decode": "invariants",
    "fountain_decode": "invariants",
    "storage_parse": "invariants",
}


def fuzz_chart(n):
    rows = sorted(n["fuzz"], key=lambda f: -f["runs"])
    top, row_h = 150, 42
    w = 1280
    h = top + row_h * len(rows) + 64
    x0, x1 = 430, 1090
    lo, hi = math.log10(5e5), math.log10(1e8)

    def x(v):
        return x0 + (math.log10(v) - lo) / (hi - lo) * (x1 - x0)

    body = [card(w, h)]
    body.append(text(48, 68, f"Fuzzing: {short(n['fuzz_runs'])} executions, {n['fuzz_crashes']} failures", 28, weight=600))
    body.append(text(48, 102, f"{n['fuzz_seconds']} s per target. Each differential target feeds the same input to qoima and to a reference", 16, MUTED))
    body.append(text(48, 124, "library and requires the same answer; the others check qoima's own invariants. Log scale.", 16, MUTED))
    bottom = top + row_h * len(rows)
    for v, lab in ((1e6, "1M"), (1e7, "10M"), (1e8, "100M")):
        body.append(f'<path d="M{x(v):.1f} {top - 8} V{bottom}" stroke="{HAIR}" stroke-width="1"/>')
        body.append(text(round(x(v), 1), bottom + 26, lab, 14, MUTED, anchor="middle"))
    for i, f in enumerate(rows):
        cy = top + i * row_h + row_h / 2
        body.append(text(48, cy + 6, f["target"], 17, family=MONO))
        body.append(text(250, cy + 6, ORACLE.get(f["target"], ""), 15, MUTED))
        body.append(f'<path d="M{x0} {cy} H{x1}" stroke="{HAIR}" stroke-width="1"/>')
        xv = x(f["runs"])
        body.append(f'<path d="M{x0} {cy} H{xv:.1f}" stroke="{MARK}" stroke-width="2" stroke-linecap="round"/>')
        body.append(f'<circle cx="{xv:.1f}" cy="{cy}" r="6" fill="{MARK}" stroke="{INK}" stroke-width="2"/>')
        body.append(text(1232, cy + 6, short(f["runs"]), 16, anchor="end", family=MONO))
    label = "Fuzz executions per target: " + ", ".join(f"{f['target']} {short(f['runs'])}" for f in rows)
    return svg(w, h, "\n".join(body), label)


def qr_glyph(cx, cy):
    cells = ["1110111", "1010101", "1110111", "0001000", "1101011", "0110110", "1011101"]
    size = 3.4
    ox, oy = cx - 3.5 * size, cy - 3.5 * size
    out = [f'<rect x="{ox - 4:.1f}" y="{oy - 4:.1f}" width="{7 * size + 8:.1f}" height="{7 * size + 8:.1f}" rx="4" fill="{PAPER}"/>']
    for r, row in enumerate(cells):
        for c, bit in enumerate(row):
            if bit == "1":
                out.append(f'<rect x="{ox + c * size:.1f}" y="{oy + r * size:.1f}" width="{size}" height="{size}" fill="{INK}"/>')
    return "".join(out)


def arrow(xa, xb, y):
    head = 12 if xb > xa else -12
    return (
        f'<path d="M{xa} {y} H{xb}" stroke="{MARK}" stroke-width="2.5" stroke-linecap="round"/>'
        f'<path d="M{xb - head} {y - 8} L{xb} {y} L{xb - head} {y + 8}" fill="none" stroke="{MARK}" '
        f'stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>'
    )


def how_it_works():
    w, h = 1280, 400
    body = [card(w, h)]

    def box(x, title, lines, accent):
        out = [f'<rect x="{x}" y="64" width="400" height="280" rx="16" fill="{PANEL}" stroke="{accent}" stroke-width="2"/>']
        out.append(text(x + 32, 112, title, 24, weight=600))
        for i, line in enumerate(lines):
            out.append(text(x + 32, 152 + i * 30, line, 17, MUTED))
        return "".join(out)

    body.append(box(48, "Online computer or phone", [
        "Bitcoin Core or another PSBT wallet",
        "Watch-only: sees balances,",
        "builds transactions",
        "Holds no private keys",
    ], HAIR))
    body.append(box(832, "qoima device", [
        "Raspberry Pi Pico 2 (RP2350)",
        "No radio, no network, no USB data",
        "Shows every address and amount",
        "Signs only after you confirm",
        "PIN-locked vault for bank details",
    ], GOLD))
    body.append(text(640, 92, "AIR GAP", 14, MUTED, weight=600, anchor="middle", extra=' letter-spacing="3"'))
    body.append(arrow(476, 804, 160))
    body.append(qr_glyph(640, 160))
    body.append(text(640, 208, "unsigned transaction", 17, anchor="middle"))
    body.append(text(640, 232, "animated QR or microSD", 15, MUTED, anchor="middle"))
    body.append(arrow(804, 476, 284))
    body.append(qr_glyph(640, 284))
    body.append(text(640, 332, "signature, as a QR code", 17, anchor="middle"))
    return svg(w, h, "\n".join(body), "How qoima works: the online wallet builds a transaction, it crosses the air gap as a QR code, the qoima device shows it, signs after you confirm, and the signature goes back as a QR code")


ROADMAP = [
    ("Cryptography", "core", "done"),
    ("Bitcoin layer,", "PSBT review", "done"),
    ("Bitcoin Core", "end to end", "done"),
    ("Vault, QR codes,", "simulator", "done"),
    ("RP2350", "firmware", "now"),
    ("Ethereum", "(EIP-712)", "next"),
    ("Shamir backups,", "multisig", "next"),
    ("Independent", "audit, 1.0", "next"),
]


def node(x, y, state, r=11):
    if state == "done":
        return (
            f'<circle cx="{x}" cy="{y}" r="{r}" fill="{MARK}"/>'
            f'<path d="M{x - 5} {y} L{x - 1.5} {y + 4} L{x + 5.5} {y - 4}" fill="none" stroke="{INK}" '
            f'stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>'
        )
    if state == "now":
        return (
            f'<circle cx="{x}" cy="{y}" r="{r}" fill="{INK}" stroke="{MARK}" stroke-width="3"/>'
            f'<circle cx="{x}" cy="{y}" r="4" fill="{MARK}"/>'
        )
    return f'<circle cx="{x}" cy="{y}" r="{r}" fill="{INK}" stroke="{MUTED}" stroke-width="2"/>'


def roadmap():
    w, h = 1280, 280
    body = [card(w, h), text(48, 66, "Roadmap", 28, weight=600)]
    for i, (state, label) in enumerate((("done", "done"), ("now", "in progress"), ("next", "planned"))):
        lx = (880, 970, 1110)[i]
        body.append(node(lx, 58, state, r=8))
        body.append(text(lx + 16, 64, label, 16, MUTED))
    xs = [108 + i * 152 for i in range(len(ROADMAP))]
    y = 152
    body.append(f'<path d="M{xs[0]} {y} H{xs[-1]}" stroke="{HAIR}" stroke-width="2"/>')
    last_done = max(i for i, r in enumerate(ROADMAP) if r[2] == "done")
    now = [i for i, r in enumerate(ROADMAP) if r[2] == "now"]
    end = xs[now[0]] if now else xs[last_done]
    body.append(f'<path d="M{xs[0]} {y} H{end}" stroke="{MARK}" stroke-width="3"/>')
    for x, (a, b, state) in zip(xs, ROADMAP):
        body.append(node(x, y, state))
        color = MUTED if state == "next" else PAPER
        body.append(text(x, y + 46, a, 16, color, anchor="middle"))
        body.append(text(x, y + 68, b, 16, color, anchor="middle"))
    names = {"done": "done", "now": "in progress", "next": "planned"}
    label = "Roadmap: " + "; ".join(f"{a} {b} ({names[s]})" for a, b, s in ROADMAP)
    return svg(w, h, "\n".join(body), label)


def logos():
    return {
        "logo.svg": svg(100, 100, f'<g transform="translate(-2 -3)">{mark(INK)}</g>', "qoima logo"),
        "logo-dark.svg": svg(100, 100, f'<g transform="translate(-2 -3)">{mark(PAPER)}</g>', "qoima logo"),
        "logo-tile.svg": svg(
            512, 512,
            f'<rect width="512" height="512" rx="96" fill="{INK}"/>'
            f'<g transform="translate(66 63) scale(3.6)">{mark(PAPER)}</g>',
            "qoima logo",
        ),
    }


def main():
    crypto, bitcoin, transport = load()
    n = numbers(crypto, bitcoin, transport)
    files = {
        "banner.svg": banner(),
        "stats.svg": stats(n),
        "fuzzing.svg": fuzz_chart(n),
        "how-it-works.svg": how_it_works(),
        "roadmap.svg": roadmap(),
        **logos(),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (OUT / name).write_text(content, encoding="utf-8")
        print("wrote", (OUT / name).relative_to(ROOT))


if __name__ == "__main__":
    main()
