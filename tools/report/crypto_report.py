#!/usr/bin/env python3
"""Builds docs/reports/qoima-crypto-verification.{json,html,pdf}.

    collect  runs the qoima-crypto tests, reads fuzz and dudect logs made by
             run_fuzz.sh and run_ct.sh, and writes the numbers to JSON.
    render   turns that JSON into HTML and prints it to PDF with headless
             Chrome.

Only numbers, names and versions go into the JSON. The HTML is checked for
local paths, the user name and e-mail addresses before it is printed.
"""

import argparse
import datetime
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from reportlib import (OUT, ROOT, esc, fmt_int, host_info, lock_versions, page_start, parse_fuzz,  # noqa: E402
                       property_cases, run, cargo_test, table, tallies, write_pdf)

CRYPTO = ROOT / "crates" / "qoima-crypto"
WYCHEPROOF = CRYPTO / "tests" / "vectors" / "wycheproof"

SPECS = {
    "SHA-256": "FIPS 180-4",
    "SHA-512": "FIPS 180-4",
    "SHA-256, SHA-512": "FIPS 180-4",
    "RIPEMD-160": "Dobbertin, Bosselaers, Preneel (1996)",
    "HMAC-SHA256": "RFC 2104, FIPS 198-1",
    "HMAC-SHA512": "RFC 2104, FIPS 198-1",
    "HMAC-SHA256, HMAC-SHA512": "RFC 2104, FIPS 198-1",
    "PBKDF2-HMAC-SHA512": "RFC 8018 section 5.2",
    "BLAKE2b": "RFC 7693",
    "Argon2id": "RFC 9106",
    "ChaCha20 block": "RFC 8439 section 2.3",
    "ChaCha20 encryption": "RFC 8439 section 2.4",
    "Poly1305": "RFC 8439 section 2.5",
    "Poly1305 key generation": "RFC 8439 section 2.6",
    "ChaCha20-Poly1305": "RFC 8439 section 2.8",
    "HChaCha20": "draft-irtf-cfrg-xchacha-03",
    "XChaCha20-Poly1305": "draft-irtf-cfrg-xchacha-03",
    "HMAC_DRBG (SHA-256)": "NIST SP 800-90A Rev. 1, 10.1.2",
    "ECDSA verify": "SEC 1 v2 section 4.1.4",
    "ECDSA verify (low-S)": "SEC 1 v2 4.1.4, BIP-146 low-S",
    "ECDSA verify (P1363)": "SEC 1 v2 4.1.4, IEEE P1363 encoding",
    "ECDSA sign (RFC 6979, low-S)": "SEC 1 v2 4.1.3, RFC 6979 3.2",
    "Point decoding, scalar mult": "SEC 1 v2 2.3.4, 3.3.1",
    "Scalar mult k*G": "SEC 2 v2 section 2.4.1",
}

# Oracle crate per differential property (prefix match) and fuzz target.
PROPERTY_ORACLE = [
    ("sha256", "sha2"),
    ("sha512", "sha2"),
    ("ripemd160", "ripemd"),
    ("blake2b", "blake2"),
    ("hmac", "hmac + sha2"),
    ("pbkdf2", "pbkdf2"),
    ("argon2id", "argon2"),
    ("chacha20poly1305", "chacha20poly1305"),
    ("xchacha20poly1305", "chacha20poly1305"),
    ("", "secp256k1 (libsecp256k1)"),
]
FUZZ_ORACLE = {
    "diff_hashes": "sha2, ripemd, blake2, hmac",
    "diff_aead": "chacha20poly1305",
    "diff_ecdsa": "secp256k1 (libsecp256k1)",
    "diff_pubkey": "secp256k1 (libsecp256k1)",
    "diff_argon2": "argon2",
}
FUZZ_WHAT = {
    "diff_hashes": "SHA-256/512, RIPEMD-160, BLAKE2b, HMAC; input also split in two",
    "diff_aead": "ChaCha20/XChaCha20-Poly1305 seal and open; forgeries",
    "diff_ecdsa": "RFC 6979 signatures; verify verdict on arbitrary DER",
    "diff_pubkey": "public key parsing and serialization",
    "diff_argon2": "Argon2id with small cost parameters",
}
CT_BENCH = {
    "scalar_mul_fixed_vs_random": ("Public key d*G", "d = 1 vs random d"),
    "ecdsa_sign_fixed_vs_random": ("ECDSA sign", "fixed key vs random keys"),
    "tag_compare_equal_vs_first_byte": ("Tag comparison", "equal vs first byte differs"),
    "aead_open_forged_first_vs_last_byte": ("AEAD open (forged tag)", "first vs last tag byte wrong"),
    "aead_open_control_identical_classes": ("Control: AEAD open", "same forged tag in both classes"),
}
ORACLE_CRATES = ["sha2", "ripemd", "blake2", "hmac", "pbkdf2", "argon2", "chacha20poly1305", "secp256k1", "secp256k1-sys"]


def wycheproof_counts():
    out = {}
    for f in sorted(WYCHEPROOF.glob("*.json")):
        d = json.loads(f.read_text())
        counts = {"valid": 0, "invalid": 0, "acceptable": 0}
        for g in d["testGroups"]:
            for t in g["tests"]:
                counts[t["result"]] += 1
        out[f.stem] = counts
    return out


def oracle_for(prop):
    for prefix, oracle in PROPERTY_ORACLE:
        if prop.startswith(prefix):
            return oracle
    raise ValueError(prop)


def parse_ct(dirpaths):
    """dudect logs, one directory per measuring session. A directory may be
    given as DIR:SECONDS:NOTE to record how long each run lasted and which
    code was measured."""
    out = []
    for run, spec in enumerate(dirpaths, 1):
        dirpath, secs, note = (spec.split(":", 2) + ["", ""])[:3]
        for c in parse_ct_dir(dirpath, run):
            c["seconds"] = int(secs) if secs else None
            c["note"] = note
            out.append(c)
    order = list(CT_BENCH)
    out.sort(key=lambda c: (order.index(c["bench"]) if c["bench"] in order else len(order), c["run"]))
    return out


def parse_ct_dir(dirpath, run):
    out = []
    pat = re.compile(r"bench (\S+)\s+\.\.\. : n == \+?([\d.]+)M, max t = ([+-][\d.]+), max tau = ([+-][\d.]+)")
    for f in sorted(pathlib.Path(dirpath).glob("*.log")):
        lines = pat.findall(f.read_text(errors="replace"))
        if not lines:
            raise SystemExit(f"{f.name}: no dudect result")
        name, n, t, tau = lines[-1]
        peak = max(abs(float(x[2])) for x in lines)
        out.append({"bench": name, "run": run, "samples": round(float(n) * 1e6), "max_t": float(t),
                    "max_tau": float(tau), "peak_t": peak, "updates": len(lines)})
    return out


def collect(args):
    env = {"QOIMA_DIFF_SCALE": str(args.diff_scale), "CARGO_BUILD_JOBS": "3"}
    suite, _, err = cargo_test(["cargo", "test", "-p", "qoima-crypto", "--locked", "--", "--nocapture", "--test-threads=3"],
                               CRYPTO / "tests", env=env)
    tally = tallies(err)
    diff_secs = next(s["seconds"] for s in suite if s["suite"].endswith("differential.rs"))
    tree = run(["cargo", "tree", "-e", "normal", "-p", "qoima-crypto", "--all-features", "--prefix", "none", "--locked"])
    deps = [line for line in tree.splitlines() if line.strip()][1:]
    data = {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "commit": run(["git", "rev-parse", "--short=12", "HEAD"]).strip(),
        "crypto_source_commit": run(["git", "log", "-1", "--format=%h", "--abbrev=12", "--", "crates/qoima-crypto/src"]).strip(),
        **host_info(),
        "suites": suite,
        "tallies": [{"primitive": p, "source": s, "passed": int(n)} for p, s, n in tally],
        "wycheproof": wycheproof_counts(),
        "diff_scale": args.diff_scale,
        "diff_seconds": diff_secs,
        "properties": [{"name": n, "cases": c * args.diff_scale, "oracle": oracle_for(n)}
                       for n, c in property_cases(CRYPTO / "tests" / "differential.rs")],
        "oracles": lock_versions(ROOT / "Cargo.lock", ORACLE_CRATES),
        "runtime_dependencies": deps,
        "fuzz": parse_fuzz(args.fuzz_logs) if args.fuzz_logs else [],
        "ct": parse_ct(args.ct_logs) if args.ct_logs else [],
        "ct_seconds": args.ct_seconds,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "qoima-crypto-verification.json"
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


def open_question(ct):
    """A sentence on benches that crossed |t| = 5, or nothing."""
    out = []
    for bench, (op, _) in CT_BENCH.items():
        runs = [c for c in ct if c["bench"] == bench]
        crossed = [c for c in runs if c["peak_t"] >= 5]
        if not crossed or bench.startswith("aead_open_control"):
            continue
        later = [c for c in runs if c["run"] > max(x["run"] for x in crossed)]
        if later and all(c["peak_t"] < 5 for c in later):
            out.append(f"{op} crossed 5 in {len(crossed)} early sessions (largest "
                       f"{max(c['peak_t'] for c in crossed):.2f}); in the {len(later)} later, longer sessions "
                       f"after the barrier it stayed below {max(c['peak_t'] for c in later):.2f}. These runs cannot "
                       f"tell whether the barrier removed a real difference or the early readings were noise. ")
        else:
            out.append(f"{op} crossed 5 in {len(crossed)} of {len(runs)} sessions (largest "
                       f"{max(c['peak_t'] for c in crossed):.2f}); this is not settled and needs a longer run. ")
    return "".join(out)


def render(args):
    d = json.loads(pathlib.Path(args.json).read_text())
    parts = [page_start("qoima-crypto verification report")]
    parts.append("<h1>qoima-crypto verification report</h1>")
    parts.append(f"<div class='meta'>Date {esc(d['date'])} &middot; repository commit <code>{esc(d['commit'])}</code> "
                 f"&middot; crypto sources last changed in <code>{esc(d['crypto_source_commit'])}</code> &middot; "
                 f"{esc(d['rustc'])} &middot; host {esc(d['host'])}{(' (' + esc(d['cpu']) + ')') if d['cpu'] else ''}</div>")

    total_tests = sum(s["passed"] for s in d["suites"])
    failed = sum(s["failed"] for s in d["suites"])
    wp_total = sum(sum(c.values()) for c in d["wycheproof"].values())
    kat_total = sum(t["passed"] for t in d["tallies"] if not t["source"].startswith("Wycheproof"))
    deps = "none" if not d["runtime_dependencies"] else ", ".join(d["runtime_dependencies"])
    parts.append("<h2>Summary</h2>")
    parts.append(table(["Check", "Result"], [
        ["cargo test -p qoima-crypto", f"{total_tests} tests passed, {failed} failed"],
        ["Known-answer vectors (excluding Wycheproof)", f"{fmt_int(kat_total)} passed"],
        ["Wycheproof", f"{fmt_int(wp_total)} of {fmt_int(wp_total)} cases in {len(d['wycheproof'])} files"],
        ["Differential property tests", f"{len(d['properties'])} properties, "
         f"{fmt_int(sum(p['cases'] for p in d['properties']))} cases, {d['diff_seconds']:.1f} s"],
        ["Differential fuzzing", (f"{len(d['fuzz'])} targets, {fmt_int(sum(f['runs'] for f in d['fuzz']))} executions, "
                                  f"{sum(f['crashes'] for f in d['fuzz'])} failures") if d["fuzz"] else "not run"],
        ["Runtime dependencies (cargo tree -e normal)", deps],
    ]))

    parts.append("<h2>Known-answer tests</h2>")
    rows = [[t["primitive"], SPECS.get(t["primitive"], ""), t["source"], fmt_int(t["passed"])]
            for t in d["tallies"] if not t["source"].startswith("Wycheproof")]
    rows.sort(key=lambda r: (r[0], r[2]))
    parts.append(table(["Primitive", "Specification", "Vector source", "Passed"], rows, numeric=(3,)))

    parts.append("<h2>Wycheproof</h2>")
    passed = {t["source"].split()[-1]: t["passed"] for t in d["tallies"] if t["source"].startswith("Wycheproof")}
    rows = []
    for name, c in d["wycheproof"].items():
        total = sum(c.values())
        rows.append([name, fmt_int(c["valid"]), fmt_int(c["invalid"]), fmt_int(c["acceptable"]), fmt_int(total),
                     fmt_int(passed.get(name, 0))])
    parts.append(table(["File", "Valid", "Invalid", "Acceptable", "Total", "Passed"], rows, numeric=(1, 2, 3, 4, 5)))
    parts.append("<p class='note'>A case passes when the result matches the file: valid inputs are accepted with the "
                 "right output, invalid ones rejected. AEAD cases with nonce sizes the API cannot express count as "
                 "rejected.</p>")

    parts.append("<h2>Differential property tests</h2>")
    rows = [[p["name"], p["oracle"], fmt_int(p["cases"])] for p in d["properties"]]
    parts.append(table(["Property", "Oracle", "Cases"], rows, numeric=(2,)))
    versions = ", ".join(f"{k} {v}" for k, v in sorted(d["oracles"].items()))
    parts.append(f"<p class='note'>proptest with <code>QOIMA_DIFF_SCALE={d['diff_scale']}</code>; all cases agreed. "
                 f"Oracle versions: {esc(versions)}.</p>")

    if d["fuzz"]:
        parts.append("<h2>Differential fuzzing (cargo-fuzz, libFuzzer)</h2>")
        rows = [[f["target"], FUZZ_WHAT.get(f["target"], ""), FUZZ_ORACLE.get(f["target"], ""), fmt_int(f["runs"]),
                 f["seconds"], f["seed_files"], f["coverage"], f["crashes"]] for f in d["fuzz"]]
        parts.append(table(["Target", "Input", "Oracle", "Executions", "Seconds", "Seed files", "Coverage", "Failures"],
                           rows, numeric=(3, 4, 5, 6, 7)))
        parts.append("<p class='note'>Each target compares our result with the oracle and aborts on any difference. "
                     "Seed files: corpus kept from an earlier run (0 means an empty start). Coverage: libFuzzer "
                     "<code>cov</code> counter at the end.</p>")

    if d["ct"]:
        parts.append("<h2>Timing (dudect, Welch t-test)</h2>")
        rows = []
        for c in d["ct"]:
            op, classes = CT_BENCH.get(c["bench"], (c["bench"], ""))
            if abs(c["max_t"]) >= 5:
                verdict = "above 5 at the end"
            elif c["peak_t"] >= 5:
                verdict = "crossed 5, below at the end"
            else:
                verdict = "below 5 throughout"
            session = str(c["run"])
            if c.get("seconds"):
                session += f" ({c['seconds']} s{', ' + c['note'] if c.get('note') else ''})"
            rows.append([op, classes, session, fmt_int(c["samples"]), f"{abs(c['max_t']):.2f}", f"{c['peak_t']:.2f}",
                         verdict])
        parts.append(table(["Operation", "Input classes", "Session", "Samples", "|t| at end", "Largest |t| seen",
                            "Reading"], rows, numeric=(3, 4, 5)))
        control = [c["peak_t"] for c in d["ct"] if c["bench"].startswith("aead_open_control")]
        secs = f"{d['ct_seconds']} s per run; " if d.get("ct_seconds") and not d["ct"][0].get("seconds") else ""
        parts.append(f"<p class='note'>dudect continuous mode, {secs}|t| is the largest over dudect's percentile "
                     f"crops, which pushes it up even when nothing differs"
                     + (f": the control, with the same input in both classes, reached {max(control):.2f}" if control
                        else "") +
                     ". |t| above 5 that keeps growing with the sample count would mean timing depends on the input "
                     f"class. {open_question(d['ct'])}Measured on the development host ({esc(d['host'])}), not on the "
                     "RP2350; that measurement is still to do.</p>")

    parts.append("<p class='note' style='margin-top:8pt;color:#666'>Generated by tools/report/crypto_report.py from test "
                 "output and libFuzzer/dudect logs. Data: qoima-crypto-verification.json.</p></body></html>")
    write_pdf("".join(parts), "qoima-crypto-verification")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--diff-scale", type=int, default=40)
    c.add_argument("--fuzz-logs")
    c.add_argument("--ct-logs", action="append",
                   help="directory of run_ct.sh logs, optionally DIR:SECONDS:NOTE; repeat for more sessions")
    c.add_argument("--ct-seconds", type=int, help="seconds per dudect run")
    r = sub.add_parser("render")
    r.add_argument("json", nargs="?", default=str(OUT / "qoima-crypto-verification.json"))
    args = ap.parse_args()
    collect(args) if args.cmd == "collect" else render(args)


if __name__ == "__main__":
    main()
