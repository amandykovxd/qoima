#!/usr/bin/env python3
"""Builds docs/reports/qoima-storage-transport-verification.{json,html,pdf}.

    collect  runs the qoima-storage, qoima-transport and qoima-sim tests and
             the simulator end-to-end test against Bitcoin Core on regtest,
             reads fuzz logs made by run_fuzz.sh, and writes the numbers to
             JSON.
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
from reportlib import (OUT, ROOT, cargo_test, esc, fmt_int, host_info, lock_versions, page_start,  # noqa: E402
                       parse_fuzz, passed_tests, property_cases, run, run2, table, tallies, write_pdf)

CRATES = ["qoima-storage", "qoima-transport", "qoima-sim"]
E2E = ROOT / "e2e"
STEM = "qoima-storage-transport-verification"
FUZZ_TARGETS = ["storage_parse", "ur_decode", "cbor_decode", "fountain_decode"]

ORACLE = {
    "differential.rs": {"bytewords_match_ur": "ur", "single_part_ur_matches": "ur", "multi_part_ur_matches": "ur",
                        "each_side_decodes_the_other": "ur", "fountain_parts_match_ur": "ur",
                        "qr_symbols_match_qrcode": "qrcode, rqrr", "qr_alphanumeric_urs_decode": "rqrr"},
}
WHAT = {
    "entries_round_trip": "every entry type stored and read back",
    "tampered_record_is_rejected": "any flipped byte in a record is rejected",
    "tampered_key_blob_never_unlocks": "any flipped byte in the key blob: no unlock, counter still counts",
    "counter_survives_crash_before_check": "crash after the counter write: the attempt stays counted",
    "cbor_round_trip": "CBOR values encode and decode",
    "cbor_accepts_only_its_own_encoding": "random bytes: what decodes re-encodes to the same bytes",
    "bytewords_round_trip": "three Bytewords styles",
    "bytewords_catch_a_changed_letter": "one changed letter is always rejected",
    "fountain_recovers_from_lost_and_reordered_parts": "up to 60% of parts lost, others reordered",
    "fountain_part_cbor_round_trip": "fountain parts encode and decode",
    "multi_part_ur_round_trip": "the first seq_len frames always suffice",
    "account_export_round_trip": "crypto-account and crypto-output give back the xpub, all networks",
    "psbt_payload_round_trip": "crypto-psbt payload, both type names",
    "bytewords_match_ur": "same text in all three styles, each decodes the other's",
    "single_part_ur_matches": "same single-part UR text",
    "multi_part_ur_matches": "same multi-part frames, past seq_len",
    "each_side_decodes_the_other": "each decodes the other's frames with frames dropped",
    "fountain_parts_match_ur": "same fountain part CBOR",
    "qr_symbols_match_qrcode": "one of our 8 masks equals the qrcode symbol; rqrr decodes all 8",
    "qr_alphanumeric_urs_decode": "upper-case URs in alphanumeric mode decode with rqrr",
}
UNIT = {
    "wrong_pins_count_down_then_wipe": "wrong PINs count down; at the limit keys and records are erased",
    "default_limit_is_ten": "default limit is 10",
    "wrong_device_secret_is_a_wrong_pin": "right PIN with the wrong device secret counts as a failure",
    "missing_counter_leaves_one_attempt": "deleted counter file leaves one attempt, not a reset",
    "counter_at_limit_wipes_without_checking": "counter at the limit: wipe before any PIN check",
    "records_cannot_be_moved_between_slots": "record copied to another id or type is rejected",
    "store_failure_before_the_check_does_not_check_the_pin": "if the counter cannot be written, no PIN check",
    "debug_output_has_no_secrets": "Debug output shows no secrets",
    "every_version_and_level_decodes_at_capacity": "160 symbols (40 versions x 4 levels) at full capacity decode",
    "rendered_symbols_are_found_in_an_image": "codes drawn as images are found and read by rqrr",
}
E2E_TEST = "simulator_signs_ur_frames"
# Rows of the known-answer table that are shown together: (match, area, source).
KAT_GROUPS = [
    (lambda t: t["source"] == "BCR-2024-001", "Multipart UR: Xoshiro256**, sampler, degrees, shuffle, "
     "fragment chooser, partition, encoder, decoder, part CBOR, CRC-32", "BCR-2024-001 (mur.md vectors)"),
    (lambda t: t["source"].startswith("ISO/IEC 18004"), "QR code: capacity, alignment, format and version bits, "
     "Reed-Solomon", "ISO/IEC 18004 tables 1, 7; annexes C, D, E, I"),
    (lambda t: t["area"] == "CBOR", "CBOR: Appendix A examples and rejected encodings", "RFC 8949"),
    (lambda t: t["area"] in ("crypto-account", "crypto-output"), "crypto-account and crypto-output examples, "
     "our export, refused key types", "BCR-2020-010, BCR-2020-015"),
    (lambda t: t["area"] == "Storage format", "Storage format: reproduced, and read with RustCrypto",
     "own vectors (docs/format.md)"),
]
ORACLE_CRATES = ["ur", "qrcode", "rqrr", "argon2", "chacha20poly1305", "hmac", "proptest"]


def collect(args):
    env = {"QOIMA_DIFF_SCALE": str(args.diff_scale), "CARGO_BUILD_JOBS": "3"}
    suites, outs, errs, props = [], "", "", []
    for c in CRATES:
        d = ROOT / "crates" / c
        s, out, err = cargo_test(["cargo", "test", "-p", c, "--locked", "--", "--nocapture", "--test-threads=3"],
                                 d / "tests", env=env)
        for x in s:
            x["crate"] = c
        suites += s
        outs += out
        errs += err
        for f in sorted((d / "tests").glob("*.rs")):
            scale = args.diff_scale if f.name == "differential.rs" else 1
            for name, cases in property_cases(f):
                props.append({"crate": c, "name": name, "cases": cases * scale,
                              "oracle": ORACLE.get(f.name, {}).get(name, "")})

    e_out, e_err = run2(["cargo", "test", "--manifest-path", str(E2E / "Cargo.toml"), "--locked", "--",
                         "--nocapture", "--test-threads=1", E2E_TEST], env={"CARGO_BUILD_JOBS": "3"})
    sim = dict(kv.split("=", 1) for kv in next(x for x in tallies(e_err, "QOIMA-E2E|") if x[0] == "simulator")[1:])
    node = next(x[1] for x in tallies(e_err, "QOIMA-E2E|") if x[0] == "node")

    deps = {}
    for c in CRATES:
        tree = run(["cargo", "tree", "-e", "normal", "-p", c, "--prefix", "none", "--locked"])
        deps[c] = sorted({line.split(" (")[0].split(" v")[0] for line in tree.splitlines() if line.strip()} - {c})
    data = {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "commit": run(["git", "merge-base", "HEAD", "origin/main"]).strip()[:12],
        **host_info(),
        "suites": suites,
        "tallies": [{"area": a, "source": s, "passed": int(n)} for a, s, n in tallies(errs)],
        "properties": props,
        "unit": [t for t in UNIT if any(p.endswith(t) for p in passed_tests(outs))],
        "diff_scale": args.diff_scale,
        "oracles": lock_versions(ROOT / "Cargo.lock", ORACLE_CRATES),
        "runtime_dependencies": deps,
        "e2e": {"node": node.strip("/").replace("Satoshi:", "Bitcoin Core "),
                "passed": E2E_TEST in " ".join(passed_tests(e_out)), **sim},
        "fuzz": [f for f in parse_fuzz(args.fuzz_logs) if f["target"] in FUZZ_TARGETS] if args.fuzz_logs else [],
        "fuzz_notes": args.fuzz_note or [],
        "dudect": json.loads(pathlib.Path(args.dudect).read_text()) if args.dudect else None,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{STEM}.json"
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


def render(args):
    d = json.loads(pathlib.Path(args.json).read_text())
    title = "qoima storage and transport verification report"
    parts = [page_start(title), "<style>td,th{font-size:8pt;padding-top:1.5pt;padding-bottom:1.5pt}"
             "p.note{font-size:7.5pt}</style>", f"<h1>{title}</h1>"]
    parts.append(f"<div class='meta'>Date {esc(d['date'])} &middot; code at main commit <code>{esc(d['commit'])}</code> "
                 f"&middot; {esc(d['rustc'])} &middot; host {esc(d['host'])}"
                 f"{(' (' + esc(d['cpu']) + ')') if d['cpu'] else ''}</div>")

    parts.append("<h2>Summary</h2>")
    rows = []
    for c in CRATES:
        s = [x for x in d["suites"] if x["crate"] == c]
        rows.append([f"cargo test -p {c}", f"{sum(x['passed'] for x in s)} passed, {sum(x['failed'] for x in s)} failed"])
    kat = sum(t["passed"] for t in d["tallies"])
    rows.append(["Known-answer vectors", f"{fmt_int(kat)} checked values"])
    rows.append(["Property tests", f"{len(d['properties'])} properties, "
                 f"{fmt_int(sum(p['cases'] for p in d['properties']))} cases"])
    e = d["e2e"]
    rows.append(["Simulator against Bitcoin Core (regtest)",
                 f"{'passed' if e['passed'] else 'FAILED'}: {e['frames_in']} UR frames in, {e['frames_lost']} lost, "
                 f"signed, broadcast and mined on {esc(e['node'])}"])
    if d["fuzz"]:
        rows.append(["Fuzzing", f"{len(d['fuzz'])} targets, {fmt_int(sum(f['runs'] for f in d['fuzz']))} executions, "
                     f"{sum(f['crashes'] for f in d['fuzz'])} failures"])
    for c, deps in d["runtime_dependencies"].items():
        rows.append([f"Runtime dependencies of {c}", ", ".join(deps) or "none"])
    parts.append(table(["Check", "Result"], rows))

    parts.append("<h2>Known-answer tests</h2>")
    rows, grouped = [], {}
    for t in d["tallies"]:
        g = next((g for g in KAT_GROUPS if g[0](t)), None)
        if g is None:
            rows.append([t["area"], t["source"], fmt_int(t["passed"])])
        else:
            grouped.setdefault(g[1], [g[2], 0])[1] += t["passed"]
    rows += [[area, source, fmt_int(n)] for area, (source, n) in grouped.items()]
    parts.append(table(["Area", "Source", "Checked"], rows, numeric=(2,)))
    parts.append("<p class='note'>BCR vectors are copied verbatim from the Blockchain Commons specifications. The "
                 "storage vectors are our own (docs/format.md); RustCrypto's argon2, hmac and chacha20poly1305 crates "
                 "decrypt them independently.</p>")

    parts.append("<h2>Property and differential tests</h2>")
    rows = [[p["crate"].replace("qoima-", ""), p["name"], WHAT.get(p["name"], ""), p["oracle"] or "-",
             fmt_int(p["cases"])] for p in d["properties"]]
    parts.append(table(["Crate", "Property", "What it checks", "Oracle", "Cases"], rows, numeric=(4,)))
    versions = ", ".join(f"{k} {v}" for k, v in sorted(d["oracles"].items()))
    parts.append(f"<p class='note'>Oracle \"-\": the property is our own invariant. Differential cases at "
                 f"<code>QOIMA_DIFF_SCALE={d['diff_scale']}</code>; every case agreed. Versions: {esc(versions)}.</p>")

    parts.append("<h2>Behaviour tests</h2>")
    parts.append(table(["Test", "What it checks", "Result"], [[t, UNIT[t], "passed"] for t in d["unit"]]))

    if d["fuzz"]:
        parts.append("<h2>Fuzzing (cargo-fuzz, libFuzzer)</h2>")
        what = {"storage_parse": "key blob, counter, record and entry parsers; re-encoding",
                "ur_decode": "UR text frames; single-part agreement with the ur crate; registry decoders",
                "cbor_decode": "CBOR, fountain parts, crypto-account, crypto-output; re-encoding",
                "fountain_decode": "genuine and forged parts straight into the decoder, no CRC in front"}
        rows = [[f["target"], what.get(f["target"], ""), fmt_int(f["runs"]), f["seconds"], f["coverage"], f["crashes"]]
                for f in d["fuzz"]]
        parts.append(table(["Target", "Input and checks", "Executions", "Seconds", "Coverage", "Failures"], rows,
                           numeric=(2, 3, 4, 5)))
        for note in d.get("fuzz_notes", []):
            parts.append(f"<p class='note'>{esc(note)}</p>")

    if d.get("dudect"):
        parts.append("<h2>Timing: AEAD open after the optimization barrier</h2>")
        rows = [[r["bench"], r["session"], fmt_int(r["samples"]), f"{r['final_t']:.2f}", f"{r['max_t']:.2f}",
                 r["seconds"]] for r in d["dudect"]]
        parts.append(table(["Check", "Session", "Samples", "Final |t|", "Largest |t|", "Seconds"], rows,
                           numeric=(2, 3, 4, 5)))
        parts.append("<p class='note'>dudect on the development machine; |t| above 5 would suggest a timing "
                     "difference. The control feeds identical inputs to both classes, so its largest |t| shows how "
                     "high the statistic drifts with no difference at all.</p>")

    parts.append("<p class='note' style='margin-top:8pt;color:#666'>Generated by tools/report/storage_transport_report.py "
                 f"from test output and libFuzzer logs. Data: {STEM}.json.</p></body></html>")
    write_pdf("".join(parts), STEM)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--diff-scale", type=int, default=8)
    c.add_argument("--fuzz-logs")
    c.add_argument("--dudect", help="JSON list of dudect sessions")
    c.add_argument("--fuzz-note", action="append", help="sentence printed under the fuzzing table")
    r = sub.add_parser("render")
    r.add_argument("json", nargs="?", default=str(OUT / f"{STEM}.json"))
    args = ap.parse_args()
    collect(args) if args.cmd == "collect" else render(args)


if __name__ == "__main__":
    main()
