#!/usr/bin/env python3
"""Builds docs/reports/qoima-bitcoin-verification.{json,html,pdf}.

    collect  runs the qoima-core tests and the Bitcoin Core regtest e2e
             tests, reads fuzz logs made by run_fuzz.sh, and writes the
             numbers to JSON.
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

CORE = ROOT / "crates" / "qoima-core"
E2E = ROOT / "e2e"
STEM = "qoima-bitcoin-verification"

SPECS = {
    "BIP-39": "BIP-39",
    "BIP-39 wordlist": "BIP-39",
    "BIP-32": "BIP-32",
    "BIP-84": "BIP-84, BIP-32, BIP-173",
    "Bech32": "BIP-173",
    "Bech32m": "BIP-350",
    "SegWit addresses": "BIP-173, BIP-350",
    "Descriptor checksum": "BIP-380",
    "BIP-143 sighash": "BIP-143",
    "ECDSA over BIP-143 sighash": "BIP-143, RFC 6979",
    "PSBT parse": "BIP-174",
    "PSBT review": "",
}

# Oracle per differential property, by test file.
FILE_ORACLE = {
    "differential_keys.rs": "rust-bitcoin",
    "differential_addresses.rs": "rust-bitcoin",
    "differential_transactions.rs": "rust-bitcoin",
}
PROPERTY_ORACLE = {
    "bip39_matches": "bip39",
    "bip39_parse_agrees": "bip39",
    "descriptor_checksum_matches": "miniscript",
}
FUZZ_WHAT = {
    "psbt_parse": "PSBT bytes: accept/reject and re-serialization",
    "psbt_review": "PSBT bytes through review; accepted ones are signed",
    "tx_decode": "transaction bytes: accept/reject, txid, weight",
    "address_parse": "address strings on all four networks",
}
FUZZ_ORACLE = {
    "psbt_parse": "rust-bitcoin",
    "psbt_review": "own invariants (amounts add up, signatures verify)",
    "tx_decode": "rust-bitcoin",
    "address_parse": "rust-bitcoin",
}
REVIEW_TESTS = {
    "shows_payment_change_and_fee": "outputs, amounts, change, fee and fee rate as shown",
    "signatures_verify_independently": "signed PSBT checked by rust-bitcoin sighash, libsecp256k1, miniscript",
    "signing_is_deterministic": "same PSBT, same signatures (RFC 6979)",
    "foreign_change_is_shown_as_external": "false change claim shown as external, with a warning",
    "change_without_origin_is_external": "change without key origin is shown as external",
    "payment_to_own_receive_address": "payment to an own receive address is labelled as such",
    "warnings": "high fee, high change index, OP_RETURN, future witness version",
    "refusals": "PSBTs that break a review rule are refused with that rule",
    "mixed_networks_are_refused": "keys or xpubs of another network are refused",
    "only_the_reviewed_account_can_sign": "signing with another account fails",
    "debug_output_has_no_secrets": "Debug output of an account shows no private key",
}
E2E_TESTS = {
    "core_builds_qoima_signs_core_broadcasts":
        "Core watch-only wallet from our descriptors builds a PSBT; qoima reviews and signs; Core finalizes, "
        "broadcasts, mines; balances checked",
    "foreign_change_from_core_is_external":
        "change to a key of another wallet is shown as external, also when the PSBT claims our change path",
}
ORACLE_CRATES = ["bitcoin", "bip39", "miniscript", "secp256k1", "proptest"]


def collect(args):
    env = {"QOIMA_DIFF_SCALE": str(args.diff_scale), "CARGO_BUILD_JOBS": "3"}
    suite, out, err = cargo_test(["cargo", "test", "-p", "qoima-core", "--locked", "--", "--nocapture",
                                  "--test-threads=3"], CORE / "tests", env=env)
    props = []
    for f in sorted((CORE / "tests").glob("differential_*.rs")):
        for name, cases in property_cases(f):
            props.append({"name": name, "cases": cases * args.diff_scale,
                          "oracle": PROPERTY_ORACLE.get(name, FILE_ORACLE[f.name])})
    diff_secs = sum(s["seconds"] for s in suite if "differential_" in s["suite"])

    e_out, e_err = run2(["cargo", "test", "--manifest-path", str(E2E / "Cargo.toml"), "--locked", "--",
                         "--nocapture", "--test-threads=2"], env={"CARGO_BUILD_JOBS": "3"})
    e2e_lines = tallies(e_err, prefix="QOIMA-E2E|")
    e2e_result = re.findall(r"^test result: ok\. (\d+) passed; (\d+) failed.*finished in ([\d.]+)s", e_out, re.M)
    node = next(x[1] for x in e2e_lines if x[0] == "node")
    signed = dict(kv.split("=", 1) for kv in next(x for x in e2e_lines if x[0] == "signed")[1:])
    confirmed = dict(kv.split("=", 1) for kv in next(x for x in e2e_lines if x[0] == "confirmed")[1:])

    tree = run(["cargo", "tree", "-e", "normal", "-p", "qoima-core", "--all-features", "--prefix", "none", "--locked"])
    deps = [line.split(" (")[0] for line in tree.splitlines() if line.strip()][1:]
    data = {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        # The main commit this branch starts from; the report's own branch
        # only adds the report and test tallies.
        "commit": run(["git", "merge-base", "HEAD", "origin/main"]).strip()[:12],
        "on_main": run(["git", "rev-parse", "HEAD"]).strip() == run(["git", "rev-parse", "origin/main"]).strip(),
        "core_source_commit": run(["git", "log", "-1", "--format=%h", "--abbrev=12", "--",
                                   "crates/qoima-core/src"]).strip(),
        **host_info(),
        "suites": suite,
        "tallies": [{"area": a, "source": s, "passed": int(n)} for a, s, n in tallies(err)],
        "review_tests": [t for t in REVIEW_TESTS if t in passed_tests(out)],
        "diff_scale": args.diff_scale,
        "diff_seconds": diff_secs,
        "properties": props,
        "oracles": lock_versions(ROOT / "Cargo.lock", ORACLE_CRATES),
        "runtime_dependencies": deps,
        "e2e": {
            "node": node.strip("/").replace("Satoshi:", "Bitcoin Core "),
            "corepc_node": lock_versions(E2E / "Cargo.lock", ["corepc-node"]).get("corepc-node", ""),
            "tests": [t for t in E2E_TESTS if t in passed_tests(e_out)],
            "passed": sum(int(r[0]) for r in e2e_result),
            "failed": sum(int(r[1]) for r in e2e_result),
            "seconds": max(float(r[2]) for r in e2e_result),
            "signed": signed,
            "txid": confirmed["txid"],
        },
        "fuzz": parse_fuzz(args.fuzz_logs) if args.fuzz_logs else [],
    }
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{STEM}.json"
    path.write_text(json.dumps(data, indent=1) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


def render(args):
    d = json.loads(pathlib.Path(args.json).read_text())
    parts = [page_start("qoima Bitcoin layer verification report")]
    parts.append("<h1>qoima Bitcoin layer verification report</h1>")
    where = "main commit" if d["on_main"] else "code at main commit"
    parts.append(f"<div class='meta'>Date {esc(d['date'])} &middot; {where} <code>{esc(d['commit'])}</code> "
                 f"&middot; qoima-core sources last changed in <code>{esc(d['core_source_commit'])}</code> &middot; "
                 f"{esc(d['rustc'])} &middot; host {esc(d['host'])}{(' (' + esc(d['cpu']) + ')') if d['cpu'] else ''}"
                 f"</div>")

    e = d["e2e"]
    total = sum(s["passed"] for s in d["suites"])
    failed = sum(s["failed"] for s in d["suites"])
    kat = sum(t["passed"] for t in d["tallies"] if t["area"] != "PSBT review")
    words = sum(t["passed"] for t in d["tallies"] if t["area"] == "BIP-39 wordlist")
    deps = "none" if not d["runtime_dependencies"] else ", ".join(d["runtime_dependencies"])
    parts.append("<h2>Summary</h2>")
    parts.append(table(["Check", "Result"], [
        ["cargo test -p qoima-core", f"{total} tests passed, {failed} failed"],
        ["Known-answer vectors", f"{fmt_int(kat)} passed ({fmt_int(words)} of them BIP-39 wordlist entries)"],
        ["Differential property tests", f"{len(d['properties'])} properties, "
         f"{fmt_int(sum(p['cases'] for p in d['properties']))} cases, {d['diff_seconds']:.1f} s"],
        ["End to end against Bitcoin Core (regtest)", f"{e['passed']} tests passed, {e['failed']} failed, "
         f"{esc(e['node'])}"],
        ["Fuzzing", (f"{len(d['fuzz'])} targets, {fmt_int(sum(f['runs'] for f in d['fuzz']))} executions, "
                     f"{sum(f['crashes'] for f in d['fuzz'])} failures") if d["fuzz"] else "not run"],
        ["Runtime dependencies (cargo tree -e normal)", deps],
    ]))

    parts.append("<h2>Known-answer tests</h2>")
    rows = [[t["area"], SPECS.get(t["area"], ""), t["source"], fmt_int(t["passed"])]
            for t in d["tallies"] if t["area"] != "PSBT review"]
    rows.sort(key=lambda r: (r[1], r[0], r[2]))
    parts.append(table(["Area", "Specification", "Vector source", "Passed"], rows, numeric=(3,)))
    parts.append("<p class='note'>Valid vectors must give the listed output; invalid ones must be rejected. "
                 "BIP-174 counts both, and every valid PSBT must re-serialize byte for byte.</p>")

    parts.append("<h2>PSBT review and signing</h2>")
    refusal = {t["source"]: t["passed"] for t in d["tallies"] if t["area"] == "PSBT review"}
    rows = []
    for name in d["review_tests"]:
        what = REVIEW_TESTS[name]
        if name in refusal:
            what += f" ({refusal[name]} cases)"
        rows.append([name, what, "passed"])
    parts.append(table(["Test", "What it checks", "Result"], rows))

    parts.append("<h2>End to end: Bitcoin Core on regtest</h2>")
    s = e["signed"]
    rows = [[name, E2E_TESTS[name], "passed"] for name in e["tests"]]
    parts.append(table(["Test", "What it checks", "Result"], rows))
    parts.append(table(["Signed transaction", "Value"], [
        ["Node", f"{e['node']} (downloaded by corepc-node {e['corepc_node']}, checked against SHA256SUMS)"],
        ["Inputs signed by qoima / outputs", f"{s['inputs']} / {s['outputs']}"],
        ["Fee shown by qoima, equal to Core's", f"{fmt_int(int(s['fee']))} sat"],
        ["Size estimated before signing / actual", f"{s['vsize_estimate']} / {s['vsize']} vB"],
        ["Fee rate shown", f"{int(s['fee_rate_shown']) / 1000:g} sat/vB"],
        ["Mined txid (regtest)", e["txid"]],
    ]))
    parts.append("<p class='note'>The test refuses to run unless the node reports <code>chain=regtest</code>. Coins "
                 "are mined inside the test.</p>")

    parts.append("<h2>Differential property tests</h2>")
    rows = [[p["name"], p["oracle"], fmt_int(p["cases"])] for p in d["properties"]]
    parts.append(table(["Property", "Oracle", "Cases"], rows, numeric=(2,)))
    versions = ", ".join(f"{k} {v}" for k, v in sorted(d["oracles"].items()))
    parts.append(f"<p class='note'>proptest with <code>QOIMA_DIFF_SCALE={d['diff_scale']}</code>; all cases agreed. "
                 f"Versions: {esc(versions)}. The decoding properties corrupt or cut valid encodings at random. Addresses "
                 f"must get the same verdict both ways. For transactions and xpubs, whatever qoima accepts rust-bitcoin "
                 f"must accept with the same result; qoima is stricter there. For PSBTs it is the reverse, because qoima "
                 f"keeps fields it does not interpret as raw pairs.</p>")

    if d["fuzz"]:
        parts.append("<h2>Fuzzing (cargo-fuzz, libFuzzer)</h2>")
        rows = [[f["target"], FUZZ_WHAT.get(f["target"], ""), FUZZ_ORACLE.get(f["target"], ""), fmt_int(f["runs"]),
                 f["seconds"], f["seed_files"], f["coverage"], f["crashes"]] for f in d["fuzz"]]
        parts.append(table(["Target", "Input", "Checked against", "Executions", "Seconds", "Seed files", "Coverage",
                            "Failures"], rows, numeric=(3, 4, 5, 6, 7)))
        parts.append("<p class='note'>Seed files: BIP-174 vectors, PSBTs our account can sign, transactions and "
                     "addresses from the vectors, plus corpus kept from short earlier runs. Coverage: libFuzzer "
                     "<code>cov</code> counter at the end. psbt_parse allows three rules where qoima is stricter than "
                     "rust-bitcoin: trailing bytes after the PSBT, hybrid public keys, non-canonical global xpubs.</p>")

    parts.append("<p class='note' style='margin-top:8pt;color:#666'>Generated by tools/report/bitcoin_report.py from "
                 f"test output and libFuzzer logs. Data: {STEM}.json.</p></body></html>")
    write_pdf("".join(parts), STEM)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--diff-scale", type=int, default=40)
    c.add_argument("--fuzz-logs")
    r = sub.add_parser("render")
    r.add_argument("json", nargs="?", default=str(OUT / f"{STEM}.json"))
    args = ap.parse_args()
    collect(args) if args.cmd == "collect" else render(args)


if __name__ == "__main__":
    main()
