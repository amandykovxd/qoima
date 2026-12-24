"""Helpers shared by the report scripts: running commands, parsing cargo
test and libFuzzer output, and writing the HTML and PDF."""

import getpass
import html
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "reports"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"


def run2(cmd, env=None, cwd=ROOT):
    """Runs cmd and returns (stdout, stderr); exits on failure."""
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if p.returncode != 0:
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f"command failed: {' '.join(cmd)}")
    return p.stdout, p.stderr


def run(cmd, env=None, cwd=ROOT):
    out, err = run2(cmd, env, cwd)
    return out + err


def cargo_test(cmd, tests_dir, env=None, cwd=ROOT):
    """Runs `cmd --lib` and `cmd --test NAME` for every file in tests_dir,
    one test binary at a time, so each result line belongs to a known
    suite. Returns (suites, stdout, stderr) over all runs."""
    targets = [("src/lib.rs", ["--lib"])] + [
        (f"tests/{f.name}", ["--test", f.stem]) for f in sorted(pathlib.Path(tests_dir).glob("*.rs"))]
    out_all, err_all, found = [], [], []
    for name, sel in targets:
        i = cmd.index("--") if "--" in cmd else len(cmd)
        out, err = run2(cmd[:i] + sel + cmd[i:], env, cwd)
        out_all.append(out)
        err_all.append(err)
        for m in re.finditer(r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored.*finished in ([\d.]+)s",
                             out, re.M):
            found.append({"suite": name, "passed": int(m.group(1)), "failed": int(m.group(2)),
                          "ignored": int(m.group(3)), "seconds": float(m.group(4))})
            break
    return found, "".join(out_all), "".join(err_all)


def lock_versions(lockfile, names):
    text = pathlib.Path(lockfile).read_text()
    found = {}
    for m in re.finditer(r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"', text):
        if m.group(1) in names:
            found.setdefault(m.group(1), m.group(2))
    return found


def tallies(log, prefix="QOIMA-TALLY|"):
    return [line[len(prefix):].split("|") for line in log.splitlines() if line.startswith(prefix)]


def passed_tests(log):
    return re.findall(r"^test (\S+) \.\.\. ok$", log, re.M)


def property_cases(path):
    """Base case count of each proptest property in a test file."""
    props, base = [], None
    for line in pathlib.Path(path).read_text().splitlines():
        m = re.search(r"proptest_config\(cfg\((\d+)\)\)", line)
        if m:
            base = int(m.group(1))
        m = re.match(r"\s+fn ([a-z0-9_]+)\(.* in ", line)
        if m and base:
            props.append((m.group(1), base))
    return props


def parse_fuzz(dirpath):
    out = []
    for f in sorted(pathlib.Path(dirpath).glob("*.log")):
        text = f.read_text(errors="replace")
        done = re.search(r"Done (\d+) runs in (\d+) second", text)
        cov = re.findall(r"#\d+\s+DONE\s+cov: (\d+) ft: (\d+) corp: (\d+)/", text)
        seed = re.search(r"INFO:\s+(\d+) files found in", text)
        crashed = "deadly signal" in text or "panicked" in text or "==ERROR" in text
        if not done:
            raise SystemExit(f"{f.name}: no final libFuzzer summary")
        out.append({
            "target": f.stem,
            "runs": int(done.group(1)),
            "seconds": int(done.group(2)),
            "coverage": int(cov[-1][0]) if cov else None,
            "features": int(cov[-1][1]) if cov else None,
            "corpus": int(cov[-1][2]) if cov else None,
            "crashes": 1 if crashed else 0,
            "seed_files": int(seed.group(1)) if seed else 0,
        })
    return out


def host_info():
    rustc = run(["rustc", "-vV"])
    return {
        "rustc": rustc.splitlines()[0],
        "host": re.search(r"host: (\S+)", rustc).group(1),
        "cpu": run(["sysctl", "-n", "machdep.cpu.brand_string"]).strip() if sys.platform == "darwin" else "",
    }


CSS = """
@page { size: A4; margin: 14mm 13mm; }
body { font-family: -apple-system, 'Helvetica Neue', Arial, sans-serif; font-size: 8.6pt; color: #111; }
h1 { font-size: 15pt; margin: 0 0 2pt 0; }
h2 { font-size: 10.5pt; margin: 11pt 0 3pt 0; border-bottom: 0.6pt solid #888; padding-bottom: 1pt; }
.meta { color: #444; margin-bottom: 4pt; }
table { border-collapse: collapse; width: 100%; margin: 2pt 0; }
th, td { text-align: left; padding: 1.6pt 4pt; border-bottom: 0.4pt solid #ccc; vertical-align: top; }
th { background: #eee; font-weight: 600; }
td.n, th.n { text-align: right; font-variant-numeric: tabular-nums; }
p.note { color: #333; margin: 2pt 0 0 0; }
code { font-family: Menlo, monospace; font-size: 8pt; }
tr { page-break-inside: avoid; }
"""


def esc(x):
    return html.escape(str(x))


def fmt_int(n):
    return f"{n:,}"


def table(headers, rows, numeric=()):
    h = "".join(f'<th class="n">{esc(c)}</th>' if i in numeric else f"<th>{esc(c)}</th>" for i, c in enumerate(headers))
    body = []
    for r in rows:
        body.append("<tr>" + "".join(
            f'<td class="n">{esc(c)}</td>' if i in numeric else f"<td>{esc(c)}</td>" for i, c in enumerate(r)) + "</tr>")
    return f"<table><tr>{h}</tr>{''.join(body)}</table>"


def page_start(title):
    return f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{esc(title)}</title><style>{CSS}</style></head><body>"


def write_pdf(page, stem):
    """Refuses pages with local paths, the user name or an e-mail address,
    then writes OUT/stem.html and prints OUT/stem.pdf."""
    for word in (os.path.expanduser("~"), getpass.getuser()):
        if word and word in page:
            raise SystemExit(f"refusing to print: report contains {word!r}")
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", page):
        raise SystemExit("refusing to print: report contains an e-mail address")
    OUT.mkdir(parents=True, exist_ok=True)
    out_html = OUT / f"{stem}.html"
    out_pdf = OUT / f"{stem}.pdf"
    out_html.write_text(page)
    subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={out_pdf}", out_html.as_uri()], check=True, capture_output=True)
    print(f"wrote {out_pdf.relative_to(ROOT)}")
