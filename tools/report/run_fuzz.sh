#!/bin/sh
# Runs every fuzz target for SECONDS and keeps the libFuzzer logs in OUTDIR.
# Needs a nightly toolchain and cargo-fuzz. Usage: run_fuzz.sh SECONDS OUTDIR
set -eu
secs=${1:?seconds}
out=${2:?output directory}
mkdir -p "$out"
cd "$(dirname "$0")/../.."
for t in $(cargo +nightly fuzz list); do
  CARGO_BUILD_JOBS=3 cargo +nightly fuzz run "$t" -- -max_total_time="$secs" -print_final_stats=1 >"$out/$t.log" 2>&1
done
