#!/bin/sh
# Runs every dudect bench in continuous mode for SECONDS and keeps the logs
# in OUTDIR. Run on a quiet machine. Usage: run_ct.sh SECONDS OUTDIR
set -eu
secs=${1:?seconds}
out=${2:?output directory}
mkdir -p "$out"
cd "$(dirname "$0")/../.."
cargo build --release -p ct-check
for b in scalar_mul_fixed_vs_random ecdsa_sign_fixed_vs_random tag_compare_equal_vs_first_byte \
         aead_open_forged_first_vs_last_byte aead_open_control_identical_classes; do
  timeout "$secs" ./target/release/ct-check --continuous "$b" >"$out/$b.log" 2>&1 || true
done
