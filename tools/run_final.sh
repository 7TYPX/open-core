#!/bin/sh
# SPDX-License-Identifier: MIT
# Final R-002 runs: fixed seeds and execution counts, so any machine replays exactly the same inputs.
# From the repository root:  ELECTRUM_DIR=/path/to/electrum sh tools/run_final.sh OUT_DIR
set -e
OUT=${1:?output directory}
mkdir -p "$OUT/assets" "$OUT/wallet"
for w in 1 2 3 4; do
  python3 tools/diff_fuzz_script.py corpus/script_assets_test.json --out "$OUT/assets" --worker $w --seed $w \
    --max-execs 3000000 > "$OUT/assets/log_$w.txt" 2>&1 &
done
wait
for w in 1 2 3 4; do
  python3 tools/diff_fuzz_script.py corpus/wallet_corpus.json --out "$OUT/wallet" --worker $w --seed $((100 + w)) \
    --max-execs 1500000 > "$OUT/wallet/log_$w.txt" 2>&1 &
done
wait
