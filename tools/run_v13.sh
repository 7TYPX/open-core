#!/bin/sh
# SPDX-License-Identifier: MIT
# R-002 v1.3: targeted corpus (tools/gen_script_corpus.py 4000 11), 4 workers × 1,500,000 executions, seeds 201–204.
# From the repository root:  ELECTRUM_DIR=/path/to/electrum sh tools/run_v13.sh OUT_DIR
set -e
OUT=${1:?output directory}
mkdir -p "$OUT/script"
for w in 1 2 3 4; do
  python3 tools/diff_fuzz_script.py corpus/script_corpus.json --out "$OUT/script" --worker $w --seed $((200 + w)) \
    --max-execs 1500000 > "$OUT/script/worker_$w.log" 2>&1 &
done
wait
