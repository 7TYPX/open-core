#!/bin/sh
# SPDX-License-Identifier: MIT
# R-002 v1.4. From the repository root:  ELECTRUM_DIR=/path/to/electrum sh tools/run_v14.sh OUT_DIR
#  edge:     edge corpus (tools/gen_edge_corpus.py 3000 13), script fuzzer, 4 workers x 1,500,000, seeds 301-304
#  api:      API-contract fuzzer on all four corpora, 4 workers x 1,500,000, seeds 401-404
#  internal: direct-call fuzzing and unreachability checks, 1,000,000 iterations, seed 501
set -e
OUT=${1:?output directory}
mkdir -p "$OUT/edge" "$OUT/api" "$OUT/internal"
C="corpus/script_assets_test.json corpus/wallet_corpus.json corpus/script_corpus.json corpus/edge_corpus.json"
for w in 1 2 3 4; do
  python3 tools/diff_fuzz_script.py corpus/edge_corpus.json --out "$OUT/edge" --worker $w --seed $((300 + w)) \
    --max-execs 1500000 > "$OUT/edge/worker_$w.log" 2>&1 &
done
wait
for w in 1 2 3 4; do
  python3 tools/fuzz_api_contract.py $C --out "$OUT/api" --worker $w --seed $((400 + w)) --max-execs 1500000 \
    > "$OUT/api/worker_$w.log" 2>&1 &
done
python3 tools/fuzz_internal.py --seed 501 --iters 1000000 --out "$OUT/internal/stats.json" > "$OUT/internal/log.txt" 2>&1 &
wait
