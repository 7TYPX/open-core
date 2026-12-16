#!/bin/sh
# SPDX-License-Identifier: MIT
# Line + branch coverage of electrum/script_interpreter.py by (A) Electrum's own tests with the full
# script_assets_test.json and (B) the 7TYPX fuzzer on all three corpora (fixed seeds and execution counts):
# assets, wallet (R-002 v1.2) and the targeted script corpus (v1.3, tools/gen_script_corpus.py 4000 11); v1.4 adds the
# edge corpus (tools/gen_edge_corpus.py 3000 13), the API-contract fuzzer and the direct-call checks (B4-B6).
# From the repository root:  ELECTRUM_DIR=/path/to/electrum sh tools/run_cov.sh OUT_DIR
set -e
OUT=$(mkdir -p "${1:?output directory}" && cd "$1" && pwd)
ROOT=$(pwd)
INC='*/electrum/script_interpreter.py'
( cd "$ELECTRUM_DIR" && ELECTRUM_SCRIPT_ASSETS_TEST_JSON="$ROOT/corpus/script_assets_test.json" COVERAGE_FILE="$OUT/.cov_A" \
  python3 -m coverage run --branch --include="$INC" -m pytest -q -p no:cacheprovider tests/test_script_interpreter.py \
  > "$OUT/A_tests.log" 2>&1 )
COVERAGE_FILE="$OUT/.cov_B1" python3 -m coverage run --branch --include="$INC" tools/diff_fuzz_script.py \
  corpus/script_assets_test.json --out "$OUT/fuzz_assets" --worker 1 --seed 901 --max-execs 60000 > "$OUT/B1.log" 2>&1
COVERAGE_FILE="$OUT/.cov_B2" python3 -m coverage run --branch --include="$INC" tools/diff_fuzz_script.py \
  corpus/wallet_corpus.json --out "$OUT/fuzz_wallet" --worker 1 --seed 902 --max-execs 60000 > "$OUT/B2.log" 2>&1
COVERAGE_FILE="$OUT/.cov_B3" python3 -m coverage run --branch --include="$INC" tools/diff_fuzz_script.py \
  corpus/script_corpus.json --out "$OUT/fuzz_script" --worker 1 --seed 903 --max-execs 60000 > "$OUT/B3.log" 2>&1
COVERAGE_FILE="$OUT/.cov_B4" python3 -m coverage run --branch --include="$INC" tools/diff_fuzz_script.py \
  corpus/edge_corpus.json --out "$OUT/fuzz_edge" --worker 1 --seed 904 --max-execs 60000 > "$OUT/B4.log" 2>&1
COVERAGE_FILE="$OUT/.cov_B5" python3 -m coverage run --branch --include="$INC" tools/fuzz_api_contract.py \
  corpus/script_assets_test.json corpus/wallet_corpus.json corpus/script_corpus.json corpus/edge_corpus.json \
  --out "$OUT/fuzz_api" --worker 1 --seed 905 --max-execs 60000 > "$OUT/B5.log" 2>&1
COVERAGE_FILE="$OUT/.cov_B6" python3 -m coverage run --branch --include="$INC" tools/fuzz_internal.py \
  --seed 906 --iters 20000 --out "$OUT/internal_stats.json" > "$OUT/B6.log" 2>&1
cd "$OUT"
COVERAGE_FILE=.cov_A python3 -m coverage report -m > A_report.txt
COVERAGE_FILE=.cov_B python3 -m coverage combine --keep .cov_B1 .cov_B2 .cov_B3 .cov_B4 .cov_B5 .cov_B6 >/dev/null
COVERAGE_FILE=.cov_B python3 -m coverage report -m > B_report.txt
COVERAGE_FILE=.cov_AB python3 -m coverage combine --keep .cov_A .cov_B1 .cov_B2 .cov_B3 .cov_B4 .cov_B5 .cov_B6 >/dev/null
COVERAGE_FILE=.cov_AB python3 -m coverage report -m > AB_report.txt
COVERAGE_FILE=.cov_B python3 -m coverage json -o B_report.json >/dev/null
COVERAGE_FILE=.cov_A python3 -m coverage json -o A_report.json >/dev/null
tail -n 3 A_report.txt B_report.txt AB_report.txt
