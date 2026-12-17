#!/bin/sh
# SPDX-License-Identifier: MIT
# Deterministic artifact archives for R-001 and R-002 (sorted, fixed mtime/owner, gzip -n).
# From the repository root:  sh tools/build_artifacts.sh   → dist/R-00{1,2}-artifacts.tar.gz
set -e
ROOT=$(pwd)
mkdir -p dist
pack() {  # $1 = staging dir, $2 = output
  (cd "$1" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)
  tar --sort=name --mtime='2026-12-07 00:00Z' --owner=0 --group=0 --numeric-owner -C "$1" -cf - . | gzip -n9 > "$2"
  rm -rf "$1"
}
S=$(mktemp -d)
cp -r experiments "$S/"
rm -rf "$S/experiments/rerun" "$S/experiments/__pycache__"
pack "$S" "$ROOT/dist/R-001-artifacts.tar.gz"

S=$(mktemp -d)
mkdir -p "$S/tools/core_oracle/src" "$S/corpus" "$S/fuzz_out"
cp tools/diff_fuzz_script.py tools/calibrate.py tools/gen_wallet_corpus.py tools/gen_script_corpus.py tools/run_final.sh \
   tools/gen_edge_corpus.py tools/fuzz_api_contract.py tools/fuzz_internal.py tools/run_v14.sh \
   tools/run_v13.sh tools/run_cov.sh "$S/tools/"
# fill_r002.py fills the report from the run statistics in the private repository and is not published.
[ -f tools/fill_r002.py ] && cp tools/fill_r002.py "$S/tools/"
# The published archives are attached to the GitHub Releases unchanged; this script needs fuzz_out/ from the
# private repository, so a rebuild here is only possible after unpacking the published R-002 archive.
cp tools/core_oracle/Cargo.toml tools/core_oracle/Cargo.lock "$S/tools/core_oracle/"
cp tools/core_oracle/src/main.rs "$S/tools/core_oracle/src/"
cp corpus/wallet_corpus.json corpus/script_corpus.json corpus/edge_corpus.json "$S/corpus/"
cp fuzz_out/calibration_assets.log fuzz_out/calibration_wallet.log fuzz_out/calibration_script.log fuzz_out/calibration_edge.log "$S/fuzz_out/"
mkdir -p "$S/fuzz_out/final"
cp -r fuzz_out/final/assets fuzz_out/final/wallet fuzz_out/final/script \
   fuzz_out/final/edge fuzz_out/final/api fuzz_out/final/internal "$S/fuzz_out/final/"
mkdir -p "$S/fuzz_out/final/coverage"
(cd fuzz_out/final/coverage && cp A_report.txt B_report.txt AB_report.txt A_report.json B_report.json A_tests.log \
   B1.log B2.log B3.log B4.log B5.log B6.log internal_stats.json gaps.ru.txt gaps.en.txt "$S/fuzz_out/final/coverage/")
for v in v1.3 v1.2; do
  mkdir -p "$S/fuzz_out/final/coverage-$v"
  (cd fuzz_out/final/coverage-$v && cp A_report.txt B_report.txt AB_report.txt B_report.json gaps.ru.txt gaps.en.txt \
     "$S/fuzz_out/final/coverage-$v/")
done
pack "$S" "$ROOT/dist/R-002-artifacts.tar.gz"
sha256sum dist/R-00?-artifacts.tar.gz
