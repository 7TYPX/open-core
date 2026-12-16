# 7TYPX Research. Report R-002
## Differential testing of Electrum's script interpreter against Bitcoin Core

| | |
|---|---|
| **Document version** | 1.5 of 2026-12-15: disclosure timeline completed (§10); results unchanged. 1.4 of 2026-12-07, the version sent to the maintainers: an edge corpus, an API-contract fuzzer and direct-call checks bring the interpreter's coverage by our tools to 1407 of 1411 statements; the other 4 are unreachable (§6). Versions 1.0–1.3 were internal drafts and were not published |
| **Authors** | 7TYPX Research. Contact: security@7typx.com |
| **Subject** | `electrum/script_interpreter.py` (2224 lines) in spesmilo/electrum, commit `0e21e25cb51df534788b5ba44c41d80d602377cf` (master as of 2026-12-01). The module (commit `8ab55ec9`, authored 2026-10-21) and the check of unconfirmed transactions under `MEMPOOL_FLAGS` (commit `77066036`) were merged into master on 2026-11-28 (merge `1bb85080`, PR #11115). **This is unreleased code:** the module is not in tags `4.8.3` and `4.8.4` (`git tag --contains 8ab55ec9` is empty) |
| **Reference** | libbitcoinconsensus from Bitcoin Core 26.0 (Rust crate `bitcoinconsensus` 0.106.0+26.0) |
| **Method** | Differential testing (STD-001, M1). Final runs on 2026-12-07 (UTC) |
| **Artifacts** | Archive `R-002-artifacts.v1.5.tar.gz`: harness (`tools/`), wallet, targeted and edge corpora with their generators, the API-contract and direct-call drivers, run statistics and logs, calibration, coverage, `SHA256SUMS` |
| **Integrity** | Detached signatures `*.sig.json` for the report and the archive: Ed25519 + ML-DSA-65, the lab's working keys (certificate No. 1), certified by the root keys. Root key fingerprint: https://7typx.com/#keys. The verification program (`wcheck verify-file`) is available on request at security@7typx.com until its source code is published |
| **Disclosure** | No divergences found. Timeline: §10 |

Labels (STD-001): **[F]**: fact, verified by experiment or against the code; **[Est]**: reasoned estimate; **[H]**: hypothesis.

**Terms.**
- *Execution*: one generated transaction that both sides parsed: one call to Electrum's `verify_input` with the chosen consensus flags, one with `MEMPOOL_FLAGS`, and a check of the same input in Core. Skips (§4) are not counted as executions. Executions are not unique transactions: about 3 % are unmutated, some mutations change nothing, and there is no deduplication.
- *Divergence*: a different binary verdict (accepted / rejected). Error codes are not compared.
- *Out-of-contract exception*: any exception from `verify_input` other than `ScriptVerificationError`.

---

## 0. Summary

| Finding | Status |
|---|---|
| Over 29,998,969 executions on four corpora, Electrum's verdict under consensus flags matched Bitcoin Core: 0 divergences in either direction | [F] |
| Under `MEMPOOL_FLAGS` (the flags Electrum uses to check unconfirmed transactions from the server), Electrum never accepted an input that Core rejects by consensus (2,172,967 acceptances out of 29,998,969 executions) | [F] |
| 0 out-of-contract exceptions on both paths, consensus and `MEMPOOL_FLAGS` | [F] |
| Electrum's sighash (legacy and BIP143; 10 sighash byte values, including non-standard ones and the SIGHASH_SINGLE case with input index ≥ number of outputs) produces signatures that Core accepts: 3000/3000 | [F] |
| Over 5,999,776 checks of the verification API (spent outputs of other inputs unknown, as for an unconfirmed transaction; invalid arguments; any of the 2^21 flag sets), Electrum never accepted what Core rejects and raised only its documented errors: 0 contract violations | [F] |
| Electrum's own tests (with the full `script_assets_test.json`) cover 97 % of the interpreter's statements. The 7TYPX tools execute 1407 of 1411 statements and 787 of 790 branches and compare the behaviour with Core; 38 of these statements are not executed by Electrum's tests. The remaining 4 statements are unreachable defensive code (§6) | [F] |

**No divergences found.** This does not prove there are none: a finite input space was tested, line coverage does not enumerate all combinations of values (§6), and differences in transaction parsing and in policy rules are not visible to this harness (§7).

## 1. Why it matters

Under Electrum's threat model (`contrib/ci/llm_scanning/threat_model.md`) the server is untrusted. It may send unconfirmed transactions that appear to spend the user's coins. In master, Electrum checks the scripts of such inputs with its own port of Core's interpreter under `MEMPOOL_FLAGS` (`address_synchronizer.py:439-472`). If the port accepts an invalid signature, the server can show the user a spend that does not exist. If it rejects a valid one, the user does not see a real spend. An exception inside the interpreter is caught by the caller, sent to the crash reporter, and the transaction is treated as unverifiable (`address_synchronizer.py:466-471`): in effect this is a false rejection, not a crash of the program.

## 2. Threat model and scale

| What was tested | Item of Electrum's threat model | Result | Rating on Electrum's scale [Est] |
|---|---|---|---|
| Verdict agreement with Core (consensus) | High: *"Untrusted input not fully checked … Examples: a server or Lightning message that is not fully validated"* | 0 divergences | no findings |
| Acceptance under `MEMPOOL_FLAGS` of what Core rejects | same; accepting a forged spend gives a false picture of the balance | 0 cases | no findings |
| Exceptions on inputs from the server | High: DoS from the server | 0 out-of-contract exceptions | no findings |
| Time per check | High: CPU exhaustion from the server (the class that `77066036` addresses) | at most 193 ms per input (§4); not assessed as an attack | not assessed |

## 3. Harness

```
mutator ──► 7TYPX serializer (independent of Electrum) ──► the same bytes
   │                                                    ├──► Electrum: verify_input(flags F)  and  verify_input(MEMPOOL_FLAGS)
   │                                                    └──► Core 26.0: flags F  and  the full consensus set
   │      (with TAPROOT: bitcoinconsensus_verify_script_with_spent_outputs, otherwise …_with_amount)
comparison: Electrum(F) vs Core(F); Electrum(MEMPOOL) "accepted" while Core(consensus) "rejected" = dangerous divergence
```

- **Flags:** half of the executions use the full consensus set (P2SH, DERSIG, NULLDUMMY, CLTV, CSV, WITNESS, TAPROOT), half a random set (each flag with probability 0.7) with the constraints WITNESS ⇒ P2SH and TAPROOT ⇒ WITNESS. Without the first constraint Core stops on an assert; this was found while debugging the harness, and the oracle now answers such a line with an error instead of crashing.
- **`MEMPOOL_FLAGS`** are checked on **every** execution, including inputs that Core accepts. The dangerous direction is Electrum accepts, Core rejects by consensus. The opposite (Electrum stricter than Core: policy rules) is counted for information: 4,919,758 executions.
- **Mutations:** witness and scriptSig elements (bit and byte flips, truncation, opcode insertion, sighash byte substitution, corrupted DER lengths, substitution from other tests, annex); transaction fields (version, locktime, nSequence); outputs (amounts, scripts, adding and removing); spent outputs (amounts and scripts of other inputs: important for BIP341).
- **Determinism:** inputs depend only on the seed; the same seed and the same number of executions give the same sequence on any machine (verified by a repeat run).
- **Calibration before the runs:** all 3737 unmutated cases of `script_assets_test.json` (2244 success + 1493 failure), all 3000 cases of the wallet corpus, all 4000 cases of the targeted corpus and all 3000 cases of the edge corpus gave the expected verdict on both sides, 0 mismatches (`fuzz_out/calibration_*.log`).
- **Why Core 26.0:** it is the last version from which the `bitcoinconsensus` crate is built; libbitcoinconsensus was deprecated in Core 27.0 and removed in 28.0. Electrum ported the code from a later Core master (`3f9c55426a`). We know of no consensus changes between them in the tested flags. The one difference outside consensus that we know of is Pay-to-Anchor (Core 28): Electrum supports it (`IsPayToAnchor`, line 1968); it affects only policy and is not compared by this harness.

## 4. Runs

| Run | Corpus | Seed | Executions | Divergences (consensus) | Accepted under MEMPOOL while Core rejects | Exceptions | Skips |
|---|---|---|---|---|---|---|---|
| assets | `script_assets_test.json` (bitcoin-core/qa-assets, `unit_test_data/script_assets_test.json`; SHA-256 `cd789a58ec45916e1721cdd14e82ca4c93100959f1cef4e229b22e3bf539f095`): 2244 entries, of which 1473 p2tr, 291 p2sh, 209 other, 146 p2pk/bare, 85 p2wpkh, 24 p2pkh, 15 p2wsh | 1–4 | 11,999,588 | 0 | 0 | 0 | 412 |
| wallet | 7TYPX wallet corpus: 3000 p2pkh, p2wpkh, p2wpkh-p2sh, p2wsh and p2sh 2-of-3 transactions; 1–3 inputs and outputs; 10 sighash byte values; 159 SIGHASH_SINGLE signatures on an input with index ≥ number of outputs; SHA-256 `1e06879821c17c5594a73293468d9ebeabd7afbabebd5c0bab9cc8beea1f9958` | 101–104 | 5,999,829 | 0 | 0 | 0 | 171 |
| script (v1.3) | 7TYPX targeted corpus (`tools/gen_script_corpus.py 4000 11`): 4000 cases for the areas version 1.2 named as weakly exercised: 883 lock-time (CLTV/CSV, about half built to pass), 1311 arithmetic, stack and IF programs, 483 limits (op count, truncated pushes, stack depth, 520/521-byte pushes, large witness scripts), 900 `OP_CODESEPARATOR` (single and multisig), 423 `FindAndDelete` (single and multisig); wrapped bare (980), P2SH (1318) and P2WSH (1702); expected verdicts from the Core oracle; SHA-256 `99de9b3d9688907cc07ca28c8da0156db6d8ec6b1f3a5e8805153ccd342a2a2f` | 201–204 | 5,999,791 | 0 | 0 | 0 | 209 |
| edge (v1.4) | 7TYPX edge corpus (`tools/gen_edge_corpus.py 3000 13`): 3000 cases of exact shapes that random mutation rarely produces: 1001 signature encodings (BER long-form and zero-padded lengths, padded, oversized and out-of-range R/S, lengths past the end, every BIP66 rule, high S, undefined hash types), 659 malformed public keys (too short, wrong length for the prefix, unknown prefix, hybrid, off-curve, uncompressed in P2WSH; single and multisig), 337 off-curve Taproot key-path spends, 335 `OP_PUSHDATA1/2/4` under `OP_CODESEPARATOR`, 317 wrong-length witness programs and pay-to-anchor, 351 `OP_CHECKMULTISIG` op counts around 201; SHA-256 `a7d41414d782c8fa5b9455cdd76b65bbfd5f1267ec39f3f01cb0f213f19d9446` | 301–304 | 5,999,761 | 0 | 0 | 0 | 239 |
| **Total** | | | **29,998,969** | **0** | **0** | **0** | 1031 |

**Skips.** 1031 times Electrum refused to parse the transaction (`SerializationError` in `transaction.py`). In 238 of these Core accepted the script. All 238 are saved in the archive, and in every one the reason is the same: an output amount above MAX_MONEY. libbitcoinconsensus checks only the script, not amounts, and such a transaction is invalid by consensus anyway (CheckTransaction). Core rejected the other 793 as well; their reasons were not recorded. For Electrum this is a rejection, i.e. the safe direction. Lines the oracle could not process: 0.

**Check time under `MEMPOOL_FLAGS`** (the whole Electrum call including transaction parsing, single-threaded on the §9 machine under full load): at most 193 ms; the distribution is in `stats_*.json`. This is not an assessment of a CPU attack: the harness does not build transactions that target slow paths.

**API contract (v1.4, `tools/fuzz_api_contract.py`).** The script fuzzer always gives Electrum every spent output and only the two flag sets its wallet uses. In the wallet, `verify_input` is also called for unconfirmed transactions whose other inputs may be unknown. The API-contract fuzzer takes the same four corpora and mutations and checks Electrum against Core's verdict on the full data, 4 workers × 1,500,000 checks, seeds 401–404:

| Mode | Checks | Rule | Result |
|---|---|---|---|
| other inputs' spent outputs partly unknown | 1,386,097 | Core's verdict, or `MissingSpentOutputs` ("cannot tell") | 0 divergences; "cannot tell" 109,069 times |
| witness-v0 amount unknown | 923,071 | same | 0 |
| any of the 2^21 flag sets | 1,844,355 | combinations Core asserts against → `ValueError` (644,884, all refused; the oracle refused the 322,135 with WITNESS without P2SH too); otherwise accepting under F implies Core accepts under F's consensus part, and the consensus part matches Core | 0 |
| own spent output unknown, input index out of range, wrong number of spent outputs | 1,384,259 | `ValueError` (documented misuse) | 0 violations |
| `witness=None` instead of `()` | 461,994 | same verdict | 0 |

Totals: 5,999,776 checks, 0 acceptances of what Core rejects, 0 contract violations, 0 other exceptions.

**Direct-call checks (v1.4, `tools/fuzz_internal.py`).** 12,052,235 calls in 19 checks (seed 501, 1,000,000 iterations), 0 mismatches: helper functions called directly with random input against references written from Core's C++ source, the exhaustive check of the numeric dispatch, and signature hashes with and without the cache. What these calls show and what they do not is in §6.

**Early runs.** On 2026-12-01 runs were made with the first version of the harness (48.7 million executions, 0 divergences). In that version `MEMPOOL_FLAGS` were checked only on inputs that Core rejected, exceptions on that path were not counted, the seed was not recorded, and one of the runs was made with a version not yet committed to the repository. They are therefore excluded from the totals; their data is kept in `fuzz_out/run1`, `fuzz_out/run2`.

## 5. Sighash checks

1. **Core vectors:** Electrum's own tests (`sighash.json`, BIP341 vectors) pass. The full `script_assets_test.json` test (one of the 21 tests in `test_script_interpreter.py`) is skipped in Electrum's CI unless an environment variable is set; it passes locally.
2. **7TYPX signatures:** 3000 transactions signed via Electrum's `SignatureHash` (sighash bytes 0x00, 0x01–0x03, 0x04, 0x41, 0x81–0x83, 0xc3), all accepted by Core.
3. **Differential fuzzing** (§4).

Checks 2 and 3 use the same oracle (Core 26.0) and our serializer, and the Core vectors from item 1 serve as the seed corpus for item 3. These are different methods, but not independent confirmations.

## 6. Code coverage (coverage.py, lines + branches)

| Source | Coverage |
|---|---|
| Electrum's own tests (`test_script_interpreter.py` with the full assets file) | 97 %: 42 of 1411 statements not executed, 32 branches partially executed |
| 7TYPX tools, a separate run under coverage: script fuzzer on the four corpora (239,993 executions, seeds 901–904), API-contract fuzzer (59,998 checks, seed 905), direct-call checks (20,000 iterations, seed 906) | **1407 of 1411 statements, 787 of 790 branches**. Not executed: the 4 unreachable statements below and the 3 branches leading to them |
| The script fuzzer alone, by version | v1.2 (two corpora): 181 statements not executed; v1.3 (three): 72; v1.4 (four): the 72 are now reached as shown below |
| Statements executed by the 7TYPX tools and not by Electrum's tests | 38 |
| Both together | 1407 of 1411 statements |

**How the 72 statements that version 1.3 did not reach are reached now:**

| Tool | Statements | What | Compared with |
|---|---|---|---|
| Edge corpus, script fuzzer | 42 | `OP_PUSHDATA1/2/4` in `GetScriptOp`; public-key encoding errors (`STRICTENC`, `WITNESS_PUBKEYTYPE`) in `OP_CHECKSIG` and `OP_CHECKMULTISIG`; BIP66 failures; lax DER with long-form and zero-padded lengths, oversized and out-of-range R/S, lengths past the end; high S under `LOW_S`; ECDSA and x-only keys off the curve; the `OP_CHECKMULTISIG` op count; wrong-length v0 witness programs; pay-to-anchor | Core, on transactions |
| API-contract fuzzer | 13 | missing spent outputs (BIP143 amount, BIP341), index out of range, wrong number of spent outputs, `witness=None`, invalid flag combinations, `WITNESS_PUBKEYTYPE` without `STRICTENC` | Core, on the full data |
| Direct calls | 13 | `CheckMinimalPush` beyond 65,535 bytes, int32 saturation in `_getint`, `ConditionStack.all_true`, `CheckLowS` and `IsLowDERSignature` on invalid input, `FindAndDelete` with an empty pattern, the base signature checker, the sigversion asserts in `EvalChecksig` and `SignatureHashSchnorr` | references written from Core's source |
| Not executed | 4 | unreachable, see below | none |

The 13 statements reached by direct calls cannot be reached through a transaction: Electrum's own callers never pass such input (a push longer than 520 bytes is rejected before `CheckMinimalPush` sees it, and so on). Executing them shows that they would behave like Core if a later change made them reachable. They are not evidence about transactions.

**4 statements are unreachable:**

| Statement | What it is | Why it cannot run |
|---|---|---|
| 1174, 1209 | `AssertionError("invalid opcode")` at the end of the numeric dispatch | [F] checked by exhaustion: every opcode of both numeric ranges was executed under BASE and WITNESS_V0; each is handled, or rejected earlier as disabled (the disabled check precedes the dispatch; verified on the source) |
| 1382 | `OP_CHECKMULTISIG`: empty stack before the extra element is removed | [Est] the last length check guarantees at least i elements; the cleanup loop removes i − 1, so at least one remains |
| 1404 | `IndexError` handler → `UNKNOWN_ERROR` | [Est] every stack access is preceded by a length check; the handler ran neither in Electrum's tests nor in any of our runs (line 1403, the `except` clause, is evaluated when another exception, `MissingSpentOutputs`, passes through it) |

Running these 4 statements would require changing Electrum's code, which would test a different program; we did not do it. Bitcoin Core has the same defensive code (`assert`, `catch (...)`).

**What the figure does not mean.** Every reachable statement was executed and its behaviour compared with Core on the inputs we generated. This is not proof that no input exists on which Electrum and Core differ: coverage counts statements, not all combinations of values.

## 7. Limitations

- **Binary verdict only.** Error codes were not compared.
- **Transaction parsing is out of scope.** Our serializer produces only the canonical form. Electrum accepts non-canonical CompactSize and the segwit marker with empty witnesses (Core rejects them); such differences are not visible to this harness.
- **Policy flags** (`STRICTENC`, `MINIMALDATA`, `CLEANSTACK`, `LOW_S`, `NULLFAIL` etc.) are not supported by libbitcoinconsensus. The property tested is "accepted under `MEMPOOL_FLAGS` ⇒ valid by consensus". Where the consensus verdicts match, it mainly tests Electrum's monotonicity in flags. False rejections within policy (Electrum rejects what Core would accept into the mempool) are not visible.
- **The fuzzer is not coverage-guided** and does not re-sign transactions after mutation; the coverage in §6 was reached with hand-made corpora aimed at the remaining branches, not by search. Mutations of a correctly signed input mostly break the signature, so deep paths after a successful signature check are explored less.
- **Duration:** about 68 min on 4 cores (48 min assets and wallet, 7 min targeted corpus, 7 min edge corpus, 7 min API contract), not days.
- The function `verify_input` was tested; the logic around it in `address_synchronizer` was read but not fuzzed.
- We do not relate this to security fixes in Electrum releases: the module is not yet in any release.

## 8. Recommendations for Electrum (if the maintainers wish)

1. Add to CI a differential test against libbitcoinconsensus or libbitcoinkernel on the qa-assets corpus. The 7TYPX harness (MIT) can serve as a starting point.
2. Run the full `script_assets_test.json` test in CI, at least on a schedule.

## 9. Reproduction

```bash
git clone https://github.com/spesmilo/electrum && git -C electrum checkout 0e21e25cb51df534788b5ba44c41d80d602377cf
python3 -m pip install -e ./electrum                     # Electrum dependencies, including electrum_ecc (libsecp256k1)
mkdir r002 && tar -xzf R-002-artifacts.v1.5.tar.gz -C r002 && cd r002 && sha256sum -c SHA256SUMS
export ELECTRUM_DIR=$PWD/../electrum
(cd tools/core_oracle && cargo build --release --locked)
# script_assets_test.json: https://github.com/bitcoin-core/qa-assets, file unit_test_data/script_assets_test.json
echo "cd789a58ec45916e1721cdd14e82ca4c93100959f1cef4e229b22e3bf539f095  corpus/script_assets_test.json" | sha256sum -c
python3 tools/gen_wallet_corpus.py 3000 7 /tmp/wc.json && sha256sum /tmp/wc.json corpus/wallet_corpus.json   # identical
python3 tools/calibrate.py corpus/script_assets_test.json && python3 tools/calibrate.py corpus/wallet_corpus.json
sh tools/run_final.sh rerun          # 4 workers: assets 4 × 3 000 000, then wallet 4 × 1 500 000
python3 tools/gen_script_corpus.py 4000 11 /tmp/sc.json && sha256sum /tmp/sc.json corpus/script_corpus.json   # identical
python3 tools/calibrate.py corpus/script_corpus.json
sh tools/run_v13.sh rerun-v13         # targeted corpus: 4 × 1 500 000
python3 tools/gen_edge_corpus.py 3000 13 /tmp/ec.json && sha256sum /tmp/ec.json corpus/edge_corpus.json   # identical
python3 tools/calibrate.py corpus/edge_corpus.json
sh tools/run_v14.sh rerun-v14         # edge corpus 4 × 1 500 000, API contract 4 × 1 500 000, direct calls 1 000 000
sh tools/run_cov.sh rerun-cov        # coverage: Electrum's own tests and the fuzzer
```

With the same seed and number of executions, the counters in `rerun/*/stats_*.json` will match the published ones (except timings).

**Environment:** Intel Xeon @ 2.10 GHz, 4 vCPU, Linux, Python 3.13.18, Rust 1.97.0, `bitcoinconsensus` 0.106.0+26.0, `electrum_ecc` 0.0.8. Harness: SHA-256 `fdb83a73dcf26b8f8501e66e548196ff10557e4970c28f8a3b2877c370678237`; oracle: SHA-256 `aafd870ac40bb8e8e00c2bdc48fba37a4c77ddcb7370792875c90942a984cfae`. All of this is recorded in every `stats_*.json`. The assets runs were recorded at commit `c6811b87`, the wallet runs at `775ef35d` with the flag `dirty: true`, the targeted-corpus runs at `10ef661b` with `dirty: false` (same harness and oracle hashes); the edge-corpus and API-contract runs at `ff7bd211`, the direct-call run at `40c5b98`, both with `dirty: false`. The flag covers the whole repository: at that moment it held uncommitted files, including the checkpoint files of the runs themselves. The harness file is byte-identical in both commits (SHA-256 above), and the oracle source did not change between them (`git diff c6811b87 775ef35d -- tools/diff_fuzz_script.py tools/core_oracle corpus` is empty; the only additions to `tools/` between them are `run_cov.sh`, `fill_r002.py` and `build_artifacts.sh`). `tools/fill_r002.py` checks this before filling in the report.

## 10. Disclosure

| Date | Event |
|---|---|
| 2026-12-01 | Harness, calibration, first runs |
| 2026-12-07 | Three separate reviews of the report and the harness; harness v2; final runs; version 1.2 |
| 2026-12-07 | Targeted corpus for the weakly exercised areas, runs with the same harness; version 1.3 |
| 2026-12-07 | Edge corpus, API-contract fuzzer, direct-call checks; 1407 of 1411 statements; version 1.4 |
| 2026-12-09 | Version 1.4 sent to the Electrum maintainers by email before publication, with the artifacts and signatures |
| 2026-12-15 | Version 1.5: timeline completed |

## 11. References

- spesmilo/electrum: commits `0e21e25c`, `8ab55ec9`, `77066036`, `1bb85080`; threat model `contrib/ci/llm_scanning/threat_model.md`.
- Bitcoin Core 26.0, libbitcoinconsensus; release notes 27.0 (deprecation) and 28.0 (removal); Rust crate `bitcoinconsensus` 0.106.0+26.0.
- bitcoin-core/qa-assets: `unit_test_data/script_assets_test.json`.
- BIP16, BIP65, BIP66, BIP112, BIP141, BIP143, BIP147, BIP341, BIP342.
- 7TYPX STD-001 "Standard for Security Research of Technology Products".

## 12. How this report was produced

The harness, runs and text were prepared with the help of an AI assistant (Claude, Anthropic) under the direction of the lab. The figures in §0, §4 and §6 are taken from `stats_*.json`, the calibration logs and the coverage reports in the artifact archive, and can be reproduced with the commands in §9. Before publication the report and the harness underwent three separate reviews; the issues found have been corrected in this version (including a gap in the harness: `MEMPOOL_FLAGS` were previously not checked on every input).
