# 7TYPX Research — public part

7TYPX is an independent security lab. This repository holds everything needed to check what we publish:
the reports, the code and data to reproduce every number in them, and the program that verifies our signatures.
Our address database and paid services are not here (see `OPEN-CORE.md`).

| Folder | What |
|---|---|
| `reports/` | R-001 (Electrum key protection), R-002 (Electrum script interpreter vs Bitcoin Core) |
| `experiments/` | R-001 experiments |
| `tools/`, `corpus/` | R-002 differential-testing harness and the Bitcoin Core oracle |
| `verify/` | `7typx-verify`: checks 7TYPX signatures (Ed25519 + ML-DSA-65), plus the browser ML-DSA verifier |
| `verify/root-keys/` | root public keys, ceremony log, working-key certificates |
| `site/` | the source of https://7typx.com as served |

## Check a signature

```bash
python3 -m pip install ./verify
7typx-verify fingerprint verify/root-keys/2026-12-07
7typx-verify file reports/REPORT-002-electrum-script-interpreter.md --trust verify/root-keys/2026-12-07
```

The fingerprint must be `7TYPX-SH59-WVU8-C4H9-LEQG-VVJ3-9GHM-QYDD-83AX`, the same as at https://7typx.com/#keys.
Signatures (`*.sig.json`) are attached to each release.

## Reproduce a report

Each report has a "Reproduction" section with the exact commands.

## Using this material

Both licences are free: use it, including commercially, without asking us and without paying us.

| Part | Licence | Full text | What it asks |
|---|---|---|---|
| Code, corpora, configuration | MIT | `LICENSES/MIT.txt` | keep the copyright line and the licence with any copy you distribute |
| Reports, STD-001, other documents | CC BY 4.0 | `LICENSES/CC-BY-4.0.txt` | credit 7TYPX Research, link to the source, name the licence, say what you changed |

`CITATION.cff` has a citable form. `NOTICE` has the details, including the one thing the
licences do not give you: the 7TYPX name and wordmark are ours, so cite us by name but do
not label your own fork or service 7TYPX.

Security issues: see `SECURITY.md`.
