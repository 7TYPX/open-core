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
Each signature (`*.sig.json`) is committed next to the file it signs, in `reports/` and `verify/releases/`.

## Reproduce a report

Each report has a "Reproduction" section with the exact commands. Two things differ between those sections and
this repository:

- **Artifact archives.** The sections unpack `R-001-artifacts.v1.3.tar.gz` and `R-002-artifacts.v1.5.tar.gz`.
  Download them, with their detached signatures, from the
  [GitHub Releases](https://github.com/7TYPX/open-core/releases) of this repository or from the report pages:
  [R-001 files](https://7typx.com/reports/r-001) and [R-002 files](https://7typx.com/reports/r-002)
  (`https://7typx.com/reports/files/R-001-artifacts.v1.3.tar.gz`, `https://7typx.com/reports/files/R-002-artifacts.v1.5.tar.gz`).
  Check an archive before unpacking it:

  ```bash
  7typx-verify file R-002-artifacts.v1.5.tar.gz --trust verify/root-keys/2026-12-07
  ```

  The R-001 scripts and published results are also in `experiments/` here, byte for byte the same as in the
  archive. The R-002 harness and corpora are in `tools/` and `corpus/`; the published run statistics, logs and
  coverage reports (`fuzz_out/`) are only in the R-002 archive, and a rerun is compared with them.
- **Build dependencies.** On Debian or Ubuntu, install them first:
  `sudo apt-get install -y build-essential autoconf automake libtool pkg-config`
  (`build-essential` provides `make` and `g++`; Electrum builds `electrum_ecc`/libsecp256k1 from source, and the
  Bitcoin Core oracle in `tools/core_oracle` needs a C++ compiler and Rust).

The reports were signed before the verifier was published. Where a report says that the verification program is
"not published yet" or "available on request", that is out of date: the program is `7typx-verify` in `verify/`,
and the command in "Check a signature" checks the signatures. The signed reports are left unchanged so that their
signatures stay valid.

## Using this material

Both licences are free: use it, including commercially, without asking us and without paying us.

| Part | Licence | Full text | What it asks |
|---|---|---|---|
| Code, corpora, configuration | MIT | `LICENSES/MIT.txt` | keep the copyright line and the licence with any copy you distribute |
| Reports, STD-001, other documents | CC BY 4.0 | `LICENSES/CC-BY-4.0.txt` | credit 7TYPX Research, link to the source, name the licence, say what you changed |

GitHub's automatic licence detection may label this repository "CC BY 4.0" or "Other", because the repository
uses two licences. The table above and `NOTICE` say which licence applies to which part.

`CITATION.cff` has a citable form. `NOTICE` has the details, including the one thing the
licences do not give you: the 7TYPX name and wordmark are ours, so cite us by name but do
not label your own fork or service 7TYPX.

Security issues: see `SECURITY.md`.
