# 7TYPX: what is open and what stays closed

The rule: **anything a third party needs to check our claims is open; anything that earns money stays closed.**
Opening the checking side does not give away the business, because the value is in the data, the pipeline that
builds it, the reviewed labels and the service, not in the code that checks a signature or reruns an experiment.

## Open (planned public repository, MIT)

| Part | Why it is open | Source in this repository |
|---|---|---|
| Reports R-001, R-002 and future reports | the claims themselves | `REPORT-00*.md` |
| Everything needed to reproduce them | anyone must be able to rerun every number | `experiments/`, `tools/diff_fuzz_script.py`, `tools/calibrate.py`, `tools/gen_wallet_corpus.py`, `tools/gen_script_corpus.py`, `tools/gen_edge_corpus.py`, `tools/fuzz_api_contract.py`, `tools/fuzz_internal.py`, `tools/run_*.sh`, `tools/build_artifacts.sh`, `tools/core_oracle/`, `corpus/wallet_corpus.json`, `corpus/script_corpus.json`, `corpus/edge_corpus.json` |
| Signature verifier `7typx-verify` and the signing format | without it nobody can check that a file is ours | `wallet_check/wcheck/{canon,policy,signing,trust,delegation,docsign,ceremony,opencli,tlog}.py` |
| Browser ML-DSA verifier | the site checks signatures in the browser | `wallet_check/web/mldsa-verify.js` |
| Root public keys, ceremony log, working-key certificates, revocations | the trust anchor | `wallet_check/root-keys/` |
| Research standard STD-001 | how we work and what our labels mean | `STD-001-research-standard.md` |
| The public site as served | it is public anyway; open source lets anyone compare the deployed hash | `site/` (without the data pipeline) |
| Database release log (hashes of each signed snapshot, not the data) and its checker | proves a snapshot was not changed, back-dated or forked | `wallet_check/wcheck/tlog.py`; the log itself will be published with each release |

## Closed (stays in the private repository)

| Part | Why |
|---|---|
| The database: labels, sources, graph, clusters, snapshots | the product |
| Collectors and the build pipeline (`collectors/`, `sources/`, `package.py`, `update.py`, `graph.py`, `cluster.py`, `risk.py`, `model.py` schemas, `incidents.py`, `anomalies.py`, `corrections.py`, `recall.py`, `precision.py`, `benchmark.py`) | how the product is made |
| Address check and company check (`check.py`, `qaccount.py`, `qhistory.py`, `qmove.py`, `qsource.py`, `pqaudit.py`, `COMPANY-CHECK.md`) | paid service |
| Quantum exposure pipeline (`site/build_quantum.py`, `quantum.py` bulk mode) | paid audits; the per-address method is described publicly |
| Automatic scanning of other projects (`tools/autoscan.sh`, `tools/recon.py`, `autoscan-results/`, `variant/`) | research lead generation; also contains unconfirmed hypotheses about third-party projects that must never be published unverified |
| Grant drafts, technical assignments, outreach drafts, prices | internal |

## How the public copy is made

`tools/build_public.sh OUT` builds the public tree **from an allowlist** (nothing enters unless named), renames
the verifier package to `typx_verify`, and refuses to finish if the tree contains a local path, an account or
project id, a private key, or an internal file name. The public repository starts from that tree as one new
commit; the private repository and its history stay as they are. Nothing is published without the owner's decision.
