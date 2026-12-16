# 7TYPX-STD-001
## Standard for Security Research of Technology Products

**Version:** 1.0 of 2026-12-01
**Horizon:** 2026–2056
**Status:** living document; annual review (§13)

Labels used in the text:
- **[F]**: a verifiable fact as of the version date;
- **[Est]**: a reasoned estimate;
- **[H]**: a hypothesis or scenario, not a fact.

---

## 0. Purpose

The standard defines **how 7TYPX Research investigates any technology product**: a wallet, protocol, cryptographic library, smart contract, firmware, cloud service or AI system. It sets the work procedure, the requirements for evidence and the format of the result, so that:

1. we find real vulnerabilities instead of restating the obvious;
2. every conclusion survives independent verification;
3. the methodology does not go stale when ciphers, technologies and competitors change.

A project brief (an internal document for a specific project) is the application of the standard to a specific target. The standard takes precedence over the project brief.

## 1. Principles (fixed)

1. **Evidence over opinion.** No reproducer, no finding.
2. **Independence.** A conclusion does not depend on who pays. Declining an engagement is better than a paid-for conclusion.
3. **Explicit assumptions.** For each property we state the assumptions under which it holds and what breaks it first.
4. **No defects found ≠ secure.** We always state what was not checked.
5. **Rule of three methods.** A significant conclusion is confirmed by three independent methods. A contradiction between them is a reason to go back to the initial assumptions, not to pick the convenient result.
6. **Do not invent.** The unknown is called unknown. A forecast is labelled [H].
7. **Do no harm.** We work only within the permitted scope (§2).

## 2. Legal and ethical boundaries

| Permitted | Not permitted |
|---|---|
| Open source code, local builds, our own test networks (regtest, testnet forks, local L1/L2) | Testing other parties' production systems without written permission |
| Bug bounty programmes, strictly within their scope | Going outside scope, social engineering, DoS of real networks |
| Contracted projects with a written definition of scope | Attack tooling for use against third parties |
| Our own models and simulations | Using a discovered vulnerability, except for a demonstration on our own test bed |

**Vulnerability disclosure.**
- Privately, through the vendor's channel (`SECURITY.md`, `security.txt`, bug bounty).
- Default deadline: 90 days until publication, by agreement with the vendor. For actively exploited vulnerabilities the deadline is shorter.
- Publication only after a fix or once the agreed deadline has passed.

**Log.** Every action against a target is recorded: date, commit, command, result. The log is the basis of the lab's legal protection.

## 3. Evidence levels

| Level | Content | Name in the report |
|---|---|---|
| E0 | An idea, analogy, or scenario from history or fiction | hypothesis |
| E1 | Suspicious code found; a path from untrusted input is not proven | observation |
| E2 | Path proven by reading the code and tracing calls | probable vulnerability |
| E3 | Reproduced by a test or on an isolated test bed | **confirmed vulnerability** |
| E4 | E3 + three independent methods + rating on the vendor's scale | ready for disclosure |
| E5 | Confirmed by the vendor (advisory, CVE) or formally proven | closed |

Only E3 and higher material is given to the client and the vendor. E0–E2 stay in the internal hypothesis log.

## 4. Research life cycle

### Phase 0. Reconnaissance (1–3 days)
- `tools/recon.py <repository>`, automatically:
  - security documents;
  - map of automated defenders in CI;
  - hot zones: churn, new files, density of security commits;
  - cryptographic BOM.
- Manually:
  - the vendor's threat model;
  - the disclosure channel;
  - bug bounty and its scope;
  - **history of published vulnerabilities** (advisories, CVEs, release notes);
  - who else is looking (credits in releases) and with what (AI review, OSS-Fuzz, external audits).
- **Result:** reconnaissance report.

### Phase 1. Threat model
- If the vendor has a threat model, **we adopt it as the scale**. A finding the vendor considers "working as intended" is not sold.
- If there is no model, we build our own: assets → untrusted inputs → trust boundaries → adversaries (remote, network, counterparty, malicious user input, supply chain, physical access, future quantum adversary).
- **Result:** threat model document.

### Phase 2. Target prioritisation

Component score:

```
Priority = Impact × Reachability_from_untrusted_input × Novelty_and_churn × (1 − Automated_coverage)
```

Each factor is scored from 1 to 5. The last factor is the main source of advantage: we go where automated checks are blind by design.

**Result:** ranked list of targets.

### Phase 3. Research
Methods are chosen from the catalogue (§5) to fit the product type (§6). Each target gets at least two methods of different classes (static + dynamic, or manual + automated).

### Phase 4. Confirmation
Reproducer, three methods, check against the threat model, an attempt to refute our own finding ("devil's advocate").

### Phase 5. Rating
- The vendor's scale (mandatory);
- CVSS v4.0 (additional);
- for cryptography, the security margin in bits, with the assumptions stated.

### Phase 6. Disclosure (§2)

### Phase 7. Publication and capitalisation
Public write-up after the fix, knowledge base update, new methods added to the lab's tooling (§11).

## 5. Method catalogue

Each method is described by three questions: what it catches, where automated tools are blind, and when to apply it.

| Code | Method | What it catches | Why it is an advantage |
|---|---|---|---|
| M1 | Differential testing against a reference (Bitcoin Core, another implementation of the protocol, the specification) | Semantic divergences: accepting what is invalid, rejecting what is valid | Needs a second executor; diff review does not have one |
| M2 | Coverage-guided fuzzing (libFuzzer, AFL++, atheris, cargo-fuzz, Hypothesis) | Crashes, hangs, exceptions in parsers | Needs hours of compute, not reading |
| M3 | "Hostile party" test bed (server, peer, counterparty, oracle, provider) | Multi-step protocol attacks, races, replays | State and timing are not visible in a single file |
| M4 | Invariant and liveness checking (TLA+, property-based, model checking) | "Funds can always be recovered before the deadline", "state never rolls back" | A property of the whole system, not of a line |
| M5 | Variant analysis of disclosed vulnerabilities and fixes | Related bugs next to the old ones | Automated tools review the change, not the neighbouring code |
| M6 | Trust boundary and data flow (taint) analysis | Untrusted data in a dangerous sink: signing, UI, exec, path | Cross-module chains |
| M7 | Cryptographic audit of the implementation (§7) | Errors in parameters, nonces, KDFs, modes, point validation | Needs mathematics, not patterns |
| M8 | Side channels (timing, cache, power, errors): dudect, ctgrind, statistics | Secret leaks through behaviour | Invisible in the code logic |
| M9 | Formal verification of the core (Lean 4, Coq, Dafny, Kani, Certora, Halmos) | A proof or counterexample for a critical property | Yields E5 |
| M10 | Supply chain (pins, hashes, reproducible builds, CI secrets) | Ways for foreign code to get into a release | Often outside the focus of code audits |
| M11 | Recovery paths and rare branches (backups, migrations, old formats, restart in the middle of an operation) | Bugs in code that almost never runs | Rarely changed, so rarely reviewed |
| M12 | Economic and game-theoretic analysis (incentives, griefing, MEV, fees) | Attacks that pay off for a rational adversary | The code is correct, the mechanism is not |
| M13 | Monitoring master within a day of a commit (M5 + M6 on fresh changes) | Regressions before release | Staying ahead of the release cycle |
| M14 | AI-assisted search with manual verification | Scaling hypotheses | Used as a generator of E0–E1, never as evidence |
| M15 | Quantitative estimate of security and quantum resources (§8) | Real margin in bits and years | This is our scientific specialisation |

## 6. Matrix "product type → surfaces → methods"

| Type | Main untrusted inputs | Typical vulnerability classes | Priority methods |
|---|---|---|---|
| Wallet (hot, mobile, desktop) | servers, P2P, QR/URI/PSBT, backups, UI localisation files | substitution of what is being signed; phishing through the UI; key leaks; DoS | M1 M2 M3 M6 M7 M11 |
| Lightning and payment channels | peers, onion, gossip, watchtower | state rollback, missed deadline, HTLC loss | M3 M4 M5 M12 |
| Hardware wallet, HSM, firmware | USB/BLE, host, physical access | side channels, fault injection, PIN bypass, attack via the host | M8 M9 M2 M10 |
| Cryptographic library | any API inputs | divergence from the specification, timing, edge-point validation | M1 M7 M8 M9 M2 |
| Smart contract, L2, bridge | transactions, oracles, bridges | logic, reentrancy, rounding, economics, governance | M4 M9 M12 M1 |
| Protocol (TLS, messenger, VPN) | network, server, the other participant | downgrade, state desynchronisation, metadata | M1 M3 M4 M9 |
| ZK, MPC, threshold signatures | proofs, participants | under-constrained circuits, malicious participants | M9 M1 M7 M3 |
| Cloud, API, SaaS | HTTP, tokens, multi-tenancy | authorisation, SSRF, cross-tenant leaks | M6 M2 M3 M10 |
| AI systems and agents with access to money and tools | prompts, documents, tool responses | prompt injection, privilege escalation, data leaks | M3 M6 M4 M14 |
| PQ implementations (ML-KEM, ML-DSA, etc.) | ciphertexts, signatures, keys | timing (the KyberSlash class [F]), hybrid-mode errors, key validation | M1 M7 M8 M9 |

A new product type is added here with the first project of that type.

## 7. Cryptographic assessment module

Every cryptographic function of a product is checked across seven layers, bottom up:

1. **Mathematical assumption:** the problem it rests on (ECDLP, factoring, LWE/MLWE, hash functions, codes) and its quantum status.
2. **Parameters:** key sizes, curves, KDF iteration counts, nonce and tag lengths. Compared with current recommendations (NIST, BSI, ANSSI, OWASP), citing the document version.
3. **Construction:** mode (AEAD or CBC+MAC), domain separation, salt, context binding.
4. **Implementation:** conformance to the specification (test vectors + differential testing), handling of edge-case inputs.
5. **Side channels:** constant time, leaks through errors (oracles), memory.
6. **Composition in the protocol:** replays, downgrade, cross-protocol attacks.
7. **Key and randomness management:** generation, storage, rotation, backups, destruction, RNG.

The result is a table by layer, labelled **[F]/[Est]/[H]**, with the security margin in bits (classical and against a quantum adversary).

## 8. "30 years" module: long-term resilience

### 8.1 Honest position
**Nobody knows** which ciphers, attacks and technologies will exist in 2056. So the standard does not guess the future. Instead it:
1. records what is known now [F];
2. describes scenarios by horizon [H];
3. rates products by properties that help under any scenario;
4. regularly checks against indicators (§8.5) and revises its conclusions.

### 8.2 Known as of 2026-12-01 [F: recheck the status at every review]
- NIST published the post-quantum standards FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) in August 2024.
- In March 2025 NIST selected HQC as an additional KEM based on a different mathematical assumption (codes).
- FN-DSA (Falcon) is being prepared as FIPS 206; check the current status.
- Draft NIST IR 8547 proposes deprecating RSA and ECC by 2030 and disallowing them by 2035 (for the 112-bit level). Check the final status.
- The hybrid key exchange X25519MLKEM768 is deployed in the major TLS stacks.
- Published resource estimates for quantum attacks are falling over time:
  - ECDLP-256: on the order of 2330 logical qubits (Roetteler et al., 2017);
  - RSA-2048: under 1 million physical qubits, about a week (Gidney, 2025).
  These are estimates, not existing machines.
- Implementation vulnerabilities in PQ algorithms have already occurred: for example, KyberSlash, timing leaks in Kyber implementations.
- Large-scale AI-assisted vulnerability search is already under way: for example, Electrum shipped 5 security releases in 5 months of 2026 and runs AI review in CI.
- Post-quantum output types are being discussed for Bitcoin (for example, the BIP-360 proposal). Check the status.

### 8.3 Scenarios by horizon [H]

| Horizon | Likely developments | What this means for assessment |
|---|---|---|
| **H1: 2026–2031** | Mass migration to PQ and hybrids; errors in migration and algorithm negotiation; side channels in PQ implementations; AI vulnerability search makes simple bugs cheap; supply chain attacks | Value shifts to deep multi-step and cross-module bugs, to migration audits and to PQ implementations |
| **H2: 2031–2041** | A cryptographically relevant quantum computer (CRQC) may appear, timing uncertain; bans on RSA/ECC in regulated industries; PQ signatures in blockchains and the problem of old coins with exposed public keys; FHE, ZK and MPC in production; AI agents managing money | Audits of crypto agility and data lifetimes; audits of ZK schemes; AI agent security; assessing "what is exposed today and will be read tomorrow" |
| **H3: 2041–2056** | Unknown. Possible: advances in lattice cryptanalysis (hence the need to diversify assumptions, including hash-based signatures), quantum networks, new computing paradigms (neuromorphic, optical, biological), brain-computer interfaces as a new class of secret holders | The lasting principles (§8.4) and methodology (§4–5) remain; specific modules get rewritten |

### 8.4 Product properties that help under any scenario
Assessed in every project:

1. **Crypto agility:** an algorithm is replaced by configuration or a format version, not by rewriting the system; there is downgrade protection.
2. **Diversified assumptions:** critical functions do not rest on a single mathematical problem (hybrids; hash-based signatures as a fallback).
3. **Accounting for secret lifetimes** (Mosca's inequality): if `x + y > z`, the data is already at risk. Here x is how long the data must stay secret, y is the migration time, z is the time until a CRQC appears. This is the "harvest now, decrypt later" threat.
4. **Minimal exposure of public keys and metadata** (example from R-001: an xpub plus one key give the whole account).
5. **Verifiability:** formal specifications, reproducible builds, test vectors.
6. **Recoverability:** migration and recovery without loss of funds or data.

### 8.5 Indicators to monitor
Quarterly review, recorded in the "Horizon" log:
- number of logical qubits and error rates in the best public systems (IBM, Google, Quantinuum, etc.);
- the best published resource estimates for ECDLP-256 and RSA-2048;
- cryptanalysis records for lattices, codes and isogenies (IACR ePrint);
- status of standards (NIST CSRC, IETF CFRG, BSI, ANSSI) and regulatory deadlines;
- vulnerability classes in advisories and CVEs for the quarter; what AI tools have started to find automatically;
- new product classes on the market.

A **trigger event** (for example, a resource estimate halves or an attack on an assumption appears) leads to an unscheduled review of §8 and a reassessment of issued conclusions.

### 8.6 "Post-Quantum Readiness Assessment" product (PQR)

| Level | Criterion |
|---|---|
| PQR-0 | No inventory of cryptography |
| PQR-1 | A cryptographic BOM (CBOM) exists |
| PQR-2 | A risk assessment by data and key lifetime exists (Mosca's inequality) |
| PQR-3 | Crypto agility is proven: an algorithm can be replaced without rewriting, and there is downgrade protection |
| PQR-4 | A hybrid or PQ mode is deployed and verified (vectors, differential testing, timing) |
| PQR-5 | PQ mode by default, a plan to retire classical cryptography, formal or independent verification of the core |

## 9. Report format

1. Summary: conclusions with E levels and [F]/[Est]/[H].
2. Target: version, commit, scope, what is excluded.
3. Threat model and scale.
4. Findings: component, source, boundary violated, severity, reproducer, three methods, fix, disclosure status.
5. Cryptographic audit by layer (§7) and PQR level (§8.6).
6. Limitations: what was not checked and why.
7. Reproduction: commands, hashes, environment.
8. Appendices: raw experiment data.

## 10. Quality control

- Every experiment is a script plus a raw result in the lab's repository; the report links to them.
- Contradiction log: every divergence between methods and how it was resolved (example: E2b in R-001).
- We do not repeat a check without a new justification.
- Internal "red" review before sending: an attempt to refute our own finding.
- If something could not be checked, we write "not checked", not "probably fine".

## 11. Lab tooling (evolving)

| Tool | Status |
|---|---|
| `tools/recon.py`: reconnaissance, defender map, hot zones, CBOM | **ready** (v1, tested on Electrum) |
| Fuzz harness templates (Python/atheris, Rust/cargo-fuzz, C/libFuzzer) | planned |
| "Hostile party" framework (JSON-RPC, P2P, HTTP, Nostr) | planned (first use: Electrum) |
| Differential tester "implementation ↔ reference" | planned |
| PQR scanner: CBOM → draft PQR level | planned (based on `recon.py`, §4) |
| Calculator for quantum resources and Mosca's inequality | planned |

## 12. Commercial services

| Service | Methods | Result |
|---|---|---|
| Independent product security audit | all of §4 | §9 report |
| Cryptographic architecture audit | §7, M1 M7 M8 M9 | layer-by-layer table and margin in bits |
| Post-quantum readiness assessment | §8, PQR | PQR level and migration roadmap |
| Audit of migration to PQ and hybrids | M1 M7 M8, §8.4 | conclusion on correctness and crypto agility |
| "Depth beyond AI review" | M1 M3 M4 M5 M11 | findings in places automated tools cannot see |
| Security monitoring subscription | M13, §8.5 | monthly reviews and early warning |

Public reputation is built on confirmed disclosures (E5), open tools (§11) and regular publication of the "Horizon" log.

## 13. Revision of the standard

- **Quarterly:** the "Horizon" log (§8.5).
- **Annually:** review of §5–§8, recheck of all [F] items in §8.2.
- **Every 5 years:** full revision against the fixed principles of §1 and §2.
- **Unscheduled:** on a trigger event (§8.5).
- Every change is recorded in the version log with its reason.

## Version log
| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-12-01 | First edition. Based on experience from the Electrum project (R-001) |
