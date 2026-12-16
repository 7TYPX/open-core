# 7TYPX Research. Report R-001
## Electrum: protection of keys at rest, seed entropy, and public key exposure to a quantum adversary

| | |
|---|---|
| **Document version** | 1.3 of 2026-12-15: adds the maintainers' issue #3147 for findings 1 to 3 and completes the disclosure timeline (§10); findings and measurements are unchanged from 1.2 (2026-12-07), the version sent to the maintainers. Versions 1.0 (2026-12-01) and 1.1 (2026-12-07) were internal drafts and were not published |
| **Authors** | 7TYPX Research. Contact: security@7typx.com |
| **Subject** | spesmilo/electrum, commit `0e21e25cb51df534788b5ba44c41d80d602377cf` (master as of 2026-12-01, after the 4.8.4 release; not a release). At this commit the files `storage.py`, `crypto.py`, `mnemonic.py`, `keystore.py`, `bip32.py` are identical to tag `4.8.4` (`git diff 4.8.4 0e21e25c` over them is empty), so findings 1–3 and 5–7 also apply to the 4.8.4 release. For finding 4, the line numbers in 4.8.4 are given separately |
| **Method** | Reading the source code and computational experiments on our own test keys (STD-001 §7). No third-party systems or other people's wallets were touched |
| **Artifacts** | Archive `R-001-artifacts.v1.3.tar.gz`: experiment scripts, raw results, test log, `SHA256SUMS` |
| **Integrity** | Detached signatures `*.sig.json` for the report and the archive: Ed25519 + ML-DSA-65, the lab's working keys (certificate No. 1), certified by the root keys. Root key fingerprint: https://7typx.com/#keys. The verification program (`wcheck verify-file`) is not published yet; until its source code is, it is available on request at security@7typx.com |
| **Disclosure** | The report contains no vulnerabilities. The weak password hashing in findings 1 to 3 is known to the maintainers and tracked publicly as issue #3147 (https://github.com/spesmilo/electrum/issues/3147), open since 2017-10-29. A separate availability bug, unrelated to the findings below, was reported with this report and fixed in PR #11372 (https://github.com/spesmilo/electrum/pull/11372). Timeline: §10 |

Labels (STD-001): **[F]**: fact, verified against the code or by experiment; **[Est]**: reasoned estimate; **[H]**: hypothesis. The experiments are called Exp. 1–3 so as not to confuse them with the evidence levels E0–E5 of STD-001 (those levels describe vulnerabilities, and there are none here).

---

## 0. Summary

| # | Finding | Status | Significance |
|---|---|---|---|
| 1 | Keys inside the keystore are encrypted with AES-256-CBC under the key `sha256d(password)`, with no salt and no iterations (`crypto.py:229-234`). | [F] code + Exp. 1 | Real protection against guessing comes from the second layer, file encryption. The same format is implemented in public password-recovery tools (§11). Known to the maintainers: issue #3147 |
| 2 | The wallet file is encrypted with ECIES. The key is derived from the password via PBKDF2-HMAC-SHA512 with **1024 iterations and an empty salt** (`storage.py:194-199`). | [F] code + Exp. 1 | 205 times fewer iterations than OWASP recommends for PBKDF2-HMAC-SHA512 (210 000): about 7.7 bits less margin |
| 3 | Because the salt is empty, the "password → key" transform is the same for all wallets: it can be computed once and applied to any number of files. What remains is work per (file, password) pair: ECDH with the file's ephemeral key and decryption of one AES block. In our measurements this is at most 1/16 of a full check. | [F] Exp. 1 | Protection against a multi-target attack is partial |
| 4 | The file is encrypted if the user has set a password: the password page of the Qt wizard sets `encrypt=True` (`gui/qt/wizard/wallet.py:1013`, in 4.8.4 `:1012`); in the CLI, `create`/`restore` default to `encrypt_file=True` (`commands.py:304,326`, in 4.8.4 `:305,327`). A wallet without a password is not encrypted. | [F] code | Neither item 1 nor item 2 applies to such a file: keys and xpub are stored in the clear |
| 5 | A segwit-type seed (12 words) has about **2^119.9** admissible values; the Shannon entropy of the selection is ≈ **119.3 bits**, not the 132 bits logged by `make_seed` (`mnemonic.py:212`). | [Est] analysis + model + frequency check | Sufficient against classical guessing with a large margin |
| 6 | Whoever holds the account xpub (`m/0'`) and **one** non-hardened child private key obtains the private key of the entire account (1000/1000). | [F] Exp. 3 | Known property of BIP32. Electrum itself warns about this in the key export dialog (`gui/qt/main_window.py:2472`) |
| 7 | A quantum computer running Shor's algorithm does **not** by itself remove the file encryption: neither k nor P = k·G is on disk, and the ephemeral R gives nothing without P. Of the known quantum algorithms, only Grover's speeds up password search. | [Est] | For an encrypted file, the post-quantum threat reduces to the strength of the password and the KDF. For a file without a password (item 4) it does not: the xpub is stored in the clear |
| 8 | Electrum itself opens public Lightning channels (whose funding keys are revealed via gossip) only with `EXPERIMENTAL_LN_FORWARD_PAYMENTS` (`lnpeer.py:1010`). Incoming channels are not accepted under default settings (`lnworker.py:1112-1121`, `lnpeer.py:1313`). | [F] code | Incoming channels under other settings were not analysed in this report (§8) |

**No vulnerabilities were found.** Not finding defects does not prove security. Only the listed modules and properties were examined (§8).

## 1. Threat model and severity scale

We use Electrum's threat model `contrib/ci/llm_scanning/threat_model.md` (at commit `0e21e25c`; the file was added on 2026-11-09, after the 4.8.4 release, and is written as a rubric for automated bug finding). The boundary relevant to this report: *"Encrypted wallet data reveals nothing useful without its password"*. The model rates a bypass of any boundary as Critical. Separately, it rates as "Medium or lower": *"Anything that needs an attacker with code execution as the user, write access to the user's data directory, or physical access, except where a boundary above says otherwise"*.

The adversary in this report has a **copy** of the wallet file (stolen laptop, cloud backup) but not the password. The boundary is **not bypassed**: the data is revealed only to someone who has guessed the password. Findings 1–3 estimate the cost of such guessing; they describe the security margin, not a bypass.

| Finding | Boundary | Rating on Electrum's scale [Est] |
|---|---|---|
| 1–3 | "Encrypted wallet data…" holds; the cost of password guessing is assessed | Not a vulnerability; possible hardening |
| 4 | A wallet without a password is outside this boundary by definition | Not a vulnerability; by design |
| 5, 6, 7 | none | Not a vulnerability |
| 8 | none | Not a vulnerability |

## 2. Architecture of key protection at rest [F]

```
password ──► sha256d ─────────────────► AES-256-CBC(random IV) ──► seed / xprv / privkeys in JSON   (crypto.py:229, keystore.py)
   │
   └────► PBKDF2-SHA512(salt=b'', c=1024) ──► k (secp256k1) ──► P = k·G   (storage.py:194-199)
                                                             │
file = base64( "BIE1" ‖ R ‖ AES-128-CBC(zlib(JSON)) ‖ HMAC-SHA256 )     (crypto.py:454-500)
   R = r·G: fresh ephemeral key on every write (crypto.py:464)
   SHA512( compressed point r·P ) → IV [0:16] ‖ AES key [16:32] ‖ MAC key [32:64]   (crypto.py:466-467)
   MAC covers "BIE1" ‖ R ‖ ciphertext; data is zlib-compressed before encryption (storage.py:229)
```

- Password check for the file: MAC, then `P == P(password)` (`storage.py:236-246`).
- For the keystore, a wrong password is rejected by the PKCS7 padding and UTF-8 checks (`crypto.py:125, 317-325`), and `check_password` additionally compares the decrypted value with the chaincode from the public xpub (`keystore.py:688-694`). This is an exact test for the correct password.
- `KNOWN_PW_HASH_VERSIONS = (1, 2)`, `SUPPORTED = (1,)` (`crypto.py:196-197`); the error message refers to a `password_v2` branch (`crypto.py:225`), i.e. changing the keystore password hash has been attempted before.
- The MAC is compared with `!=`, not in constant time (`crypto.py:497`). For an attacker holding the file this changes nothing: they already have an offline check.

## 3. Exp. 1: cost of checking one password (`experiments/e1_kdf_cost.py`)

Environment: §9. Measurements on a single core; on a repeat run on a loaded machine the ratios agreed within ±15 %.

| Quantity | Value |
|---|---|
| Keystore, Electrum path (`pw_decode`) | 9.3 µs/password |
| Keystore, bare sha256d | 0.66 µs |
| File, Electrum path (`check_password`, test file ~2 KB) | 480 µs/password |
| PBKDF2-1024 alone | 411 µs |
| ECDH (k·R) alone | 30 µs |
| Wrong keystore password with valid padding | 0.394 % (theory ≈1/255) |
| Wrong passwords passing padding and UTF-8, out of 200 000 | 0 |

**Ratio of the cost of the file layer to the keystore layer.** By number of compression-function calls: 2050 / 2 ≈ 1025 (about 10 bits). A measurement on bare primitives (PBKDF2 vs. sha256d) gave 622; a measurement through Electrum's code gave 52. The difference is Python overhead, which inflates the cheap branch the most (for sha256d it is almost the entire cost). For an attacker with optimised code the analytical estimate is closer; the guessing table below uses the measurements through Electrum's code, which overstate the keystore cost for an optimised attacker.

**Exhaustive search on one core of this CPU** (time for the **entire** password space; the expected time to success is half that):

| Password entropy | keystore (unencrypted file), Electrum path | file |
|---|---|---|
| 30 bits | ~2.8 hours | ~6 days |
| 40 bits | 0.32 core-years | 16.7 core-years |
| 50 bits | 332 core-years | ≈17 100 core-years |

On bare sha256d, an attacker against the keystore is roughly 14 times faster. GPUs and specialised tools reduce both columns by orders of magnitude; we did not measure them ourselves.

**Empty salt [F].** The key k depends only on the password. An attacker can compute a `password → k` dictionary once and, for each file, compute only k·R, SHA-512 and the decryption of one AES block (checking the zlib header); the MAC is not needed. In our measurements one ECDH costs 30 µs versus 480 µs for a full check, so the work per (file, password) pair is at most 1/16. This is an upper bound: for a file's fixed R, the multiplication can be sped up with fixed-base precomputation. The ephemeral R is unique per file, so the per-pair work remains. Protection against a multi-target attack is partial.

**Recommendation (not a patch):** a salted, memory-hard KDF (Argon2id or scrypt), with the salt in the file header; the same KDF for the keystore layer.

## 4. Exp. 2: seed entropy (`experiments/e2_seed_entropy.py`, `e2b_prefix_recheck.py`)

The `make_seed()` algorithm (`mnemonic.py:202`): a uniform `e ∈ [2^121, 2^132)`, then trying `e+1, e+2, …` until the first phrase whose `HMAC-SHA512("Seed version", phrase)` starts with `'100'`. Phrases that are valid as BIP39 or as an old Electrum seed are skipped.

| Method | What exactly was computed | Result |
|---|---|---|
| Analysis | log2 N = log2(2^132−2^121) − 12 + log2(15/16); the loss from selecting "the first admissible value after a uniform point" with exponentially distributed gaps = (1−γ)/ln 2 | N = 2^119.91, H = **119.30 bits**, loss 0.610 bits |
| Model | Space of 2^22 integers; "admissible" if the HMAC-SHA512 of the **decimal representation of the number** starts with `'100'` (same type of filter, without BIP39 rejection); the selection entropy is computed exactly from the gaps | loss 0.635 bits (1070 admissible points; ≈0.4 standard errors from the analysis) |
| Frequency check on Electrum's functions | Prefix frequencies using `mnemonic_encode` + `is_new_seed` (3·10^5 and 6·10^6 phrases); number of nonce steps: our loop over Electrum's predicates replicating `make_seed` (60 runs); phrase length: 20 calls to `make_seed` | BIP39-valid phrases 6.28 % (theory 6.25 %); steps 3552 (theory 4369, theoretical standard error 564); all phrases are 12 words |

The third row does not measure entropy: it checks that the filter behaves like a random one. In 3·10^5 phrases the prefix `'100'` occurs only ~73 times, and deviations of up to 3σ are expected (first run −2.5σ, repeat during review −2.95σ). In 6·10^6 phrases (`e2b`) the deviations are within noise: `'100'` z = +0.03, `'101'` z = −0.70, `'102'` z = −0.23, `'01'` z = +1.28.

**Caveats [Est].** Shannon entropy is not the cost of guessing: the min-entropy of the selection is ≈ log2 N − log2 ln N ≈ 113.5 bits. This difference can be exploited only by enumerating the original 2^132 space (≈2^134 SHA-512 compressions for the filter).

**Post-quantum estimate [H].** A naive Grover estimate over admissible seeds is about 2^60 oracle queries, each including PBKDF2-2048-SHA512, BIP32 derivation and a point multiplication as a reversible circuit; the seed-version filter adds ≈2^66 HMAC evaluations when searching the original space. We assume that, given circuit depth limits (the reasoning behind the NIST PQC categories), this is unrealistic, but we did not estimate the oracle depth.

## 5. Exp. 3: xpub plus one child key (`experiments/e3_xpub_exposure.py`)

For a non-hardened child, k_child = k_parent + IL (mod n), where IL = HMAC-SHA512(chaincode, K_parent‖i)[:32] is computable from the xpub. On 1000 random wallets (path `m/0'/0/i`, as for Electrum segwit seeds, `keystore.py:1238`), the account key was recovered from the `m/0'` xpub and one `k_child`: **1000/1000**. For a hardened child the technique does not work by construction (0/1000, a control case for the script).

The property is known (BIP32, Security section; V. Buterin, 2013) and classical: giving away one private key when the xpub is known is the same as giving away the whole account. Against a quantum adversary it adds nothing new: with a known xpub it suffices to solve ECDLP for the public key of the xpub itself.

## 6. Public key exposure in Electrum, by event [Est]

| Event | What is exposed | Consequence given a CRQC (Shor) |
|---|---|---|
| Unused p2wpkh address | only hash160(pubkey) | protected by the hash until spent from |
| Spending from an address | pubkey in the witness | remaining balance on a reused address is vulnerable; there is also an attack window while the transaction is in the mempool |
| `sign_message` | pubkey (recoverable from the signature) | same, without a spend |
| Export or sharing of the xpub (watch-only, multisig, 2FA services) | all account pubkeys and the chaincode | ECDLP on the xpub yields the xprv and all account keys |
| Wallet file **without a password** (item 4) | xpub (and keys) in the clear | everything is accessible even without a quantum computer |
| Public LN channel (experimental option only) | funding keys in gossip for the lifetime of the channel | channel funds are vulnerable |
| Private LN channel (default) | funding keys known only to the peer; on-chain after close | exposure limited to the counterparty |
| Encrypted wallet file | R (ephemeral) | Shor on R yields r, but ECDH also needs P, which is not on disk. **Security = strength of the password and KDF** |

## 7. Cryptographic assessment by layer (STD-001 §7) [Est]

| Layer | Mechanism | Classical margin | Against a quantum adversary |
|---|---|---|---|
| Password → keystore | sha256d, no salt | ≈ password entropy | ≈ half the password entropy (Grover), not counting oracle cost |
| Password → file | PBKDF2-SHA512 ×1024, no salt, + ECDH | password entropy + ≈10 bits; ≈7.7 bits less than with 210 000 iterations | ≈ (entropy + 10) / 2 |
| File encryption | ECIES: secp256k1 + AES-128-CBC + HMAC-SHA256 | 128 bits (AES-128) | key is derived from the password; Shor does not help (item 7) |
| Seed | 132-bit space, ≈119.3 bits Shannon | ≈119 bits | [H] unrealistic (§4) |
| Signatures and addresses | ECDSA / Schnorr on secp256k1 | 128 bits | 0 after the public key is exposed (§6) |

**Post-quantum readiness (STD-001 §8.6):** we assign no level. The PQR scale is meant for products that choose their own cryptography; a Bitcoin wallet cannot move to post-quantum signatures before such output types exist in Bitcoin itself.

## 8. Limitations: what was not examined

- Hardware wallet and plugin code; BIE2 mode (file encryption via a hardware wallet); the network protocol (`interface.py`); incoming Lightning channels under non-default settings; Lightning beyond key exposure; build and supply chain; leaks via the GUI; `harden_memory_linux.py`.
- Sharing of the xpub with third parties (TrustedCoin 2FA, cosigners) is covered only in the table in §6.
- Timing behaviour of libsecp256k1 and AES was not investigated.
- Electrum's own tests (`test_mnemonic`, `test_bitcoin`, `test_storage_upgrade`, `test_lntransport`): **147 passed, 2 failed**: `test_pyaes_is_available` and `test_pycryptodomex_is_available`. These two AES backends are absent from our environment, so the cryptographic tests that Electrum runs against each backend ran only with `cryptography`. Full log and command: `experiments/tests_r001.log`. `test_wallet.py` was not run.
- Measurements were made on a single CPU in Python and do not equal an attacker's speed.
- Quantum resource estimates are not fully consolidated: one classic paper is cited (Roetteler et al., 2017); later estimates with different trade-offs (Häner et al., 2020; Litinski, 2023) are not carried into the tables.
- We claim novelty for none of the findings. Findings 1 to 3 (weak password hashing) are tracked by the maintainers as issue #3147.

## 9. Reproduction

```bash
git clone https://github.com/spesmilo/electrum && git -C electrum checkout 0e21e25cb51df534788b5ba44c41d80d602377cf
python3 -m pip install -e ./electrum           # Electrum dependencies, including electrum_ecc (libsecp256k1)
mkdir r001 && tar -xzf R-001-artifacts.v1.3.tar.gz -C r001 && cd r001 && sha256sum -c SHA256SUMS
export ELECTRUM_DIR=$PWD/../electrum EXP_OUT=$PWD/rerun
python3 experiments/e1_kdf_cost.py        # ~5 s
python3 experiments/e2_seed_entropy.py    # ~1 min
python3 experiments/e2b_prefix_recheck.py # ~2 min, 4 cores
python3 experiments/e3_xpub_exposure.py   # ~2 s
```

**Environment:** Intel Xeon @ 2.10 GHz (4 vCPU, measurements on a single core), Linux, Python 3.13.18, `cryptography` 50.0.1, `electrum_ecc` 0.0.8. Absolute times depend on the CPU; ratios and counts should reproduce. The published `*_results.json` were produced on 2026-12-01 by versions of the scripts that differed from the current ones only in file paths; in this archive the opening comments of the four scripts are in English, the code is the same.

## 10. Disclosure

| Date | Event |
|---|---|
| 2026-12-01 | Analysis and experiments |
| 2026-12-07 | Internal review (three independent checks), version 1.2 |
| 2026-12-09 | Version 1.2 sent to the Electrum maintainers by email before publication, with the artifacts and signatures |
| 2026-12-11 | The separate availability bug reported in the same letter is fixed: PR #11372 "invoices: handle out-of-bounds timestamps", merged 2026-12-11, credited to 7TYPX Research |
| 2026-12-15 | Version 1.3: reference to #3147 added, timeline completed |

## 11. References

- spesmilo/electrum issue #3147 "weak password hashing used" (opened 2017-10-29): https://github.com/spesmilo/electrum/issues/3147
- spesmilo/electrum PR #11372 "invoices: handle out-of-bounds timestamps" (merged 2026-12-11): https://github.com/spesmilo/electrum/pull/11372
- spesmilo/electrum, commit `0e21e25c`; threat model `contrib/ci/llm_scanning/threat_model.md`.
- BIP32 (Hierarchical Deterministic Wallets), Security section; BIP39; Electrum documentation "Seed Version System".
- V. Buterin. Deterministic Wallets, Their Advantages and Their Understated Flaws. Bitcoin Magazine, 2013.
- OWASP Password Storage Cheat Sheet: PBKDF2-HMAC-SHA512, 210 000 iterations (version as of 2026-12-01).
- hashcat: modes 16600 (Electrum, salt-type 1–3: keystore sha256d + AES), 21700 and 21800 (Electrum 4/5: file, PBKDF2-1024 + secp256k1); btcrecover. These tools publicly implement password guessing for both layers.
- M. Roetteler, M. Naehrig, K. Svore, K. Lauter. Quantum resource estimates for computing elliptic curve discrete logarithms. ASIACRYPT 2017 (≈2330 logical qubits for a 256-bit curve).
- T. Häner, S. Jaques, M. Naehrig, M. Roetteler, M. Soeken. Improved quantum circuits for elliptic curve discrete logarithms. PQCrypto 2020.
- D. Litinski. How to compute a 256-bit elliptic curve private key with only 50 million Toffoli gates. arXiv:2306.08585, 2023.
- NIST, Post-Quantum Cryptography: Security (Evaluation) Criteria, security categories.
- 7TYPX STD-001 "Standard for Security Research of Technology Products".

## 12. How this report was produced

The code analysis, experiments and text were prepared with the help of an AI assistant (Claude, Anthropic) under the direction of the lab. The measured values were obtained by the scripts in the artifact archive and can be reproduced with the commands in §9; claims about the code are given with file:line references. Before publication the report underwent three independent checks, each with a re-run of the experiments and verification of the references; the issues found have been corrected in this version.
