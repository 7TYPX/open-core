#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""R-002 v1.4: differential fuzzing of Electrum's script-verification API contract against Bitcoin Core.

The script fuzzer (diff_fuzz_script.py) always gives Electrum every spent output and only the flag sets that
Electrum's wallet uses. Electrum itself calls verify_input with what it knows: for an unconfirmed transaction
the outputs spent by other inputs may be unknown. This driver takes the same corpora and mutations and checks,
against Core's verdict on the full data:

  partial   some other inputs' spent outputs unknown. Electrum must either give Core's verdict or raise
            MissingSpentOutputs ("cannot tell"). Accepting what Core rejects is the critical failure.
  own       the input's own spent output unknown, or no spent outputs at all: ValueError (documented misuse).
  amount    witness-v0 check with the amount unknown: Core's verdict or MissingSpentOutputs.
  index     input index out of range (verify_input and the checker): ValueError.
  count     wrong number of spent outputs: ValueError.
  nowit     witness=None instead of () for an input without witness: same verdict.
  flags     any of the 2^21 flag sets. Combinations Core asserts against (WITNESS without P2SH, CLEANSTACK
            without WITNESS) must raise ValueError, and the oracle must refuse WITNESS without P2SH too. For a
            valid set F: Electrum accepting under F implies Core accepts under F's consensus part (policy flags
            only restrict), and Electrum under F's consensus part equals Core.

Usage: fuzz_api_contract.py CORPUS [CORPUS...] --out DIR --worker N --seed S --max-execs N
"""
import argparse
import copy
import json
import os
import random
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_fuzz_script as d  # noqa: E402
from electrum.transaction import Transaction, TxOutput, SerializationError  # noqa: E402
from electrum.script_interpreter import (PrecomputedTransactionData, verify_input, verify_script,  # noqa: E402
                                         ScriptVerificationError, MissingSpentOutputs, ScriptFlags,
                                         TransactionSignatureChecker, ScriptError)

MODES = ["partial", "partial", "partial", "own", "amount", "amount", "index", "count", "nowit", "flags", "flags",
         "flags", "flags"]
CONS = int(d.ALL_CONSENSUS)
ALL_BITS = (1 << 21) - 1


def outs(prev):
    return [TxOutput(scriptpubkey=p["spk"], value=p["val"]) for p in prev]


def ev(fn):
    """'OK' | 'ERR name' | 'MISSING' | 'VALUEERROR' — anything else propagates (a crash)."""
    try:
        r = fn()
        if isinstance(r, ScriptError):
            return "OK" if r == ScriptError.OK else "ERR " + r.name
        return "OK"
    except ScriptVerificationError as e:
        return "ERR " + e.error.name
    except MissingSpentOutputs:
        return "MISSING"
    except ValueError:
        return "VALUEERROR"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("corpora", nargs="+")
    ap.add_argument("--out", required=True)
    ap.add_argument("--worker", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--max-execs", type=int, required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    rng = random.Random(a.seed)
    seeds, pool = [], []
    for c in a.corpora:
        s, p = d.load_corpus(c)
        seeds += s
        pool += p
    oracle = d.Oracle(d.ORACLE)
    stats = {"format": "7typx-api-contract-stats", "version": 1, "worker": a.worker, "seed": a.seed,
             "corpora": {os.path.basename(c): d.sha256_file(c) for c in a.corpora},
             "harness_sha256": d.sha256_file(os.path.abspath(__file__)),
             "script_harness_sha256": d.sha256_file(os.path.abspath(d.__file__)),
             "harness_git": d.git_state(d.ROOT), "electrum_git": d.git_state(d.ELECTRUM_DIR),
             "oracle_sha256": d.sha256_file(d.ORACLE), "oracle": oracle.version, "max_execs": a.max_execs,
             "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "attempts": 0, "execs": 0,
             "by_mode": {m: 0 for m in sorted(set(MODES))}, "agree": 0, "missing_ok": 0, "valueerror_ok": 0,
             "accept_div": 0, "reject_div": 0, "contract_violation": 0, "crash": 0, "skipped_parse": 0,
             "skipped_oracle_badline": 0, "invalid_flag_sets": 0, "oracle_refused_invalid": 0}
    saved = {}

    def save(kind, rec):
        n = saved.get(kind, 0)
        if n < d.MAX_SAVED_PER_KIND:
            saved[kind] = n + 1
            with open(os.path.join(a.out, f"{kind.lower()}_{a.worker}_{stats['attempts']}.json"), "w") as f:
                json.dump(rec, f)

    def core(raw, idx, flags, prev):
        prevs = ",".join(f'{p["spk"].hex()}:{p["val"]}' for p in prev)
        return oracle.ask(f"{raw.hex()} {idx} {flags} {prevs}")

    def judge(mode, got, want_core, rec, *, missing_allowed=False, value_error=False):
        if value_error:
            if got == "VALUEERROR":
                stats["valueerror_ok"] += 1
            else:
                stats["contract_violation"] += 1
                save("CONTRACT_" + mode.upper(), {**rec, "electrum": got})
            return
        if got == "MISSING" and missing_allowed:
            stats["missing_ok"] += 1
            return
        if got in ("MISSING", "VALUEERROR"):
            stats["contract_violation"] += 1
            save("CONTRACT_" + mode.upper(), {**rec, "electrum": got})
            return
        if (got == "OK") == (want_core == "OK"):
            stats["agree"] += 1
        else:
            k = "accept_div" if got == "OK" else "reject_div"
            stats[k] += 1
            save(k.upper() + "_" + mode.upper(), {**rec, "electrum": got})

    try:
        while stats["attempts"] < a.max_execs:
            tmpl, prev0, idx, fl, ss, wit, key = rng.choice(seeds)
            case = {"tx": copy.deepcopy(tmpl), "prev": copy.deepcopy(prev0), "idx": idx}
            case["tx"]["vin"][idx]["ss"] = ss
            case["tx"]["vin"][idx]["wit"] = list(wit)
            if rng.random() < 0.97:
                d.mutate(rng, case, pool)
            stats["attempts"] += 1
            mode = rng.choice(MODES)
            raw, prev = d.ser_tx(case["tx"]), case["prev"]
            try:
                tx = Transaction(raw.hex())
                tx.inputs()
            except SerializationError:
                stats["skipped_parse"] += 1
                continue
            flags = CONS if rng.random() < .5 else d.random_flags(rng)
            rec = {"mode": mode, "tx": raw.hex(), "idx": idx, "flags": flags, "seed_kind": key,
                   "prev": [(p["spk"].hex(), p["val"]) for p in prev]}
            try:
                if mode == "flags":
                    g = rng.getrandbits(21) & ALL_BITS
                    if rng.random() < .3:
                        g |= CONS
                    rec["flags"] = g
                    invalid = (g & ScriptFlags.CLEANSTACK and not g & ScriptFlags.WITNESS) or \
                              (g & ScriptFlags.WITNESS and not g & ScriptFlags.P2SH)
                    got = ev(lambda: verify_input(PrecomputedTransactionData(tx, outs(prev)), idx, flags=g))
                    if invalid:
                        stats["invalid_flag_sets"] += 1
                        judge(mode, got, None, rec, value_error=True)
                        if g & ScriptFlags.WITNESS and not g & ScriptFlags.P2SH:
                            c = core(raw, idx, g & CONS, prev)
                            if c.startswith("BADLINE WITNESS without P2SH"):
                                stats["oracle_refused_invalid"] += 1
                            else:
                                stats["contract_violation"] += 1
                                save("ORACLE_ACCEPTED_INVALID_FLAGS", {**rec, "core": c})
                        stats["execs"] += 1
                        stats["by_mode"][mode] += 1
                        continue
                    gc = g & CONS
                    c = core(raw, idx, gc, prev)
                    if c.startswith("BADLINE"):
                        stats["skipped_oracle_badline"] += 1
                        continue
                    rec["core"] = c
                    if got == "OK" and c != "OK":
                        stats["accept_div"] += 1
                        save("ACCEPT_DIV_POLICY_FLAGS", {**rec, "electrum": got})
                    got_c = ev(lambda: verify_input(PrecomputedTransactionData(tx, outs(prev)), idx, flags=gc))
                    judge(mode, got_c, c, {**rec, "flags": gc})
                else:
                    c = core(raw, idx, flags, prev)
                    if c.startswith("BADLINE"):
                        stats["skipped_oracle_badline"] += 1
                        continue
                    rec["core"] = c
                    if mode == "partial":
                        others = [j for j in range(len(prev)) if j != idx]
                        known = [o if (j == idx or rng.random() < .5) else None for j, o in enumerate(outs(prev))]
                        if others and all(known[j] is not None for j in others):
                            known[rng.choice(others)] = None
                        got = ev(lambda: verify_input(PrecomputedTransactionData(tx, known), idx, flags=flags))
                        judge(mode, got, c, rec, missing_allowed=True)
                    elif mode == "own":
                        if rng.random() < .5:
                            known = outs(prev)
                            known[idx] = None
                            txd = PrecomputedTransactionData(tx, known)
                        else:
                            txd = PrecomputedTransactionData(tx)
                        judge(mode, ev(lambda: verify_input(txd, idx, flags=flags)), c, rec, value_error=True)
                    elif mode == "amount":
                        txd = PrecomputedTransactionData(tx, outs(prev))
                        vin = txd.vin[idx]
                        got = ev(lambda: verify_script(vin.script_sig, prev[idx]["spk"], vin.witness, flags,
                                                       TransactionSignatureChecker(txd, idx, None)))
                        judge(mode, got, c, rec, missing_allowed=True)
                    elif mode == "index":
                        txd = PrecomputedTransactionData(tx, outs(prev))
                        bad = rng.choice([-1, len(prev), len(prev) + rng.randrange(5)])
                        if rng.random() < .5:
                            judge(mode, ev(lambda: verify_input(txd, bad, flags=flags)), c, rec, value_error=True)
                        else:
                            judge(mode, ev(lambda: TransactionSignatureChecker(txd, bad, 0)), c, rec,
                                  value_error=True)
                    elif mode == "count":
                        o = outs(prev)
                        o = o + o[:1] if rng.random() < .5 or len(o) == 1 else o[:-1]
                        judge(mode, ev(lambda: PrecomputedTransactionData(tx, o)), c, rec, value_error=True)
                    elif mode == "nowit":
                        txd = PrecomputedTransactionData(tx, outs(prev))
                        vin = txd.vin[idx]
                        chk = TransactionSignatureChecker(txd, idx, prev[idx]["val"])
                        w = None if not vin.witness else vin.witness
                        got = ev(lambda: verify_script(vin.script_sig, prev[idx]["spk"], w, flags, chk))
                        judge(mode, got, c, rec)
                stats["execs"] += 1
                stats["by_mode"][mode] += 1
            except RuntimeError:
                raise
            except Exception as e:
                stats["crash"] += 1
                save("CRASH", {**rec, "exc": repr(e), "tb": traceback.format_exc()})
        stats["stopped"] = "limit"
    except RuntimeError as e:
        stats["stopped"] = f"oracle failure: {e}"
    oracle.close()
    with open(os.path.join(a.out, f"stats_{a.worker}.json"), "w") as f:
        json.dump(stats, f, indent=1)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
