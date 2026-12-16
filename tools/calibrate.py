#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Calibration before fuzzing: every unmutated case of a corpus (script_assets_test.json format) must get the
expected verdict from both Electrum and Bitcoin Core: "success" cases accepted, "failure" cases rejected.

Usage: calibrate.py CORPUS  (prints a summary; exit code 1 on any mismatch)
Also counts SIGHASH_SINGLE signatures whose input index is >= the number of outputs (the "SINGLE bug" case).
"""
import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import diff_fuzz_script as d  # noqa: E402


def pushes(script: bytes) -> list:
    """Data pushes of a push-only script (enough for scriptSigs of standard spends)."""
    out, i = [], 0
    while i < len(script):
        op = script[i]; i += 1
        if 1 <= op <= 75:
            n = op
        elif op == 0x4c and i < len(script):
            n = script[i]; i += 1
        elif op == 0x4d and i + 1 < len(script):
            n = int.from_bytes(script[i:i + 2], "little"); i += 2
        else:
            continue
        out.append(script[i:i + n]); i += n
    return out


def sighash_single_bug(case_tx: dict, idx: int, wit: list, ss: bytes) -> int:
    """Signatures ending in SIGHASH_SINGLE (0x03 / 0x83) on an input index >= number of outputs."""
    if idx < len(case_tx["vout"]):
        return 0
    sigs = [w for w in list(wit) + pushes(ss) if 9 <= len(w) <= 73 and w[0] == 0x30]
    return sum(1 for s in sigs if s[-1] in (0x03, 0x83))


def main() -> int:
    seeds, _ = d.load_corpus(sys.argv[1])
    oracle = d.Oracle(d.ORACLE)
    c = collections.Counter()
    bad = []
    single_bug = 0
    for t, prev, idx, fl, ss, wit, key in seeds:
        t = {**t, "vin": [dict(i) for i in t["vin"]]}
        t["vin"][idx]["ss"], t["vin"][idx]["wit"] = ss, list(wit)
        raw = d.ser_tx(t)
        core = oracle.ask(f"{raw.hex()} {idx} {fl} " + ",".join(f'{p["spk"].hex()}:{p["val"]}' for p in prev))
        el = d.electrum_verdict(raw, prev, idx, fl)
        c[(key, "electrum_ok" if el == "OK" else "electrum_err", "core_ok" if core == "OK" else "core_err")] += 1
        if key == "success":
            single_bug += sighash_single_bug(t, idx, wit, ss)
        if (el == "OK") != (core == "OK") or (core == "OK") != (key == "success"):
            bad.append((key, el, core))
    oracle.close()
    print(f"corpus: {os.path.basename(sys.argv[1])} sha256 {d.sha256_file(sys.argv[1])}")
    print(f"oracle: {oracle.version}")
    for k, v in sorted(c.items()):
        print(f"{k[0]:8s} {k[1]:13s} {k[2]:9s} {v}")
    print(f"cases: {sum(c.values())}")
    print(f"SIGHASH_SINGLE signatures with input index >= outputs (success cases): {single_bug}")
    print(f"mismatches: {len(bad)}")
    for b in bad[:10]:
        print("  ", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
