#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""R-002 v1.4: the interpreter lines that no transaction can reach.

Part 1 — direct-call fuzzing. Some helper functions have branches that their callers in Electrum never trigger
(a push longer than 520 bytes is rejected before CheckMinimalPush sees it, and so on). Here the helpers are
called directly with random inputs and compared with reference implementations written from Bitcoin Core's
C++ source (script.cpp, interpreter.cpp, pubkey.cpp, script.h). This executes those lines and checks that,
if a future change in Electrum made them reachable, they would behave like Core.

Part 2 — unreachability, checked by exhaustion or by an invariant that is tested:
  arithmetic dispatch "invalid opcode" (two lines): every opcode in both numeric ranges is executed; each one is
      either handled or rejected earlier as disabled. The ranges are finite, so this is a complete check.
  CheckLowS on an unparsable signature: it is only called after strict DER passed; random strict-DER encodings
      must all parse laxly.
  IsLowDERSignature's SIG_DER: only called when the LOW_S flag is set and strict DER already passed.
  CHECKMULTISIG's final stack check and the IndexError handler: argued in the report; never hit in any run.

Usage: fuzz_internal.py --seed S --iters N --out stats.json
"""
import argparse
import ast
import inspect
import json
import os
import random
import sys

sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
import electrum_ecc as ecc  # noqa: E402
from electrum import script_interpreter as SI  # noqa: E402
from electrum.bitcoin import opcodes  # noqa: E402

N = ecc.CURVE_ORDER


# ---------- references written from Core's source ----------
def ref_check_minimal_push(data: bytes, opcode: int) -> bool:          # script.cpp CheckMinimalPush
    n = len(data)
    if n == 0:
        return opcode == 0x00
    if n == 1 and 1 <= data[0] <= 16:
        return False
    if n == 1 and data[0] == 0x81:
        return False
    if n <= 75:
        return opcode == n
    if n <= 255:
        return opcode == 0x4c
    if n <= 65535:
        return opcode == 0x4d
    return True


def ref_getint(v: int) -> int:                                         # script.h CScriptNum::getint
    return max(-0x80000000, min(0x7fffffff, v))


class RefCondStack:                                                    # the plain vector<bool> it replaces
    def __init__(self):
        self.v = []

    def empty(self):
        return not self.v

    def all_true(self):
        return all(self.v)


def strict_der(rng) -> bytes:
    """A random signature encoding that satisfies BIP66 (IsValidSignatureEncoding), without hash type."""
    def integer():
        n = rng.choice([1, 2, rng.randint(1, 33), 32, 33])
        b = bytearray(rng.randbytes(n))
        b[0] &= 0x7f
        if n > 1 and b[0] == 0 and not b[1] & 0x80:
            b[0] = rng.randint(1, 0x7f)
        if n > 1 and rng.random() < .3:
            b[0], b[1] = 0, b[1] | 0x80
        return bytes(b)
    r, s = integer(), integer()
    body = b"\x02" + bytes([len(r)]) + r + b"\x02" + bytes([len(s)]) + s
    return b"\x30" + bytes([len(body)]) + body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--iters", type=int, required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    st = {"format": "7typx-internal-stats", "version": 1, "seed": a.seed, "iters": a.iters, "mismatch": [],
          "checks": {}}

    def check(name, ok, detail=None):
        c = st["checks"].setdefault(name, 0)
        st["checks"][name] = c + 1
        if not ok and len(st["mismatch"]) < 50:
            st["mismatch"].append({"check": name, "detail": detail})

    for _ in range(a.iters):
        # CheckMinimalPush, all lengths up to 70 000 and every push opcode
        n = rng.choice([0, 1, rng.randint(2, 75), rng.randint(76, 255), rng.randint(256, 65535),
                        rng.randint(65536, 70000)])
        data = bytes([rng.choice([0, 1, 16, 17, 0x81, rng.randrange(256)])]) if n == 1 else b"\x00" * n
        op = rng.choice([0, n if n <= 75 else 1, 0x4c, 0x4d, 0x4e, rng.randint(0, 0x4e)])
        check("CheckMinimalPush", SI.CheckMinimalPush(data, op) == ref_check_minimal_push(data, op), [n, op])
        # _getint saturation
        v = rng.choice([rng.randint(-2**40, 2**40), rng.randint(-2**31 - 5, -2**31 + 5), rng.randint(2**31 - 5, 2**31 + 5)])
        check("_getint", SI._getint(v) == ref_getint(v), v)
        # ConditionStack against the vector it replaces
        cs, ref = SI.ConditionStack(), RefCondStack()
        for _ in range(rng.randint(0, 12)):
            k = rng.random()
            if k < .5 or not ref.v:
                f = rng.random() < .6
                cs.push_back(f)
                ref.v.append(f)
            elif k < .75:
                cs.pop_back()
                ref.v.pop()
            else:
                cs.toggle_top()
                ref.v[-1] = not ref.v[-1]
            check("ConditionStack", (cs.empty(), cs.all_true()) == (ref.empty(), ref.all_true()))
        # strict DER => lax parse succeeds (so CheckLowS's failure branch cannot be reached from IsLowDERSignature)
        sig = strict_der(rng)
        assert SI.IsValidSignatureEncoding(sig + b"\x01"), sig.hex()
        check("strict_der_parses_laxly", SI.ecdsa_signature_parse_der_lax(sig) is not None, sig.hex())
        # direct calls of the guards themselves: same answers as Core
        junk = rng.randbytes(rng.randint(0, 12))
        if SI.ecdsa_signature_parse_der_lax(junk) is None:
            check("CheckLowS_unparsable_is_false", SI.CheckLowS(junk) is False, junk.hex())
        if not SI.IsValidSignatureEncoding(junk):
            check("IsLowDERSignature_invalid_is_SIG_DER", SI.IsLowDERSignature(junk) == SI.ScriptError.SIG_DER)
        scr = rng.randbytes(rng.randint(0, 20))
        check("FindAndDelete_empty_pattern", SI.FindAndDelete(scr, b"") == (scr, 0))      # Core: if (b.empty()) return 0

    # SignatureHash without a cache (how wallet code calls it) equals the cached path the interpreter uses
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import diff_fuzz_script as d
    from electrum.transaction import Transaction, TxOutput
    for _ in range(max(1, a.iters // 20)):
        n_in, n_out = rng.randint(1, 3), rng.randint(1, 3)
        t = {"ver": rng.choice([1, 2]), "lt": rng.getrandbits(32),
             "vin": [{"txid": rng.randbytes(32), "n": rng.randrange(4), "ss": b"", "seq": rng.getrandbits(32),
                      "wit": []} for _ in range(n_in)],
             "vout": [{"val": rng.randrange(10**8), "spk": rng.randbytes(rng.randint(0, 40))} for _ in range(n_out)]}
        txd = SI.PrecomputedTransactionData(Transaction(d.ser_tx(t).hex()),
                                            [TxOutput(scriptpubkey=rng.randbytes(22), value=rng.randrange(10**8))
                                             for _ in range(n_in)])
        code = rng.randbytes(rng.randint(0, 30)) + rng.choice([b"", b"\xab", b"\x4c\x02\xab\xab"])
        idx, ht = rng.randrange(n_in), rng.choice([0, 1, 2, 3, 0x81, 0x82, 0x83, rng.randrange(256)])
        sv = rng.choice([SI.SigVersion.BASE, SI.SigVersion.WITNESS_V0])
        amt = rng.randrange(10**8)
        cache = SI.SigHashCache()
        first = SI.SignatureHash(code, txd, idx, ht, amt, sv, cache)
        again = SI.SignatureHash(code, txd, idx, ht, amt, sv, cache)              # from the stored midstate
        plain = SI.SignatureHash(code, txd, idx, ht, amt, sv)
        check("SignatureHash_cache_transparent", first == again == plain, [idx, ht, int(sv)])

    # base checker: Core's BaseSignatureChecker returns false for everything
    b = SI.BaseSignatureChecker()
    check("BaseChecker_ECDSA", b.CheckECDSASignature(b"\x30", b"\x02", b"", SI.SigVersion.BASE) is False)
    check("BaseChecker_Schnorr", b.CheckSchnorrSignature(b"", b"", SI.SigVersion.TAPROOT, SI.ScriptExecutionData())
          == SI.ScriptError.UNKNOWN_ERROR)
    check("BaseChecker_LockTime", b.CheckLockTime(0) is False)
    check("BaseChecker_Sequence", b.CheckSequence(0) is False)
    # Core asserts on a sigversion these functions never receive
    for name, fn in (("EvalChecksig_taproot_asserts",
                      lambda: SI.EvalChecksig(b"", b"", b"", 0, SI.ScriptExecutionData(), 0, b, SI.SigVersion.TAPROOT)),
                     ("SignatureHashSchnorr_base_asserts",
                      lambda: SI.SignatureHashSchnorr(SI.ScriptExecutionData(), None, 0, 0, SI.SigVersion.BASE))):
        try:
            fn()
            check(name, False, "no assertion")
        except AssertionError:
            check(name, True)

    # Part 2: the numeric dispatch, exhaustively. Every opcode in both ranges, with valid operands.
    unhandled = []
    for lo, hi in ((opcodes.OP_1ADD, opcodes.OP_0NOTEQUAL), (opcodes.OP_ADD, opcodes.OP_MAX)):
        for opc in range(int(lo), int(hi) + 1):
            for sv in (SI.SigVersion.BASE, SI.SigVersion.WITNESS_V0):
                stack = [b"\x01", b"\x02"]
                try:
                    err = SI.EvalScript(stack, bytes([opc]), 0, b, sv)
                except AssertionError:
                    unhandled.append(opc)
                    continue
                if opc in SI._DISABLED_OPCODES:
                    check("numeric_range_disabled_rejected", err == SI.ScriptError.DISABLED_OPCODE, opc)
                else:
                    check("numeric_range_handled", err in (SI.ScriptError.OK, SI.ScriptError.NUMEQUALVERIFY), [opc, str(err)])
    check("numeric_dispatch_complete", not unhandled, unhandled)
    # The disabled check must come before the dispatch in EvalScript (source order, checked on the AST).
    src = inspect.getsource(SI.EvalScript)
    check("disabled_check_precedes_dispatch",
          src.index("if opcode in _DISABLED_OPCODES") < src.index("elif opcodes.OP_1ADD <= opcode"))
    # IsLowDERSignature has exactly one caller, under LOW_S after the strict-DER check that includes LOW_S.
    tree = ast.parse(inspect.getsource(SI))
    callers = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "IsLowDERSignature"]
    cse = inspect.getsource(SI.CheckSignatureEncoding)
    check("IsLowDERSignature_single_guarded_caller",
          len(callers) == 1 and "SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_VERIFY_STRICTENC" in cse
          and cse.index("not IsValidSignatureEncoding(sig)") < cse.index("IsLowDERSignature(sig)"))
    st["ok"] = not st["mismatch"]
    with open(a.out, "w") as f:
        json.dump(st, f, indent=1)
    print(json.dumps({"ok": st["ok"], "checks": len(st["checks"]), "calls": sum(st["checks"].values()),
                      "mismatch": st["mismatch"][:5]}))
    return 0 if st["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
