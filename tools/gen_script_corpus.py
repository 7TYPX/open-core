#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Targeted corpus for the areas R-002 v1.2 named as weakly exercised (§6): lock-time checks (CLTV/CSV),
OP_CODESEPARATOR with real signatures (legacy and v0, including FindAndDelete), arithmetic and stack opcodes,
script size and op-count limits, GetScriptOp on truncated pushes.

Programs are generated without signatures where the semantics do not need one (the verdict then depends only on
the opcode logic and on lock time / sequence / version), and with signatures made by Electrum's SignatureHash where
they do. Each case is labelled "success" or "failure" by asking Bitcoin Core (the oracle) about the unmutated case;
tools/calibrate.py then checks that Electrum agrees with Core on every unmutated case before any fuzzing.

Usage: gen_script_corpus.py N SEED OUT.json   (the published corpus: 4000 11 corpus/script_corpus.json)
"""
import hashlib
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import electrum_ecc as ecc  # noqa: E402
from electrum.script_interpreter import PrecomputedTransactionData, SignatureHash, SigVersion  # noqa: E402
from electrum.transaction import Transaction, TxOutput  # noqa: E402

import diff_fuzz_script as d  # noqa: E402

FLAGS = "P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY"
h160 = lambda b: hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()  # noqa: E731

OP = dict(OP_0=0x00, OP_1NEGATE=0x4f, OP_1=0x51, OP_NOP=0x61, OP_IF=0x63, OP_NOTIF=0x64, OP_ELSE=0x67, OP_ENDIF=0x68,
          OP_VERIFY=0x69, OP_RETURN=0x6a, OP_TOALTSTACK=0x6b, OP_FROMALTSTACK=0x6c, OP_2DROP=0x6d, OP_2DUP=0x6e,
          OP_3DUP=0x6f, OP_2OVER=0x70, OP_2ROT=0x71, OP_2SWAP=0x72, OP_IFDUP=0x73, OP_DEPTH=0x74, OP_DROP=0x75,
          OP_DUP=0x76, OP_NIP=0x77, OP_OVER=0x78, OP_PICK=0x79, OP_ROLL=0x7a, OP_ROT=0x7b, OP_SWAP=0x7c, OP_TUCK=0x7d,
          OP_CAT=0x7e, OP_SIZE=0x82, OP_EQUAL=0x87, OP_EQUALVERIFY=0x88, OP_1ADD=0x8b, OP_1SUB=0x8c, OP_2MUL=0x8d,
          OP_NEGATE=0x8f, OP_ABS=0x90, OP_NOT=0x91, OP_0NOTEQUAL=0x92, OP_ADD=0x93, OP_SUB=0x94, OP_MUL=0x95,
          OP_BOOLAND=0x9a, OP_BOOLOR=0x9b, OP_NUMEQUAL=0x9c, OP_NUMEQUALVERIFY=0x9d, OP_NUMNOTEQUAL=0x9e,
          OP_LESSTHAN=0x9f, OP_GREATERTHAN=0xa0, OP_LESSTHANOREQUAL=0xa1, OP_GREATERTHANOREQUAL=0xa2, OP_MIN=0xa3,
          OP_MAX=0xa4, OP_WITHIN=0xa5, OP_SHA256=0xa8, OP_HASH160=0xa9, OP_CODESEPARATOR=0xab, OP_CHECKSIG=0xac,
          OP_CHECKSIGVERIFY=0xad, OP_CHECKMULTISIG=0xae, OP_CHECKMULTISIGVERIFY=0xaf, OP_NOP1=0xb0, OP_CLTV=0xb1,
          OP_CSV=0xb2, OP_NOP4=0xb3, OP_NOP10=0xb9, OP_INVALID=0xba)
ARITH = ["OP_1ADD", "OP_1SUB", "OP_NEGATE", "OP_ABS", "OP_NOT", "OP_0NOTEQUAL", "OP_ADD", "OP_SUB", "OP_BOOLAND",
         "OP_BOOLOR", "OP_NUMEQUAL", "OP_NUMEQUALVERIFY", "OP_NUMNOTEQUAL", "OP_LESSTHAN", "OP_GREATERTHAN",
         "OP_LESSTHANOREQUAL", "OP_GREATERTHANOREQUAL", "OP_MIN", "OP_MAX", "OP_WITHIN"]
STACK = ["OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_2DROP", "OP_2DUP", "OP_3DUP", "OP_2OVER", "OP_2ROT", "OP_2SWAP",
         "OP_IFDUP", "OP_DEPTH", "OP_DROP", "OP_DUP", "OP_NIP", "OP_OVER", "OP_PICK", "OP_ROLL", "OP_ROT", "OP_SWAP",
         "OP_TUCK", "OP_SIZE", "OP_EQUAL", "OP_EQUALVERIFY", "OP_VERIFY"]
RARE = ["OP_NOP", "OP_NOP1", "OP_NOP4", "OP_NOP10", "OP_CAT", "OP_2MUL", "OP_MUL", "OP_INVALID", "OP_RETURN",
        "OP_CODESEPARATOR", "OP_SHA256", "OP_HASH160", "OP_CHECKMULTISIG", "OP_CHECKMULTISIGVERIFY"]


def push(b: bytes) -> bytes:
    if len(b) == 0:
        return b"\x00"
    if len(b) < 0x4c:
        return bytes([len(b)]) + b
    if len(b) <= 0xff:
        return b"\x4c" + bytes([len(b)]) + b
    if len(b) <= 0xffff:
        return b"\x4d" + struct.pack("<H", len(b)) + b
    return b"\x4e" + struct.pack("<I", len(b)) + b


def scriptnum(n: int) -> bytes:
    if n == 0:
        return b""
    neg, a, out = n < 0, abs(n), bytearray()
    while a:
        out.append(a & 0xff)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


class Gen:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def num(self) -> bytes:
        r = self.r
        k = r.random()
        if k < .35:                                          # OP_0 / OP_1NEGATE / OP_1..OP_16
            n = r.randint(-1, 16)
            return bytes([0x00 if n == 0 else 0x4f if n == -1 else 0x50 + n])
        if k < .80:
            n = r.choice([r.randint(-300, 300), r.choice([127, 128, 255, 256, 32767, 32768, 2**31 - 1, -(2**31 - 1),
                                                           2**31, 2**39, -2**31, 8388607, 8388608])])
            return push(scriptnum(n))
        if k < .90:                                          # non-minimal encodings and negative zero
            return push(r.choice([b"\x00", b"\x80", b"\x01\x00", b"\x00\x80", b"\x05\x00", b"\xff\x00\x00\x00\x00"]))
        return bytes([0x4c, 1, r.randrange(256)]) if r.random() < .5 else push(r.randbytes(r.randint(1, 6)))

    def program(self) -> bytes:
        r, out, depth = self.r, bytearray(), 0
        for _ in range(r.randint(1, 14)):
            k = r.random()
            if k < .40:
                out += self.num()
            elif k < .68:
                out.append(OP[r.choice(ARITH)])
            elif k < .88:
                out.append(OP[r.choice(STACK)])
            elif k < .95 and depth < 3:
                out.append(OP[r.choice(["OP_IF", "OP_NOTIF"])])
                depth += 1
            elif depth:
                out.append(OP[r.choice(["OP_ELSE", "OP_ENDIF", "OP_ENDIF"])])
                depth -= out[-1] == OP["OP_ENDIF"]
            else:
                out.append(OP[r.choice(RARE)])
        out += bytes([OP["OP_ENDIF"]]) * depth
        if r.random() < .5:
            out.append(OP["OP_1"])                          # more programs end in a true stack
        return bytes(out)

    def timelock(self, tx) -> bytes:
        r = self.r
        csv = r.random() < .5
        if r.random() < .5:                     # half the cases are built to pass, so the comparisons themselves run
            vin = tx["vin"][0]
            if csv:
                tx["ver"] = r.choice([2, 3])
                typ = r.choice([0, 1 << 22])
                vin["seq"] = typ | r.randint(0, 0xffff)
                n = typ | r.randint(0, vin["seq"] & 0xffff)
            else:
                vin["seq"] = r.choice([0, 0xfffffffe, 0xfffffffd])
                tx["lt"] = r.choice([r.randint(1, 499999999), r.randint(500000000, 2**32 - 1)])
                n = r.randint(0 if tx["lt"] < 500000000 else 500000000, tx["lt"])
            for v in tx["vin"]:
                v["seq"] = vin["seq"]
            return push(scriptnum(n)) + bytes([OP["OP_CSV" if csv else "OP_CLTV"], OP["OP_DROP"], OP["OP_1"]])
        if csv:
            base = tx["vin"][0]["seq"] & 0xffff
            flag = r.choice([0, 0, 1 << 22])
            n = r.choice([base, base + 1, max(0, base - 1), 0, flag | base, (1 << 31) | base, -1,
                          r.getrandbits(32), r.getrandbits(39)])
        else:
            lt = tx["lt"]
            n = r.choice([lt, lt + 1, max(0, lt - 1), 0, 499999999, 500000000, 500000001, -1, r.getrandbits(32),
                          2**39 - 1])
        body = push(scriptnum(n)) + bytes([OP["OP_CSV" if csv else "OP_CLTV"], OP["OP_DROP"]])
        if r.random() < .3:
            body += self.program()
        return body + bytes([OP["OP_1"]])

    def limits(self) -> bytes:
        r = self.r
        k = r.randrange(4)
        if k == 0:                                          # op count around 201
            return bytes([OP["OP_1"]]) + bytes([OP["OP_NOP"]]) * r.choice([199, 200, 201, 202]) + bytes([OP["OP_1"]])
        if k == 1:                                          # truncated pushes (GetScriptOp error paths)
            return bytes([OP["OP_1"]]) + r.choice([b"\x4c", b"\x4d\x01", b"\x4e\x01\x00", b"\x05\x01\x02", b"\x4c\x05\x01"])
        if k == 2:                                          # stack size around 1000
            n = r.choice([998, 999, 1000, 1001])
            return bytes([OP["OP_1"]]) * n
        if r.random() < .5:                                 # witness script around MAX_SCRIPT_SIZE (10000)
            return bytes([OP["OP_1"]]) + push(b"\x01" * 500) * 19 + bytes([OP["OP_DROP"]]) * 19 + \
                bytes([OP["OP_NOP"]]) * r.choice([0, 400, 500])
        return push(b"\x01" * r.choice([520, 521])) + bytes([OP["OP_DROP"], OP["OP_1"]])


def make_case(g: Gen, oracle) -> dict:
    r = g.r
    tx = {"ver": r.choice([1, 2, 2, 3]), "lt": r.choice([0, 1, 100, 499999999, 500000000, 1700000000,
                                                         r.getrandbits(32)]),
          "vin": [{"txid": r.randbytes(32), "n": r.randrange(3), "ss": b"",
                   "seq": r.choice([0xffffffff, 0xfffffffe, 0, 1, 10, 0xffff, 1 << 22 | 5, 1 << 31, r.getrandbits(32)]),
                   "wit": []} for _ in range(r.randint(1, 2))],
          "vout": [{"val": r.randrange(1000, 10**7), "spk": b"\x00\x14" + r.randbytes(20)}]}
    idx = r.randrange(len(tx["vin"]))
    prev = [{"val": r.randrange(10**4, 10**8), "spk": b"\x00\x14" + r.randbytes(20)} for _ in tx["vin"]]
    kind = r.choice(["timelock", "timelock", "program", "program", "program", "limits", "codesep", "codesep",
                     "findanddelete"])
    wrap = r.choice(["bare", "p2sh", "p2wsh", "p2wsh"])
    vin = tx["vin"][idx]
    if kind in ("codesep", "findanddelete"):
        wrap = "p2sh" if kind == "findanddelete" else r.choice(["bare", "p2sh", "p2wsh"])
        return signed_case(g, tx, prev, idx, kind, wrap, oracle)
    script = {"timelock": lambda: g.timelock(tx), "program": g.program, "limits": g.limits}[kind]()
    args = b"".join(g.num() for _ in range(r.randint(0, 3)))   # pushes in scriptSig / witness
    if wrap == "bare":
        prev[idx]["spk"] = script
        vin["ss"] = args
    elif wrap == "p2sh":
        if len(script) > 520:
            wrap = "p2wsh"
        else:
            prev[idx]["spk"] = b"\xa9\x14" + h160(script) + b"\x87"
            vin["ss"] = args + push(script)
    if wrap == "p2wsh":
        prev[idx]["spk"] = b"\x00\x20" + hashlib.sha256(script).digest()
        vin["wit"] = [scriptnum(int.from_bytes(a, "little")) if len(a) < 5 else a
                      for a in [g.r.randbytes(g.r.randint(0, 2)) for _ in range(r.randint(0, 2))]] + [script]
    return finish(tx, prev, idx, vin, f"{kind}/{wrap}", oracle)


def signed_case(g, tx, prev, idx, kind, wrap, oracle):
    r = g.r
    k = ecc.ECPrivkey(r.randbytes(32))
    pk = k.get_public_key_bytes(compressed=True)
    ht = r.choice([1, 2, 3, 0x81])
    vin = tx["vin"][idx]
    if kind == "codesep":
        pre = r.choice([b"", bytes([OP["OP_CODESEPARATOR"]]), bytes([OP["OP_1"], OP["OP_DROP"], OP["OP_CODESEPARATOR"]])])
        mid = bytes([OP["OP_CODESEPARATOR"]]) if r.random() < .7 else b""
        multi = r.random() < .35
        check = (bytes([OP["OP_1"]]) + push(pk) + bytes([OP["OP_1"], OP["OP_CHECKMULTISIGVERIFY"], OP["OP_1"]])
                 if multi and r.random() < .5 else
                 bytes([OP["OP_1"]]) + push(pk) + bytes([OP["OP_1"], OP["OP_CHECKMULTISIG"]]) if multi else
                 push(pk) + bytes([OP["OP_CHECKSIG"]]))
        # code after the check is still part of scriptCode: later OP_CODESEPARATORs are stripped from it (legacy),
        # and a 0xab byte inside pushed data must not be
        post = r.choice([b"", bytes([OP["OP_CODESEPARATOR"]]), push(b"\xab") + bytes([OP["OP_DROP"]]),
                         bytes([OP["OP_CODESEPARATOR"]]) + push(b"\xab\xab") + bytes([OP["OP_DROP"], OP["OP_CODESEPARATOR"]]),
                         # truncated push after a separator: the signature hash walks it before execution fails
                         bytes([OP["OP_CODESEPARATOR"]]) + r.choice([b"\x4c", b"\x4d\x05", b"\x4e\x01\x00", b"\x03\xab"])])
        script = pre + mid + check + post
        start = len(pre + mid)
        last = (pre + mid).rfind(bytes([OP["OP_CODESEPARATOR"]]))      # last executed separator before the check
        code = script[last + 1:] if last >= 0 else script
        del start
        sig_in_code = None
    else:                                    # FindAndDelete: the signature itself is pushed inside the script
        sig_in_code = True
        code = None
    sv = SigVersion.WITNESS_V0 if wrap == "p2wsh" else SigVersion.BASE

    def sighash(script_code):
        raw = d.ser_tx(tx)
        txd = PrecomputedTransactionData(Transaction(raw.hex()), [TxOutput(scriptpubkey=p["spk"], value=p["val"])
                                                                   for p in prev])
        return SignatureHash(script_code, txd, idx, ht, prev[idx]["val"], sv)

    if sig_in_code:
        tail = push(pk) + bytes([OP["OP_CHECKSIG"]])
        # scriptCode = script with the push of the signature removed (FindAndDelete) = OP_DROP? no: <sig> appears as a
        # pushed constant that is dropped, so after FindAndDelete only "OP_DROP <pk> OP_CHECKSIG" remains in scriptCode
        if r.random() < .4:                  # same through OP_CHECKMULTISIG (its own FindAndDelete loop)
            tail = bytes([OP["OP_1"]]) + push(pk) + bytes([OP["OP_1"], OP["OP_CHECKMULTISIG"]])
        code_after_delete = bytes([OP["OP_DROP"]]) + tail
        prev[idx]["spk"] = b"\xa9\x14" + b"\x00" * 20 + b"\x87"          # placeholder; legacy sighash ignores it
        sig = k.ecdsa_sign(sighash(code_after_delete), sigencode=ecc.ecdsa_der_sig_from_r_and_s) + bytes([ht])
        script = push(sig) + code_after_delete
        prev[idx]["spk"] = b"\xa9\x14" + h160(script) + b"\x87"
        multi = tail[0] == OP["OP_1"]
        vin["ss"] = (b"\x00" if multi else b"") + push(sig) + push(script)
        return finish(tx, prev, idx, vin, f"findanddelete{'-multi' if multi else ''}/p2sh", oracle)
    if wrap == "bare":
        prev[idx]["spk"] = script
    elif wrap == "p2sh":
        prev[idx]["spk"] = b"\xa9\x14" + h160(script) + b"\x87"
    else:
        prev[idx]["spk"] = b"\x00\x20" + hashlib.sha256(script).digest()
    sig = k.ecdsa_sign(sighash(code), sigencode=ecc.ecdsa_der_sig_from_r_and_s) + bytes([ht])
    dummy = [b""] if multi else []
    if wrap == "p2wsh":
        vin["wit"] = dummy + [sig, script]
    else:
        vin["ss"] = (b"\x00" if multi else b"") + push(sig) + (push(script) if wrap == "p2sh" else b"")
    return finish(tx, prev, idx, vin, f"codesep{'-multi' if multi else ''}/{wrap}", oracle)


def finish(tx, prev, idx, vin, comment, oracle) -> dict:
    raw = d.ser_tx(tx)
    prevs = ",".join(f'{p["spk"].hex()}:{p["val"]}' for p in prev)
    core = oracle.ask(f"{raw.hex()} {idx} {d.ALL_CONSENSUS} {prevs}")
    if core.startswith("BADLINE"):
        return None
    nowit = dict(tx)
    nowit["vin"] = [dict(i, ss=b"", wit=[]) for i in tx["vin"]]
    key = "success" if core == "OK" else "failure"
    return {"tx": d.ser_tx(nowit).hex(),
            "prevouts": [(struct.pack("<q", p["val"]) + d.compact_size(len(p["spk"])) + p["spk"]).hex() for p in prev],
            "index": idx, key: {"scriptSig": vin["ss"].hex(), "witness": [w.hex() for w in vin["wit"]]},
            "flags": FLAGS, "final": False, "comment": comment}


def main():
    n, seed, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    oracle = d.Oracle(os.path.join(os.path.dirname(os.path.abspath(__file__)), "core_oracle", "target", "release",
                                   "core_oracle"))
    g, cases = Gen(seed), []
    while len(cases) < n:
        c = make_case(g, oracle)
        if c:
            cases.append(c)
    oracle.close()
    with open(out, "w") as f:
        json.dump(cases, f, indent=0)
    from collections import Counter
    print(json.dumps({"cases": len(cases), "by_kind": Counter(c["comment"] for c in cases),
                      "success": sum("success" in c for c in cases)}, indent=1))


if __name__ == "__main__":
    main()
