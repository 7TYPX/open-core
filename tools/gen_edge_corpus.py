#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Edge corpus (R-002 v1.4): inputs of the exact shapes that random byte mutation almost never produces, for the
interpreter lines the v1.3 fuzzer did not reach (§6). Every case is a real transaction; Bitcoin Core (the oracle)
labels it, and the fuzzer then compares Electrum with Core on it and on its mutations, under consensus flags and
under MEMPOOL_FLAGS.

  pushdata   OP_PUSHDATA1/2/4 after an OP_CODESEPARATOR, so the legacy sighash walks them (GetScriptOp)
  der        BER / malformed signature encodings of a real signature: long-form and zero-padded lengths, padded
             or oversized R/S, R/S >= curve order, lengths that run past the end, every strict-DER failure,
             high S, undefined hash types. Without DERSIG (random flag sets) Core parses them laxly
  pubkey     malformed public keys with a real signature: too short, wrong length for the prefix, unknown
             prefix, hybrid (0x06/0x07) keys, x not on the curve; single and multisig; uncompressed in P2WSH
  taproot    key-path spend to an x-only key that is not on the curve
  wprog      witness v0 programs of the wrong length; pay-to-anchor
  opcount    OP_CHECKMULTISIG pushing the op count over 201

Usage: gen_edge_corpus.py N SEED OUT.json   (the published corpus: 3000 13 corpus/edge_corpus.json)
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_script_corpus as G  # noqa: E402  (also puts Electrum on sys.path)
from gen_script_corpus import OP, push, h160, finish, ecc, d  # noqa: E402
from electrum.script_interpreter import PrecomputedTransactionData, SignatureHash, SigVersion  # noqa: E402
from electrum.transaction import Transaction, TxOutput  # noqa: E402

N_ORDER = ecc.CURVE_ORDER
KINDS = ["pushdata", "der", "der", "der", "pubkey", "pubkey", "taproot", "wprog", "opcount"]


def base_tx(r):
    tx = {"ver": r.choice([1, 2]), "lt": 0,
          "vin": [{"txid": r.randbytes(32), "n": r.randrange(3), "ss": b"", "seq": 0xffffffff, "wit": []}
                  for _ in range(r.randint(1, 2))],
          "vout": [{"val": r.randrange(1000, 10**7), "spk": b"\x00\x14" + r.randbytes(20)}]}
    prev = [{"val": r.randrange(10**4, 10**8), "spk": b"\x00\x14" + r.randbytes(20)} for _ in tx["vin"]]
    return tx, prev, r.randrange(len(tx["vin"]))


def sign(key, tx, prev, idx, code, sv, ht):
    raw = d.ser_tx(tx)
    txd = PrecomputedTransactionData(Transaction(raw.hex()),
                                     [TxOutput(scriptpubkey=p["spk"], value=p["val"]) for p in prev])
    h = SignatureHash(code, txd, idx, ht, prev[idx]["val"], sv)
    return key.ecdsa_sign(h, sigencode=ecc.ecdsa_der_sig_from_r_and_s)


def der_int(v: bytes) -> bytes:
    return b"\x02" + bytes([len(v)]) + v


def rs_of(sig: bytes):
    lr = sig[3]
    r = sig[4:4 + lr]
    s = sig[6 + lr:6 + lr + sig[5 + lr]]
    return r, s


def reencode(rg, sig: bytes) -> tuple[bytes, str]:
    """Variants of a canonical DER signature (without hash type)."""
    r, s = rs_of(sig)
    variants = {
        "canonical": lambda: sig,
        "seq-long": lambda: b"\x30\x81" + bytes([len(sig) - 2]) + sig[2:],
        "seq-long-pad": lambda: b"\x30\x82\x00" + bytes([len(sig) - 2]) + sig[2:],
        "seq-len-past-end": lambda: b"\x30\xff" + sig[2:],
        "r-long": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + b"\x02\x81" + bytes([len(r)]) + r + der_int(s),
        "r-long-zeropad": lambda: b"\x30" + bytes([len(sig) - 2 + 3]) + b"\x02\x83\x00\x00" + bytes([len(r)]) + r
        + der_int(s),
        "r-len-4bytes": lambda: b"\x30" + bytes([len(sig) - 2 + 4]) + b"\x02\x84\x01\x00\x00\x00" + r + der_int(s),
        "r-len-past-end": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + b"\x02\xff" + bytes([len(r)]) + r + der_int(s),
        "r-zero-padded": lambda: b"\x30" + bytes([len(sig) - 2 + 2]) + der_int(b"\x00\x00" + r) + der_int(s),
        "r-33-nonzero": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(b"\x01" + r.rjust(32, b"\x00")[-32:])
        + der_int(s),
        "r-ge-order": lambda: _with_r(N_ORDER + 1, s),
        "s-long": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(r) + b"\x02\x81" + bytes([len(s)]) + s,
        "s-long-zeropad": lambda: b"\x30" + bytes([len(sig) - 2 + 3]) + der_int(r) + b"\x02\x83\x00\x00"
        + bytes([len(s)]) + s,
        "s-len-4bytes": lambda: b"\x30" + bytes([len(sig) - 2 + 4]) + der_int(r) + b"\x02\x84\x01\x00\x00\x00" + s,
        "s-len-past-end": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(r) + b"\x02\xff" + bytes([len(s)]) + s,
        "s-33-nonzero": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(r) + der_int(b"\x01" + s.rjust(32, b"\x00")[-32:]),
        "s-ge-order": lambda: _with_s(r, N_ORDER),
        "high-s": lambda: _high_s(r, s),
        # strict-DER failures (BIP66), one per rule
        "too-short": lambda: sig[:8],
        "too-long": lambda: sig + b"\x00" * (74 - len(sig)),
        "not-seq": lambda: b"\x31" + sig[1:],
        "bad-total-len": lambda: sig[:1] + bytes([sig[1] + 1]) + sig[2:],
        "r-len-overruns": lambda: sig[:3] + bytes([len(sig) - 5]) + sig[4:],
        "len-mismatch": lambda: sig[:5 + len(r)] + bytes([len(s) - 1]) + sig[6 + len(r):],
        "r-not-int": lambda: sig[:2] + b"\x03" + sig[3:],
        "r-empty": lambda: b"\x30" + bytes([4 + len(s)]) + b"\x02\x00" + der_int(s),
        "r-negative": lambda: b"\x30" + bytes([len(sig) - 2]) + der_int(bytes([r[0] | 0x80]) + r[1:]) + der_int(s),
        "r-padded": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(b"\x00" + r.lstrip(b"\x00") if r[0] or True else r) + der_int(s),
        "s-not-int": lambda: sig[:4 + len(r)] + b"\x03" + sig[5 + len(r):],
        "s-empty": lambda: b"\x30" + bytes([4 + len(r)]) + der_int(r) + b"\x02\x00",
        "s-negative": lambda: b"\x30" + bytes([len(sig) - 2]) + der_int(r) + der_int(bytes([s[0] | 0x80]) + s[1:]),
        "s-padded": lambda: b"\x30" + bytes([len(sig) - 2 + 1]) + der_int(r) + der_int(b"\x00" + s),
    }
    name = rg.choice(sorted(variants))
    return variants[name](), name


def _int(v: int) -> bytes:
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
    return b"\x00" + b if b[0] & 0x80 else b


def _with_r(rv: int, s: bytes) -> bytes:
    body = der_int(_int(rv)) + der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def _with_s(r: bytes, sv: int) -> bytes:
    body = der_int(r) + der_int(_int(sv))
    return b"\x30" + bytes([len(body)]) + body


def _high_s(r: bytes, s: bytes) -> bytes:
    return _with_s(r, N_ORDER - int.from_bytes(s, "big"))


def off_curve_x(rg) -> bytes:
    while True:
        x = rg.randbytes(32)
        try:
            ecc.ECPubkey(b"\x02" + x)
        except Exception:
            return x


def place(tx, prev, idx, script, args, wrap, sv_for):
    vin = tx["vin"][idx]
    if wrap == "bare":
        prev[idx]["spk"] = script
        vin["ss"] = args
    elif wrap == "p2sh":
        prev[idx]["spk"] = b"\xa9\x14" + h160(script) + b"\x87"
        vin["ss"] = args + push(script)
    else:
        prev[idx]["spk"] = b"\x00\x20" + hashlib.sha256(script).digest()


def make_case(g, oracle):
    rg = g.r
    tx, prev, idx = base_tx(rg)
    vin = tx["vin"][idx]
    kind = rg.choice(KINDS)
    key = ecc.ECPrivkey(rg.randbytes(32))
    pk = key.get_public_key_bytes(compressed=rg.random() < .8)
    ht = rg.choice([1, 1, 2, 3, 0x81, 0x83])

    if kind == "pushdata":
        data = rg.randbytes(rg.randint(1, 12))
        op = rg.choice([0x4c, 0x4d, 0x4e])
        enc = bytes([op]) + (bytes([len(data)]) if op == 0x4c else struct.pack("<H" if op == 0x4d else "<I", len(data))) + data
        post = bytes([OP["OP_CODESEPARATOR"]]) + enc + bytes([OP["OP_DROP"]])
        if rg.random() < .3:
            post += bytes([OP["OP_CODESEPARATOR"]]) + bytes([rg.choice([0x4c, 0x4d, 0x4e])])   # truncated at the end
        script = push(pk) + bytes([OP["OP_CHECKSIG"]]) + post
        wrap = rg.choice(["bare", "p2sh"])
        place(tx, prev, idx, script, b"", wrap, None)
        sig = sign(key, tx, prev, idx, script, SigVersion.BASE, ht) + bytes([ht])
        place(tx, prev, idx, script, push(sig), wrap, None)
        return finish(tx, prev, idx, vin, f"pushdata/{wrap}", oracle)

    if kind == "der":
        wrap = rg.choice(["bare", "p2sh", "p2wsh"])
        script = push(pk) + bytes([OP["OP_CHECKSIG"]])
        place(tx, prev, idx, script, b"", wrap, None)
        sv = SigVersion.WITNESS_V0 if wrap == "p2wsh" else SigVersion.BASE
        raw_sig = sign(key, tx, prev, idx, script, sv, ht)
        enc, name = reencode(rg, raw_sig)
        hbyte = bytes([rg.choice([ht, ht, 0x00, 0x04, 0x80, 0x84])])
        sig = enc + hbyte
        if wrap == "p2wsh":
            vin["wit"] = [sig, script]
        else:
            place(tx, prev, idx, script, push(sig), wrap, None)
        return finish(tx, prev, idx, vin, f"der-{name}/{wrap}", oracle)

    if kind == "pubkey":
        full = key.get_public_key_bytes(compressed=False)
        variants = {
            "short": lambda: b"\x02" + rg.randbytes(rg.randint(0, 31)),
            "uncompressed-33": lambda: b"\x04" + full[1:33],
            "compressed-65": lambda: key.get_public_key_bytes(True)[:1] + full[1:],
            "prefix-05": lambda: b"\x05" + full[1:33],
            "hybrid": lambda: bytes([0x06 | (full[-1] & 1)]) + full[1:],
            "hybrid-wrong-parity": lambda: bytes([0x07 ^ (full[-1] & 1)]) + full[1:],
            "off-curve": lambda: b"\x02" + off_curve_x(rg),
            "uncompressed": lambda: full,
        }
        name = rg.choice(sorted(variants))
        bad = variants[name]()
        multi = rg.random() < .35
        script = (bytes([OP["OP_1"]]) + push(bad) + bytes([OP["OP_1"], OP["OP_CHECKMULTISIG"]]) if multi
                  else push(bad) + bytes([OP["OP_CHECKSIG"]]))
        wrap = rg.choice(["bare", "p2sh", "p2wsh"])
        place(tx, prev, idx, script, b"", wrap, None)
        sv = SigVersion.WITNESS_V0 if wrap == "p2wsh" else SigVersion.BASE
        sig = sign(key, tx, prev, idx, script, sv, ht) + bytes([ht])      # valid for the real key of the variant
        dummy = [b""] if multi else []
        if wrap == "p2wsh":
            vin["wit"] = dummy + [sig, script]
        else:
            place(tx, prev, idx, script, (b"\x00" if multi else b"") + push(sig), wrap, None)
        return finish(tx, prev, idx, vin, f"pubkey-{name}{'-multi' if multi else ''}/{wrap}", oracle)

    if kind == "taproot":
        prev[idx]["spk"] = b"\x51\x20" + off_curve_x(rg)
        vin["wit"] = [rg.randbytes(rg.choice([64, 64, 65]))]
        return finish(tx, prev, idx, vin, "taproot-offcurve/keypath", oracle)

    if kind == "wprog":
        if rg.random() < .3:
            prev[idx]["spk"] = b"\x51\x02\x4e\x73"                     # pay-to-anchor
            vin["wit"] = [] if rg.random() < .7 else [b"\x01"]
            return finish(tx, prev, idx, vin, "wprog-anchor", oracle)
        n = rg.choice([2, 19, 21, 31, 33, 40])
        prev[idx]["spk"] = b"\x00" + bytes([n]) + rg.randbytes(n)
        vin["wit"] = [rg.randbytes(rg.randint(0, 40)) for _ in range(rg.randint(0, 2))]
        return finish(tx, prev, idx, vin, f"wprog-v0-len{n}", oracle)

    # opcount: NOPs + OP_CHECKMULTISIG with n keys; ops = nops + 1 + n
    n = rg.randint(1, 20)
    nops = rg.choice([200 - n, 201 - n, 202 - n, 199 - n]) - 1 + rg.choice([0, 1])
    script = bytes([OP["OP_NOP"]]) * max(0, nops) + bytes([OP["OP_0"]]) + b"".join(push(rg.randbytes(33)) for _ in range(n)) \
        + G.push(G.scriptnum(n)) + bytes([OP["OP_CHECKMULTISIG"], OP["OP_NOT"]])
    wrap = rg.choice(["bare", "p2wsh"])
    place(tx, prev, idx, script, b"\x00", wrap, None)
    if wrap == "p2wsh":
        vin["wit"] = [b"", script]
    return finish(tx, prev, idx, vin, f"opcount/{wrap}", oracle)


def main():
    n, seed, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    oracle = d.Oracle(os.path.join(os.path.dirname(os.path.abspath(__file__)), "core_oracle", "target", "release",
                                   "core_oracle"))
    g, cases = G.Gen(seed), []
    while len(cases) < n:
        c = make_case(g, oracle)
        if c:
            c["flags"] = G.FLAGS + ",TAPROOT"          # the oracle labelled the case under all consensus flags
            cases.append(c)
    oracle.close()
    with open(out, "w") as f:
        json.dump(cases, f, indent=0)
    from collections import Counter
    print(json.dumps({"cases": len(cases), "by_kind": Counter(c["comment"].split("/")[0].split("-")[0] for c in cases),
                      "success": sum("success" in c for c in cases)}, indent=1))


if __name__ == "__main__":
    main()
