#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Corpus of the output types an Electrum wallet spends: p2pkh, p2wpkh, p2wpkh-p2sh, p2wsh 2-of-3, p2sh 2-of-3,
with 10 sighash types and varied transaction shapes. Signatures are made with Electrum's SignatureHash;
tools/calibrate.py checks that Bitcoin Core accepts every case. Output: script_assets_test JSON format.

Usage: gen_wallet_corpus.py N SEED OUT.json   (the published corpus: 3000 7 corpus/wallet_corpus.json)
"""
import hashlib, json, os, random, struct, sys
sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum"))); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import electrum_ecc as ecc
from electrum.transaction import Transaction, TxOutput
from electrum.script_interpreter import PrecomputedTransactionData, SignatureHash, SigVersion
import diff_fuzz_script as d

rng = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
h160 = lambda b: hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()
push = lambda b: (bytes([len(b)]) if len(b) < 0x4c else b"\x4c" + bytes([len(b)])) + b
HT_ANY = [1, 2, 3, 0x81, 0x82, 0x83, 0x00, 0x04, 0x41, 0xc3]   # consensus accepts any hashtype byte (legacy and v0)


def key():
    k = ecc.ECPrivkey(rng.randbytes(32)); return k, k.get_public_key_bytes(compressed=rng.random() > .05)


def sign(k, msg, ht):
    return k.ecdsa_sign(msg, sigencode=ecc.ecdsa_der_sig_from_r_and_s) + bytes([ht])


def make_case():
    kind = rng.choice(["p2pkh", "p2wpkh", "p2wpkh-p2sh", "p2wsh-ms", "p2sh-ms"])
    nin, nout = rng.randint(1, 3), rng.randint(1, 3)
    idx = rng.randrange(nin)
    tx = {"ver": rng.choice([1, 2, 2, 3]), "lt": rng.choice([0, 0, 1, 500000000, rng.getrandbits(32)]),
          "vin": [{"txid": rng.randbytes(32), "n": rng.randrange(4), "ss": b"", "seq": rng.choice([0xffffffff, 0xfffffffd, 0, 5]), "wit": []} for _ in range(nin)],
          "vout": [{"val": rng.randrange(1000, 10**8), "spk": rng.choice([b"\x00\x14" + rng.randbytes(20), b"\x76\xa9\x14" + rng.randbytes(20) + b"\x88\xac", b"\x6a\x04abcd"])} for _ in range(nout)]}
    prev = [{"val": rng.randrange(10**4, 10**9), "spk": b"\x00\x14" + rng.randbytes(20)} for _ in range(nin)]
    ks = [key() for _ in range(3)]
    if kind == "p2pkh":
        k, pk = ks[0]; spk = b"\x76\xa9\x14" + h160(pk) + b"\x88\xac"; sc = spk; sv = SigVersion.BASE
    elif kind in ("p2wpkh", "p2wpkh-p2sh"):
        k, pk = ks[0]; pk = k.get_public_key_bytes(compressed=True); ks[0] = (k, pk)
        w = b"\x00\x14" + h160(pk); spk = w if kind == "p2wpkh" else b"\xa9\x14" + h160(w) + b"\x87"
        sc = b"\x76\xa9\x14" + h160(pk) + b"\x88\xac"; sv = SigVersion.WITNESS_V0
    else:
        pks = [k.get_public_key_bytes(compressed=True) for k, _ in ks]
        ms = b"\x52" + b"".join(push(p) for p in pks) + b"\x53\xae"
        if kind == "p2wsh-ms": spk = b"\x00\x20" + hashlib.sha256(ms).digest(); sv = SigVersion.WITNESS_V0
        else: spk = b"\xa9\x14" + h160(ms) + b"\x87"; sv = SigVersion.BASE
        sc = ms
    prev[idx]["spk"] = spk
    def txdata():
        raw = d.ser_tx(tx)
        return PrecomputedTransactionData(Transaction(raw.hex()), [TxOutput(scriptpubkey=p["spk"], value=p["val"]) for p in prev])
    hts = HT_ANY
    vin = tx["vin"][idx]
    if kind == "p2pkh":
        ht = rng.choice(hts); s = sign(ks[0][0], SignatureHash(sc, txdata(), idx, ht, prev[idx]["val"], sv), ht)
        vin["ss"] = push(s) + push(ks[0][1])
    elif kind in ("p2wpkh", "p2wpkh-p2sh"):
        if kind == "p2wpkh-p2sh": vin["ss"] = push(b"\x00\x14" + h160(ks[0][1]))
        ht = rng.choice(hts); s = sign(ks[0][0], SignatureHash(sc, txdata(), idx, ht, prev[idx]["val"], sv), ht)
        vin["wit"] = [s, ks[0][1]]
    else:
        signers = sorted(rng.sample(range(3), 2))
        if kind == "p2wsh-ms":
            sigs = []
            for j in signers:
                ht = rng.choice(hts); sigs.append(sign(ks[j][0], SignatureHash(sc, txdata(), idx, ht, prev[idx]["val"], sv), ht))
            vin["wit"] = [b""] + sigs + [ms]
        else:
            sigs = []
            for j in signers:
                ht = rng.choice(hts); sigs.append(sign(ks[j][0], SignatureHash(sc, txdata(), idx, ht, prev[idx]["val"], sv), ht))
            vin["ss"] = b"\x00" + b"".join(push(x) for x in sigs) + push(ms)
    nowit = dict(tx); nowit["vin"] = [dict(i, ss=b"", wit=[]) for i in tx["vin"]]
    return {"tx": d.ser_tx(nowit).hex(), "prevouts": [(struct.pack("<q", p["val"]) + d.compact_size(len(p["spk"])) + p["spk"]).hex() for p in prev],
            "index": idx, "success": {"scriptSig": vin["ss"].hex(), "witness": [w.hex() for w in vin["wit"]]},
            "flags": "P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY", "final": False, "comment": kind}


if __name__ == "__main__":
    n = int(sys.argv[1]); out = [make_case() for _ in range(n)]
    with open(sys.argv[3], "w") as f:
        json.dump(out, f)
    print(len(out), "cases ->", sys.argv[3])
