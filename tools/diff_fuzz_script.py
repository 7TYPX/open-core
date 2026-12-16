#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Differential fuzzing of Electrum's script interpreter (electrum/script_interpreter.py) against
Bitcoin Core 26.0 (libbitcoinconsensus, via tools/core_oracle).

Every execution builds one transaction, serializes it with this script's own serializer (independent of
Electrum) and gives the same bytes, spent outputs, input index and flags to both sides:

  * Electrum, consensus flags   vs  Core, same consensus flags      -> ACCEPT_DIVERGENCE / REJECT_DIVERGENCE
  * Electrum, MEMPOOL_FLAGS     vs  Core, the full consensus set     -> MEMPOOL_ACCEPT_DIVERGENCE if Electrum
    accepts under its mempool rules what Core rejects by consensus. This is the path Electrum uses for
    unconfirmed transactions from its server (address_synchronizer._verify_txin_scripts), and it is run on
    EVERY execution, valid inputs included.
  * Any exception from verify_input outside its documented contract, on either path -> CRASH / CRASH_MEMPOOL.
  * Wall time of the Electrum MEMPOOL_FLAGS call is recorded (max, histogram) for the CPU-cost class.

Only binary verdicts (accepted / rejected) are compared, not error codes. libbitcoinconsensus has no policy
flags, so "Electrum stricter than Core under policy" is counted (mempool_stricter) but not judged.

Usage: diff_fuzz_script.py CORPUS --out DIR --worker N --seed S (--seconds T | --max-execs N)
Environment: ELECTRUM_DIR (Electrum source, default ~/electrum), CORE_ORACLE (oracle binary).
"""
import argparse
import copy
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import time
import traceback

ELECTRUM_DIR = os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum"))
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ELECTRUM_DIR)
from electrum.transaction import Transaction, TxOutput, SerializationError  # noqa: E402
from electrum.script_interpreter import (PrecomputedTransactionData, verify_input, ScriptVerificationError,  # noqa: E402
                                         MissingSpentOutputs, ScriptFlags, MEMPOOL_FLAGS)

ORACLE = os.environ.get("CORE_ORACLE", os.path.join(ROOT, "tools/core_oracle/target/release/core_oracle"))
FLAG_BITS = {"P2SH": ScriptFlags.P2SH, "DERSIG": ScriptFlags.DERSIG, "NULLDUMMY": ScriptFlags.NULLDUMMY,
             "CHECKLOCKTIMEVERIFY": ScriptFlags.CHECKLOCKTIMEVERIFY,
             "CHECKSEQUENCEVERIFY": ScriptFlags.CHECKSEQUENCEVERIFY,
             "WITNESS": ScriptFlags.WITNESS, "TAPROOT": ScriptFlags.TAPROOT}
CONSENSUS = list(FLAG_BITS.values())
ALL_CONSENSUS = int(sum(FLAG_BITS.values()))
MAX_SAVED_PER_KIND = 200


# ---------- serializer and parser, independent of Electrum ----------
def compact_size(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        v = self.data[self.pos:self.pos + n]
        if len(v) != n:
            raise ValueError("truncated input")
        self.pos += n
        return v

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.take(8))[0]

    def compact_size(self) -> int:
        c = self.take(1)[0]
        if c < 0xfd:
            return c
        fmt, n = {0xfd: ("<H", 2), 0xfe: ("<I", 4), 0xff: ("<Q", 8)}[c]
        return struct.unpack(fmt, self.take(n))[0]

    def var_bytes(self) -> bytes:
        return self.take(self.compact_size())


def parse_tx_nowit(raw: bytes) -> dict:
    r = Reader(raw)
    ver = r.u32()
    vin = [{"txid": r.take(32), "n": r.u32(), "ss": r.var_bytes(), "seq": r.u32(), "wit": []}
           for _ in range(r.compact_size())]
    vout = [{"val": r.i64(), "spk": r.var_bytes()} for _ in range(r.compact_size())]
    return {"ver": ver, "vin": vin, "vout": vout, "lt": r.u32()}


def parse_txout(raw: bytes) -> dict:
    r = Reader(raw)
    return {"val": r.i64(), "spk": r.var_bytes()}


def ser_tx(t: dict) -> bytes:
    """Canonical serialization; segwit form only if some input has a non-empty witness."""
    has_wit = any(i["wit"] for i in t["vin"])
    o = struct.pack("<I", t["ver"] & 0xffffffff) + (b"\x00\x01" if has_wit else b"") + compact_size(len(t["vin"]))
    for i in t["vin"]:
        o += i["txid"] + struct.pack("<I", i["n"] & 0xffffffff) + compact_size(len(i["ss"])) + i["ss"]
        o += struct.pack("<I", i["seq"] & 0xffffffff)
    o += compact_size(len(t["vout"]))
    for v in t["vout"]:
        o += struct.pack("<q", v["val"]) + compact_size(len(v["spk"])) + v["spk"]
    if has_wit:
        for i in t["vin"]:
            o += compact_size(len(i["wit"])) + b"".join(compact_size(len(w)) + w for w in i["wit"])
    return o + struct.pack("<I", t["lt"] & 0xffffffff)


# ---------- mutations ----------
SIGHASH_BYTES = [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83, 0x04, 0x80, 0x84, 0xff, 0x41, 0xc1]
EDGE_U32 = [0, 1, 0xffffffff, 0xfffffffe, 0x7fffffff, 0x80000000, 0x00400000, 0x0040ffff, 0x0000ffff,
            499999999, 500000000, 0x80400000]
OPCODES = [0x00, 0x4c, 0x4d, 0x51, 0x4f, 0x50, 0x61, 0x6a, 0xac, 0xad, 0xba, 0x87, 0x88, 0xa9, 0xfe, 0xff]


def mutate_bytes(rng: random.Random, b: bytes, pool: list) -> bytes:
    k = rng.randrange(10)
    b = bytearray(b)
    if k == 0 and b:
        i = rng.randrange(len(b)); b[i] ^= 1 << rng.randrange(8)                     # bit flip
    elif k == 1 and b:
        b[rng.randrange(len(b))] = rng.randrange(256)                                # byte replace
    elif k == 2 and b:
        del b[rng.randrange(len(b)):]                                                # truncate
    elif k == 3:
        b.append(rng.randrange(256))                                                 # extend
    elif k == 4 and b:
        b[-1] = rng.choice(SIGHASH_BYTES)                                            # sighash type byte
    elif k == 5 and pool:
        b = bytearray(rng.choice(pool))                                              # element from another test
    elif k == 6:
        b = bytearray()
    elif k == 7 and len(b) in (64, 65):                                              # schnorr sig hashtype
        b = b[:64] + (bytes([rng.choice(SIGHASH_BYTES)]) if rng.random() < .8 else b"")
    elif k == 8 and b:
        i = rng.randrange(len(b)); b[i:i] = bytes([rng.choice(OPCODES)])            # insert an opcode
    elif k == 9 and len(b) > 8 and b[0] == 0x30:                                     # DER length fields
        i = rng.choice([1, 3, min(len(b) - 1, 5 + b[3])]); b[i] = (b[i] + rng.choice([-1, 1, 0x80])) & 0xff
    return bytes(b)


def random_flags(rng: random.Random) -> int:
    """A random consensus flag set that Core accepts as a combination: WITNESS => P2SH, TAPROOT => WITNESS."""
    fl = 0
    for f in CONSENSUS:
        if rng.random() < .7:
            fl |= f
    if fl & ScriptFlags.TAPROOT:
        fl |= ScriptFlags.WITNESS
    if fl & ScriptFlags.WITNESS:
        fl |= ScriptFlags.P2SH
    return int(fl)


def mutate(rng: random.Random, case: dict, pool: list) -> None:
    t, prev, idx = case["tx"], case["prev"], case["idx"]
    for _ in range(rng.choice([1, 1, 1, 2, 3])):
        m = rng.randrange(14)
        vin = t["vin"][idx]
        if m <= 3 and vin["wit"]:
            j = rng.randrange(len(vin["wit"])); vin["wit"][j] = mutate_bytes(rng, vin["wit"][j], pool)
        elif m == 4 and vin["wit"]:
            del vin["wit"][rng.randrange(len(vin["wit"]))]
        elif m == 5:
            vin["wit"].insert(rng.randrange(len(vin["wit"]) + 1), rng.choice(pool) if pool else b"")
        elif m == 6 and vin["wit"]:
            vin["wit"].append(b"\x50" + rng.randbytes(rng.choice([0, 1, 5, 32])))            # annex
        elif m == 7:
            vin["ss"] = mutate_bytes(rng, vin["ss"], pool)
        elif m == 8:
            rng.choice(t["vin"])["seq"] = rng.choice(EDGE_U32 + [rng.getrandbits(32)])
        elif m == 9:
            t["lt"] = rng.choice(EDGE_U32 + [rng.getrandbits(32)])
        elif m == 10:
            t["ver"] = rng.choice([0, 1, 2, 3, 0xffffffff, 0x80000000, rng.getrandbits(32)])
        elif m == 11 and t["vout"]:
            o = rng.choice(t["vout"])
            if rng.random() < .5:
                o["val"] = rng.choice([0, 1, o["val"] + 1, max(0, o["val"] - 1), 2100000000000000])
            else:
                o["spk"] = mutate_bytes(rng, o["spk"], pool)
        elif m == 12:
            p = rng.choice(prev)
            if rng.random() < .6:
                p["val"] = rng.choice([0, 1, p["val"] + 1, max(0, p["val"] - 1)])
            elif p is not prev[idx]:
                p["spk"] = mutate_bytes(rng, p["spk"], pool)
        elif m == 13:
            if rng.random() < .5 and len(t["vout"]) > 1:
                del t["vout"][rng.randrange(len(t["vout"]))]
            else:
                t["vout"].append({"val": rng.randrange(100000), "spk": rng.choice(pool)[:40] if pool else b"\x51"})


def electrum_verdict(raw: bytes, prev: list, idx: int, flags: int) -> str:
    tx = Transaction(raw.hex())
    spent = [TxOutput(scriptpubkey=p["spk"], value=p["val"]) for p in prev]
    txdata = PrecomputedTransactionData(tx, spent)
    try:
        verify_input(txdata, idx, flags=flags)
        return "OK"
    except ScriptVerificationError as e:
        return "ERR " + e.error.name


def load_corpus(path: str):
    with open(path) as f:
        entries = json.load(f)
    seeds, pool = [], []
    for e in entries:
        t = parse_tx_nowit(bytes.fromhex(e["tx"]))
        prev = [parse_txout(bytes.fromhex(p)) for p in e["prevouts"]]
        fl = 0
        for w in e["flags"].split(","):
            fl |= FLAG_BITS.get(w, 0)
        for key in ("success", "failure"):
            if key in e:
                ss = bytes.fromhex(e[key]["scriptSig"])
                wit = [bytes.fromhex(x) for x in e[key]["witness"]]
                seeds.append((t, prev, e["index"], int(fl), ss, wit, key))
                pool += wit[:4] + ([ss] if ss else [])
    return seeds, [p for p in pool if len(p) <= 600]


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def git_state(repo: str) -> dict:
    def run(*a):
        return subprocess.run(["git", "-C", repo, *a], capture_output=True, text=True).stdout.strip()
    try:
        return {"commit": run("rev-parse", "HEAD"), "dirty": bool(run("status", "--porcelain", "--untracked-files=no"))}
    except OSError:
        return {"commit": None, "dirty": None}


class Oracle:
    def __init__(self, path: str):
        self.proc = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.version = self.ask("VERSION")

    def ask(self, line: str) -> str:
        try:
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
        except BrokenPipeError:
            raise RuntimeError("core_oracle exited")
        out = self.proc.stdout.readline()
        if not out:
            raise RuntimeError(f"core_oracle exited (code {self.proc.poll()})")
        return out.strip()

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        self.proc.wait(timeout=10)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("corpus")
    ap.add_argument("--out", required=True)
    ap.add_argument("--worker", type=int, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--seconds", type=float)
    ap.add_argument("--max-execs", type=int)
    a = ap.parse_args()
    if a.seconds is None and a.max_execs is None:
        ap.error("give --seconds or --max-execs")
    os.makedirs(a.out, exist_ok=True)
    rng = random.Random(a.seed)
    seeds, pool = load_corpus(a.corpus)
    oracle = Oracle(ORACLE)
    stats = {
        "format": "7typx-diff-fuzz-stats", "version": 2, "worker": a.worker, "seed": a.seed,
        "corpus": os.path.basename(a.corpus), "corpus_sha256": sha256_file(a.corpus),
        "harness_sha256": sha256_file(os.path.abspath(__file__)), "harness_git": git_state(ROOT),
        "electrum_git": git_state(ELECTRUM_DIR), "oracle_sha256": sha256_file(ORACLE), "oracle": oracle.version,
        "python": sys.version.split()[0], "seconds_limit": a.seconds, "max_execs": a.max_execs,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        # counters
        "attempts": 0, "execs": 0, "both_ok": 0, "both_err": 0, "accept_div": 0, "reject_div": 0, "crash": 0,
        "mempool_ok": 0, "mempool_accept_div": 0, "mempool_stricter": 0, "crash_mempool": 0,
        "flags_all_consensus": 0, "flags_random": 0, "unmutated": 0,
        "skipped_electrum_parse": 0, "skipped_electrum_parse_core_ok": 0, "skipped_oracle_badline": 0,
        "mempool_ms_max": 0.0, "mempool_ms_hist": {}, "seconds": 0.0, "stopped": None,
    }
    saved = {}
    out_path = os.path.join(a.out, f"stats_{a.worker}.json")

    def save_case(kind: str, data: dict) -> None:
        n = saved.get(kind, 0)
        if n < MAX_SAVED_PER_KIND:
            saved[kind] = n + 1
            with open(os.path.join(a.out, f"{kind.lower()}_{a.worker}_{stats['attempts']}.json"), "w") as f:
                json.dump({"kind": kind, **data}, f, indent=1)

    def checkpoint() -> None:
        stats["seconds"] = round(time.time() - t0, 3)
        with open(out_path + ".tmp", "w") as f:
            json.dump(stats, f, indent=1)
        os.replace(out_path + ".tmp", out_path)

    t0 = last = time.time()
    try:
        while True:
            if a.max_execs is not None and stats["attempts"] >= a.max_execs:
                break
            if a.seconds is not None and time.time() - t0 >= a.seconds:
                break
            tmpl, prev0, idx, fl, ss, wit, key = rng.choice(seeds)
            case = {"tx": copy.deepcopy(tmpl), "prev": copy.deepcopy(prev0), "idx": idx}
            case["tx"]["vin"][idx]["ss"] = ss
            case["tx"]["vin"][idx]["wit"] = list(wit)
            if rng.random() < 0.97:
                mutate(rng, case, pool)
            else:
                stats["unmutated"] += 1
            if rng.random() < 0.5:
                flags = ALL_CONSENSUS; stats["flags_all_consensus"] += 1
            else:
                flags = random_flags(rng); stats["flags_random"] += 1
            stats["attempts"] += 1
            raw = ser_tx(case["tx"])
            prevs = ",".join(f'{p["spk"].hex()}:{p["val"]}' for p in case["prev"])
            core = oracle.ask(f"{raw.hex()} {idx} {flags} {prevs}")
            core_full = core if flags == ALL_CONSENSUS else oracle.ask(f"{raw.hex()} {idx} {ALL_CONSENSUS} {prevs}")
            if core.startswith("BADLINE") or core_full.startswith("BADLINE"):
                stats["skipped_oracle_badline"] += 1
                save_case("ORACLE_BADLINE", {"core": core, "core_full": core_full, "tx": raw.hex(), "idx": idx,
                                             "flags": flags})
                continue
            record = {"tx": raw.hex(), "idx": idx, "flags": flags, "core": core, "core_full": core_full,
                      "prev": [(p["spk"].hex(), p["val"]) for p in case["prev"]], "seed_kind": key}
            # consensus path
            try:
                el = electrum_verdict(raw, case["prev"], idx, flags)
            except SerializationError:
                # Electrum refuses to parse (e.g. an output amount above MAX_MONEY): documented, fail-closed.
                stats["skipped_electrum_parse"] += 1
                if core == "OK":
                    stats["skipped_electrum_parse_core_ok"] += 1
                    save_case("PARSE_SKIP_CORE_OK", record)
                continue
            except Exception as e:      # ValueError / MissingSpentOutputs cannot occur with these inputs: a break
                stats["crash"] += 1
                save_case("CRASH", {**record, "exc": repr(e), "tb": traceback.format_exc()})
                continue
            stats["execs"] += 1
            if (el == "OK") == (core == "OK"):
                stats["both_ok" if el == "OK" else "both_err"] += 1
            else:
                kind = "ACCEPT_DIVERGENCE" if el == "OK" else "REJECT_DIVERGENCE"
                stats["accept_div" if el == "OK" else "reject_div"] += 1
                save_case(kind, {**record, "electrum": el})
            # mempool path, on every execution
            ts = time.perf_counter()
            try:
                elm = electrum_verdict(raw, case["prev"], idx, int(MEMPOOL_FLAGS))
            except Exception as e:
                stats["crash_mempool"] += 1
                save_case("CRASH_MEMPOOL", {**record, "exc": repr(e), "tb": traceback.format_exc()})
                elm = None
            ms = (time.perf_counter() - ts) * 1000
            b = str(1 << max(0, int(ms * 1000).bit_length() - 1)) + "us"
            stats["mempool_ms_hist"][b] = stats["mempool_ms_hist"].get(b, 0) + 1
            if ms > stats["mempool_ms_max"]:
                stats["mempool_ms_max"] = round(ms, 3)
                stats["mempool_slowest"] = {"tx": raw.hex(), "idx": idx, "ms": round(ms, 3)}
            if elm == "OK":
                stats["mempool_ok"] += 1
                if core_full != "OK":
                    stats["mempool_accept_div"] += 1
                    save_case("MEMPOOL_ACCEPT_DIVERGENCE", {**record, "electrum_mempool": elm})
            elif elm is not None and core_full == "OK":
                stats["mempool_stricter"] += 1
            if time.time() - last > 60:
                checkpoint(); last = time.time()
        stats["stopped"] = "limit"
    except RuntimeError as e:
        stats["stopped"] = f"oracle failure: {e}"
        print(f"worker {a.worker}: {e}", file=sys.stderr)
    except KeyboardInterrupt:
        stats["stopped"] = "interrupted"
    finally:
        checkpoint()
        oracle.close()
    print(json.dumps({k: v for k, v in stats.items() if not isinstance(v, (dict, list))}))
    return 0 if stats["stopped"] == "limit" else 1


if __name__ == "__main__":
    sys.exit(main())
