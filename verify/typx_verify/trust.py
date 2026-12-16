"""M13: trust in signing keys: fingerprint, pinning, rotation, algorithm change.

Threat: a dataset signature is useless if the user got someone else's public keys. Defence:
1. Fingerprint: a short string over all public keys. Published on several independent channels
   (README on GitHub, website, plugin). `wcheck trust pin` accepts keys only if the fingerprint matches
   the one the person typed in from an independent channel.
2. Rotation: an "old keys → new keys" statement is signed by ALL old keys (classical and post-quantum)
   and ALL new ones (proof of possession). Separate context: a dataset sig can't pass for a rotation.
   The client accepts only a chain that starts at the pinned keys, with sequential numbers.
3. Algorithm change: a rotation may change the set of required algorithms (e.g. drop Ed25519
   once quantum computers become a threat), but a set with no post-quantum algorithm is forbidden.
Limit (honestly): if ALL current private keys are stolen, an attacker can sign a rotation.
Cryptography cannot fix that; only re-pinning by a fingerprint from an independent channel can.
So keys are kept offline and encrypted, and a forgery needs both keys of different types.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .canon import canonical_json, utc_now
from .policy import TrustPolicy
from .signing import ALGORITHMS, PQ_ALGORITHMS, ROTATION_CONTEXT, Signer, key_id, verify

FORMAT = "7typx-trust"
ROT_FORMAT = "7typx-key-rotation"
_B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"        # no lookalike chars (0/O, 1/I)


class TrustError(Exception):
    pass


# ---------------------------------------------------------------- fingerprint
def fingerprint(pubs: dict[str, bytes]) -> str:
    """Key set fingerprint: 7TYPX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX (≈160 bits)."""
    core = canonical_json(sorted((alg, key_id(alg, pub)) for alg, pub in pubs.items()))
    n = int.from_bytes(hashlib.sha256(b"7typx-fingerprint/v1\x00" + core).digest()[:20], "big")
    chars = "".join(_B32[(n >> (5 * i)) & 31] for i in range(32))[::-1]
    return "7TYPX-" + "-".join(chars[i:i + 4] for i in range(0, 32, 4))


def _norm_fp(s: str) -> str:
    return "".join(c for c in s.upper() if c.isalnum())


# ---------------------------------------------------------------- trust store
@dataclass
class TrustStore:
    directory: Path
    required_algs: list[str]
    pubs: dict[str, bytes]
    seq: int
    history: list[dict]
    revoked: list[str] = None                          # ids of revoked working-key certificates

    def __post_init__(self):
        self.revoked = list(self.revoked or [])

    @classmethod
    def load(cls, directory: Path) -> "TrustStore":
        meta = directory / "trust.json"
        if meta.exists():
            d = json.loads(meta.read_text("utf-8"))
            if d.get("format") != FORMAT:
                raise TrustError("trust.json: unknown format")
            algs = d["required_algs"]
            seq, hist, rev = d["seq"], d["history"], d.get("revoked", [])
        else:                                          # old dir: two .pub files, no trust.json
            algs, seq, hist, rev = ["ed25519", "ml-dsa-65"], 0, [], []
        try:
            pubs = {a: (directory / f"{a}.pub").read_bytes() for a in algs}
        except OSError as e:
            raise TrustError(f"trust store: {e}") from e
        return cls(directory, algs, pubs, seq, hist, rev)

    def save(self) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        for a, p in self.pubs.items():
            (self.directory / f"{a}.pub").write_bytes(p)
        (self.directory / "trust.json").write_text(json.dumps(
            {"format": FORMAT, "version": 1, "required_algs": self.required_algs, "seq": self.seq,
             "fingerprint": fingerprint(self.pubs), "history": self.history,
             "revoked": sorted(self.revoked)}, ensure_ascii=False, indent=1) + "\n")

    def policy(self) -> TrustPolicy:
        return TrustPolicy(frozenset(self.required_algs), {a: frozenset({p}) for a, p in self.pubs.items()},
                           frozenset(self.revoked))

    def apply_revocations(self, revs: list[dict]) -> list[str]:
        """Accept revocation statements signed by all current root keys. Returns the new ids.
        A foreign or damaged statement is an error (nothing changes)."""
        from .delegation import DelegationError, check_revocation
        new: list[str] = []
        try:
            for r in revs:
                for i in check_revocation(r, self.required_algs, self.policy().trusted_keys):
                    if i not in self.revoked and i not in new:
                        new.append(i)
        except DelegationError as e:
            raise TrustError(str(e)) from e
        if new:
            self.revoked += new
            self.history.append({"at": utc_now(), "event": "revoked working keys", "ids": new})
        return new


def policy_from_dir(directory: Path) -> TrustPolicy:
    return TrustStore.load(directory).policy()


def _check_algs(algs) -> None:
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise TrustError(f"unknown or empty algorithm set: {algs}")
    if not set(algs) & PQ_ALGORITHMS:
        raise TrustError("an algorithm set without a post-quantum algorithm is not allowed")


def pin(source_dir: Path, trust_dir: Path, expected_fingerprint: str, algs=("ed25519", "ml-dsa-65")) -> TrustStore:
    """Pin the keys from source_dir only if their fingerprint matches the one the person typed."""
    _check_algs(algs)
    pubs = {a: (source_dir / f"{a}.pub").read_bytes() for a in algs}
    got = fingerprint(pubs)
    if _norm_fp(got) != _norm_fp(expected_fingerprint):
        raise TrustError(f"fingerprint mismatch: keys have {got}, you entered {expected_fingerprint}. "
                         "Do NOT trust these keys.")
    st = TrustStore(trust_dir, list(algs), pubs, 0,
                    [{"at": utc_now(), "event": "pinned", "fingerprint": got}])
    st.save()
    return st


# ---------------------------------------------------------------- rotation
def _body(old_pubs: dict[str, bytes], new: dict[str, bytes], new_algs, seq: int, reason: str, at: str) -> dict:
    return {"format": ROT_FORMAT, "version": 1, "seq": seq, "effective_at": at, "reason": reason,
            "old": {a: key_id(a, p) for a, p in sorted(old_pubs.items())},
            "new": {a: base64.b64encode(p).decode() for a, p in sorted(new.items())},
            "required_algs": sorted(new_algs)}


def make_rotation(old: list[Signer], new: list[Signer], *, seq: int, reason: str,
                  required_algs=None, at: str | None = None) -> dict:
    new_algs = sorted(required_algs or [s.alg for s in new])
    _check_algs(new_algs)
    body = _body({s.alg: s.public_raw for s in old}, {s.alg: s.public_raw for s in new}, new_algs, seq, reason,
                 at or utc_now())
    msg = canonical_json(body)
    sigs = {f"old:{s.alg}": base64.b64encode(s.sign(msg, ROTATION_CONTEXT)).decode() for s in old}
    sigs |= {f"new:{s.alg}": base64.b64encode(s.sign(msg, ROTATION_CONTEXT)).decode() for s in new}
    return {"statement": body, "signatures": sigs}


def apply_rotation(store: TrustStore, rot: dict) -> TrustStore:
    """Check one statement against the current store and apply it. Changes nothing on error."""
    try:
        body, sigs = rot["statement"], rot["signatures"]
        msg = canonical_json(body)
        if body["format"] != ROT_FORMAT or body["version"] != 1:
            raise TrustError("not a key rotation statement")
        if body["seq"] != store.seq + 1:
            raise TrustError(f"rotation seq {body['seq']}, expected {store.seq + 1}")
        cur = {a: key_id(a, p) for a, p in store.pubs.items()}
        if body["old"] != cur:
            raise TrustError("rotation does not start from the keys you trust")
        for a, p in store.pubs.items():               # all current keys must sign
            s = sigs.get(f"old:{a}")
            if not s or not verify(a, p, base64.b64decode(s), msg, ROTATION_CONTEXT):
                raise TrustError(f"rotation not signed by the current {a} key")
        new = {a: base64.b64decode(v) for a, v in body["new"].items()}
        algs = body["required_algs"]
        _check_algs(algs)
        if set(algs) - set(new):
            raise TrustError("required algorithm without a key")
        for a, p in new.items():                       # and all new ones: proof of possession
            s = sigs.get(f"new:{a}")
            if not s or not verify(a, p, base64.b64decode(s), msg, ROTATION_CONTEXT):
                raise TrustError(f"rotation not signed by the new {a} key")
    except (KeyError, TypeError, ValueError) as e:
        raise TrustError(f"malformed rotation statement: {e}") from e
    hist = store.history + [{"at": body["effective_at"], "event": "rotated", "seq": body["seq"],
                             "reason": body["reason"], "fingerprint": fingerprint({a: new[a] for a in algs})}]
    return TrustStore(store.directory, sorted(algs), {a: new[a] for a in algs}, body["seq"], hist, store.revoked)


def apply_chain(store: TrustStore, rotations: list[dict]) -> TrustStore:
    """Apply matching statements in order; already applied ones (seq ≤ current) are skipped."""
    for rot in sorted(rotations, key=lambda r: r.get("statement", {}).get("seq", 0)):
        if rot.get("statement", {}).get("seq", 0) <= store.seq:
            continue
        store = apply_rotation(store, rot)
    return store


def read_rotations(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.read_text("utf-8").splitlines() if l.strip()] if path.exists() else []


def append_rotation(path: Path, rot: dict) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rot, sort_keys=True) + "\n")
