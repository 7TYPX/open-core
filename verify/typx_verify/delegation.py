"""Two key levels: the root key (offline) certifies the working key (signs daily updates).

Why: users pin the root key by fingerprint (M13); losing or exposing it hurts everyone.
Daily signing needs a key a computer can use with no human present. Therefore:
  * the root keys (all required algorithms, classical and post-quantum) sign a short-lived CERTIFICATE
    for the working keys (90 days by default, at most 400);
  * working keys sign the dataset manifest as before; the certificate is in the package (signatures/delegation.json);
  * the client accepts a working-key signature only if the certificate is signed by ALL trusted root keys,
    the working keys proved possession (signed the same certificate), the build date is in validity,
    it has not expired and is not revoked.
Revocation: a statement signed by all root keys listing certificate ids. It ships in the package
(revocations.jsonl); once seen in a genuine package, the client keeps it in the trust store.
Limits (honestly): a stolen working key can sign datasets until the certificate expires
or is revoked, for clients that lack the revocation. Hence the short validity. An old dataset is
rejected once the certificate expires: update needed.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib

from .canon import canonical_json, utc_now
from .signing import ALGORITHMS, PQ_ALGORITHMS, Signer, key_id, verify

DELEGATION_CONTEXT = b"7typx-wallet-check/key-delegation/v1"
REVOCATION_CONTEXT = b"7typx-wallet-check/key-revocation/v1"
DEL_FORMAT = "7typx-key-delegation"
REV_FORMAT = "7typx-key-revocation"
MAX_DAYS = 400
PURPOSE = "dataset-signing"


class DelegationError(ValueError):
    pass


def _ts(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def _fmt(t: dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def delegation_id(cert: dict) -> str:
    return hashlib.sha256(b"7typx-delegation-id/v1\x00" + canonical_json(cert["statement"])).hexdigest()[:32]


def make_delegation(root: list[Signer], work: list[Signer], *, serial: int, days: int = 90,
                    at: str | None = None) -> dict:
    if not 1 <= days <= MAX_DAYS:
        raise DelegationError(f"validity must be 1..{MAX_DAYS} days")
    if {s.alg for s in root} != {s.alg for s in work}:
        raise DelegationError("working keys must cover the same algorithms as the root keys")
    if not {s.alg for s in work} & PQ_ALGORITHMS:
        raise DelegationError("a key set without a post-quantum algorithm is not allowed")
    start = _ts(at or utc_now())
    body = {"format": DEL_FORMAT, "version": 1, "serial": serial, "purpose": PURPOSE,
            "not_before": _fmt(start), "not_after": _fmt(start + dt.timedelta(days=days)),
            "root": {s.alg: s.key_id for s in sorted(root, key=lambda s: s.alg)},
            "work": {s.alg: base64.b64encode(s.public_raw).decode() for s in sorted(work, key=lambda s: s.alg)}}
    msg = canonical_json(body)
    sigs = {f"root:{s.alg}": base64.b64encode(s.sign(msg, DELEGATION_CONTEXT)).decode() for s in root}
    sigs |= {f"work:{s.alg}": base64.b64encode(s.sign(msg, DELEGATION_CONTEXT)).decode() for s in work}
    return {"statement": body, "signatures": sigs}


def check_delegation(cert: dict, required_algs, root_keys: dict[str, frozenset[bytes]], *,
                     created_at: str, now: str | None = None, revoked=frozenset()) -> dict[str, bytes]:
    """Returns the working public keys {alg: raw} if the certificate is valid for a dataset built at created_at."""
    try:
        body, sigs = cert["statement"], cert["signatures"]
        if body["format"] != DEL_FORMAT or body["version"] != 1 or body["purpose"] != PURPOSE:
            raise DelegationError("not a dataset-signing key certificate")
        msg = canonical_json(body)
        for alg in sorted(required_algs):
            rid = body["root"].get(alg)
            pub = next((p for p in root_keys.get(alg, ()) if key_id(alg, p) == rid), None)
            s = sigs.get(f"root:{alg}")
            if pub is None or not s or not verify(alg, pub, base64.b64decode(s), msg, DELEGATION_CONTEXT):
                raise DelegationError(f"certificate not signed by a trusted root {alg} key")
        work = {a: base64.b64decode(v) for a, v in body["work"].items() if a in ALGORITHMS}
        for alg in sorted(required_algs):
            s = sigs.get(f"work:{alg}")
            if alg not in work or not s or not verify(alg, work[alg], base64.b64decode(s), msg, DELEGATION_CONTEXT):
                raise DelegationError(f"working {alg} key did not prove possession")
        nb, na = _ts(body["not_before"]), _ts(body["not_after"])
        if (na - nb).days > MAX_DAYS:
            raise DelegationError("certificate validity is longer than allowed")
    except (KeyError, TypeError, ValueError) as e:
        raise DelegationError(f"malformed key certificate: {e}") from e
    did = delegation_id(cert)
    if did in revoked:
        raise DelegationError(f"working key certificate #{body['serial']} ({did}) was revoked by the lab")
    if not nb <= _ts(created_at) <= na:
        raise DelegationError(f"dataset built {created_at} outside certificate validity "
                              f"{body['not_before']} – {body['not_after']}")
    if _ts(now or utc_now()) > na:
        raise DelegationError(f"working key certificate #{body['serial']} expired {body['not_after']}; "
                              "get a newer dataset")
    return work


def make_revocation(root: list[Signer], ids: list[str], *, reason: str, at: str | None = None) -> dict:
    body = {"format": REV_FORMAT, "version": 1, "revoked": sorted(set(ids)), "reason": reason,
            "at": at or utc_now(), "root": {s.alg: s.key_id for s in sorted(root, key=lambda s: s.alg)}}
    msg = canonical_json(body)
    return {"statement": body,
            "signatures": {f"root:{s.alg}": base64.b64encode(s.sign(msg, REVOCATION_CONTEXT)).decode()
                           for s in root}}


def check_revocation(rev: dict, required_algs, root_keys: dict[str, frozenset[bytes]]) -> list[str]:
    try:
        body, sigs = rev["statement"], rev["signatures"]
        if body["format"] != REV_FORMAT or body["version"] != 1:
            raise DelegationError("not a key revocation statement")
        msg = canonical_json(body)
        for alg in sorted(required_algs):
            rid = body["root"].get(alg)
            pub = next((p for p in root_keys.get(alg, ()) if key_id(alg, p) == rid), None)
            s = sigs.get(f"root:{alg}")
            if pub is None or not s or not verify(alg, pub, base64.b64decode(s), msg, REVOCATION_CONTEXT):
                raise DelegationError(f"revocation not signed by a trusted root {alg} key")
        return list(body["revoked"])
    except (KeyError, TypeError, ValueError) as e:
        raise DelegationError(f"malformed revocation: {e}") from e
