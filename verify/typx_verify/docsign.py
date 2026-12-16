"""Detached signature of a document (report, PDF, archive) by the lab's keys.

Signature file <name>.sig.json holds:
  * statement: file name, size, SHA-256 and SHA3-512 of the content, signing time, certificate id;
  * certificate: working-key certificate (signed by the root keys, see delegation.py);
  * signatures: the statement signed by each working key (Ed25519 and ML-DSA-65).
Check: root keys from the trust store → certificate → working keys → signatures → file hashes.

It has its own signing context (DOCUMENT_CONTEXT), so a document signature cannot pass as a dataset
or certificate signature, and vice versa.

Validity: by default a signature is accepted only while the working-key certificate is valid (like
code signing without a timestamp). The signer claims the signing time, so after the certificate
expires an honest old signature looks the same as one backdated with a stolen key. The lab re-signs
published documents with each new certificate. archival=True accepts a signature made within the
certificate's validity, also after expiry, with this caveat in the result.
Revocation: verify-file accepts a revocation file (https://7typx.com/keys/revocations.jsonl)
signed by the root keys. A signature proves the origin and integrity of a file, not that its content
is correct.
"""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from .delegation import DelegationError, check_delegation, delegation_id
from .canon import canonical_json, utc_now
from .signing import Signer, verify

DOCUMENT_CONTEXT = b"7typx-wallet-check/document/v1"
SIG_FORMAT = "7typx-document-signature"


class DocSignError(ValueError):
    pass


def _digests(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "sha3_512": hashlib.sha3_512(data).hexdigest()}


def sign_document(path: Path, work: list[Signer], cert: dict, *, at: str | None = None) -> dict:
    data = path.read_bytes()
    at = at or utc_now()
    pubs = {s.alg: base64.b64decode(cert["statement"]["work"].get(s.alg, "")) for s in work}
    if any(pubs[s.alg] != s.public_raw for s in work) or set(pubs) != set(cert["statement"]["work"]):
        raise DocSignError("the working keys do not match the certificate")
    body = {"format": SIG_FORMAT, "version": 1, "file": path.name, "size": len(data), **_digests(data),
            "signed_at": at, "certificate_id": delegation_id(cert), "certificate_serial": cert["statement"]["serial"]}
    msg = canonical_json(body)
    sigs = {s.alg: base64.b64encode(s.sign(msg, DOCUMENT_CONTEXT)).decode() for s in sorted(work, key=lambda s: s.alg)}
    return {"statement": body, "certificate": cert, "signatures": sigs}


def verify_document(path: Path, sig: dict, policy, *, now: str | None = None, archival: bool = False) -> dict:
    """policy: TrustPolicy of the root keys. Returns signature details or raises DocSignError."""
    now = now or utc_now()
    try:
        body, cert, sigs = sig["statement"], sig["certificate"], sig["signatures"]
        if body["format"] != SIG_FORMAT or body["version"] != 1:
            raise DocSignError("not a 7TYPX document signature")
        if body["certificate_id"] != delegation_id(cert):
            raise DocSignError("signature names a different key certificate")
        # Document signed at signed_at; the certificate must be valid then and not revoked.
        if body["signed_at"] > now:
            raise DocSignError(f"signature dated in the future ({body['signed_at']})")
        work = check_delegation(cert, policy.required_algs, policy.trusted_keys, created_at=body["signed_at"],
                                now=body["signed_at"] if archival else now, revoked=policy.revoked)
        msg = canonical_json(body)
        for alg in sorted(policy.required_algs):
            s = sigs.get(alg)
            if alg not in work or not s or not verify(alg, work[alg], base64.b64decode(s), msg, DOCUMENT_CONTEXT):
                raise DocSignError(f"{alg} signature is not valid")
    except DelegationError as e:
        raise DocSignError(f"key certificate rejected: {e}") from e
    except (KeyError, TypeError, ValueError) as e:
        if isinstance(e, DocSignError):
            raise
        raise DocSignError(f"malformed signature file: {e}") from e
    data = path.read_bytes()
    if len(data) != body["size"] or _digests(data) != {k: body[k] for k in ("sha256", "sha3_512")}:
        raise DocSignError("file content does not match the signature (changed or wrong file)")
    st = cert["statement"]
    return {"file": body["file"], "sha256": body["sha256"], "signed_at": body["signed_at"],
            "certificate": f"#{st['serial']} ({delegation_id(cert)})", "certificate_valid_until": st["not_after"],
            "certificate_expired_now": now > st["not_after"], "algorithms": sorted(policy.required_algs),
            "note": ("archival check: the certificate has expired; the signing time is the signer's own claim"
                     if now > st["not_after"] else "")}
