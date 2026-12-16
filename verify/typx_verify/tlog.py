# SPDX-License-Identifier: MIT
"""Public append-only log of database releases (transparency log).

Why: a signature proves a snapshot came from the lab, but not that the lab did not later replace an old snapshot,
back-date one, or show different snapshots to different clients. The log closes that: every release is one entry,
each entry carries the SHA-256 of the previous one, and the lab publishes signed checkpoints (size + head). A client
that kept any earlier checkpoint can check that the current log extends it without rewriting history, and that the
snapshot it received is in the log. The log holds hashes and counts only, never the data.

Entry (JSON Lines, canonical JSON per RFC 8785):
  {"seq", "at", "db_version", "manifest_sha256", "record_count", "prev"}       prev of the first entry = 64 zeros
Checkpoint (`checkpoint.json`, signed as a document with the working keys → `checkpoint.json.sig.json`):
  {"format": "7typx-db-log-checkpoint", "version": 1, "size", "head", "at"}
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import docsign as DS
from .canon import canonical_json, utc_now
from .policy import TrustPolicy

GENESIS = "0" * 64
FIELDS = ("seq", "at", "db_version", "manifest_sha256", "record_count", "prev")


class LogError(ValueError):
    pass


def entry_hash(e: dict) -> str:
    return hashlib.sha256(b"7typx-db-log/v1\x00" + canonical_json(e)).hexdigest()


def read_log(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines() if x.strip()] if path.exists() else []


def verify_log(entries: list[dict]) -> str:
    """Checks the chain and the ordering; returns the head (hash of the last entry, GENESIS for an empty log)."""
    prev, seen, last_at = GENESIS, set(), ""
    for i, e in enumerate(entries):
        if set(e) != set(FIELDS):
            raise LogError(f"entry {i}: fields {sorted(e)} != {sorted(FIELDS)}")
        if e["seq"] != i:
            raise LogError(f"entry {i}: seq {e['seq']}")
        if e["prev"] != prev:
            raise LogError(f"entry {i}: broken chain — the log was altered")
        if e["at"] < last_at:
            raise LogError(f"entry {i}: time goes backwards ({e['at']} < {last_at})")
        if e["db_version"] in seen:
            raise LogError(f"entry {i}: db_version {e['db_version']} published twice")
        if len(e["manifest_sha256"]) != 64 or int(e["manifest_sha256"], 16) < 0:
            raise LogError(f"entry {i}: bad manifest hash")
        seen.add(e["db_version"])
        last_at, prev = e["at"], entry_hash(e)
    return prev


def append(path: Path, manifest_path: Path, *, at: str | None = None) -> dict:
    """Adds a release. The manifest's own db_version and record_count are used; its bytes are hashed as published."""
    entries = read_log(path)
    head = verify_log(entries)
    raw = manifest_path.read_bytes()
    m = json.loads(raw)
    e = {"seq": len(entries), "at": at or utc_now(), "db_version": m["db_version"],
         "manifest_sha256": hashlib.sha256(raw).hexdigest(), "record_count": m["record_count"], "prev": head}
    verify_log(entries + [e])
    with path.open("a", encoding="utf-8") as f:
        f.write(canonical_json(e).decode("utf-8") + "\n")
    return e


def make_checkpoint(entries: list[dict], *, at: str | None = None) -> dict:
    return {"format": "7typx-db-log-checkpoint", "version": 1, "size": len(entries), "head": verify_log(entries),
            "at": at or utc_now()}


def write_checkpoint(log_path: Path, out: Path, work, cert, *, at: str | None = None) -> dict:
    cp = make_checkpoint(read_log(log_path), at=at)
    out.write_bytes(canonical_json(cp) + b"\n")
    sig = DS.sign_document(out, work, cert, at=cp["at"])
    out.with_name(out.name + ".sig.json").write_text(json.dumps(sig, sort_keys=True, indent=1) + "\n")
    return cp


def verify_checkpoint(entries: list[dict], cp_path: Path, sig: dict, policy: TrustPolicy, *,
                      now: str | None = None) -> dict:
    """The checkpoint is signed by the lab and describes a prefix of this log (normally the whole log)."""
    DS.verify_document(cp_path, sig, policy, now=now, archival=True)
    cp = json.loads(cp_path.read_bytes())
    if cp.get("format") != "7typx-db-log-checkpoint" or cp.get("version") != 1:
        raise LogError("not a log checkpoint")
    if cp["size"] > len(entries):
        raise LogError(f"checkpoint covers {cp['size']} entries, the log has only {len(entries)}")
    if verify_log(entries[:cp["size"]]) != cp["head"]:
        raise LogError("the log does not match the signed checkpoint — history was rewritten")
    return cp


def consistent(old_cp: dict, entries: list[dict]) -> None:
    """An earlier checkpoint you kept must be a prefix of today's log (append-only, no fork)."""
    if old_cp["size"] > len(entries) or verify_log(entries[:old_cp["size"]]) != old_cp["head"]:
        raise LogError("today's log does not extend the earlier checkpoint — history was rewritten or forked")


def included(manifest_raw: bytes, entries: list[dict]) -> dict:
    """The snapshot you received is in the log; returns its entry."""
    h = hashlib.sha256(manifest_raw).hexdigest()
    for e in entries:
        if e["manifest_sha256"] == h:
            return e
    raise LogError("this database snapshot is not in the public log")
