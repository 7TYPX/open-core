"""The published root public keys match the ceremony log, and the published working-key certificate
is signed by those root keys (see verify/root-keys/README.md)."""
import hashlib
import json
import re
from pathlib import Path

from typx_verify import delegation as D
from typx_verify.trust import TrustStore, fingerprint

KEYS = Path(__file__).parents[1] / "root-keys"
ROOT = KEYS / "2026-12-07"
WORK = KEYS / "work-1"
PUBLISHED_FINGERPRINT = "7TYPX-SH59-WVU8-C4H9-LEQG-VVJ3-9GHM-QYDD-83AX"


def ceremony() -> dict:
    out = {}
    for line in (ROOT / "ceremony.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([^:]+):\s*(.*)$", line)
        if m:
            out[m.group(1).strip()] = m.group(2).strip()
    return out


def test_public_files_match_ceremony_hashes():
    log = ceremony()
    for name in ("ed25519.pub", "ml-dsa-65.pub", "trust.json"):
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == log[f"sha256 {name}"], name


def test_fingerprint_matches_ceremony_and_trust_file():
    fp = fingerprint(TrustStore.load(ROOT).pubs)
    assert fp == ceremony()["fingerprint"] == PUBLISHED_FINGERPRINT
    assert json.loads((ROOT / "trust.json").read_text())["fingerprint"] == PUBLISHED_FINGERPRINT


def test_site_copy_of_root_keys_is_identical():
    site = Path(__file__).parents[2] / "site" / "keys"
    if not site.is_dir():
        return
    for a, b in (("ed25519.pub", "root-ed25519.pub"), ("ml-dsa-65.pub", "root-ml-dsa-65.pub"),
                 ("trust.json", "root-trust.json"), ("ceremony.txt", "root-ceremony.txt")):
        assert (ROOT / a).read_bytes() == (site / b).read_bytes(), a


def test_work_1_certificate_is_signed_by_root():
    cert = json.loads((WORK / "delegation.json").read_text())
    assert cert["statement"]["serial"] == 1
    policy = TrustStore.load(ROOT).policy()
    work = D.check_delegation(cert, policy.required_algs, policy.trusted_keys,
                              created_at=cert["statement"]["not_before"])
    for alg, raw in work.items():
        assert (WORK / f"{alg}.pub").read_bytes() == raw, alg


def test_tampered_work_1_certificate_is_rejected():
    import pytest
    cert = json.loads((WORK / "delegation.json").read_text())
    cert["statement"]["serial"] = 2
    policy = TrustStore.load(ROOT).policy()
    with pytest.raises(D.DelegationError):
        D.check_delegation(cert, policy.required_algs, policy.trusted_keys,
                           created_at=cert["statement"]["not_before"])
