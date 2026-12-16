"""The open verifier (7typx-verify) accepts genuine signatures and rejects tampering, foreign roots and revocations."""
import json
from pathlib import Path

import pytest

from typx_verify import delegation as D
from typx_verify import docsign as DS
from typx_verify.canon import utc_now
from typx_verify.opencli import main
from typx_verify.signing import generate_signer, save_keypair
from typx_verify.trust import TrustStore, fingerprint

ALGS = ["ed25519", "ml-dsa-65"]
ROOT = Path(__file__).parents[1] / "root-keys" / "2026-12-07"


@pytest.fixture()
def lab(tmp_path):
    root = [generate_signer(a) for a in ALGS]
    work = [generate_signer(a) for a in ALGS]
    trust = tmp_path / "trust"
    TrustStore(trust, ALGS, {s.alg: s.public_raw for s in root}, 0, []).save()
    cert = D.make_delegation(root, work, serial=1, days=90, at=utc_now())
    doc = tmp_path / "REPORT.md"
    doc.write_text("# report\n", "utf-8")
    (doc.with_name("REPORT.md.sig.json")).write_text(json.dumps(DS.sign_document(doc, work, cert)), "utf-8")
    return root, work, trust, cert, doc


def test_valid(lab, capsys):
    _, _, trust, _, doc = lab
    assert main(["file", str(doc), "--trust", str(trust)]) == 0
    assert "VALID" in capsys.readouterr().err


def test_tampered_file(lab, capsys):
    _, _, trust, _, doc = lab
    doc.write_text("# report, edited\n", "utf-8")
    assert main(["file", str(doc), "--trust", str(trust)]) == 1
    assert "INVALID" in capsys.readouterr().err


def test_foreign_root(lab, tmp_path):
    _, _, _, _, doc = lab
    other = tmp_path / "other"
    TrustStore(other, ALGS, {a: generate_signer(a).public_raw for a in ALGS}, 0, []).save()
    assert main(["file", str(doc), "--trust", str(other)]) == 1


def test_missing_signature_is_usage_error(lab, tmp_path):
    _, _, trust, _, _ = lab
    f = tmp_path / "unsigned.txt"
    f.write_text("x")
    assert main(["file", str(f), "--trust", str(trust)]) == 2


def test_sign_command(lab, tmp_path):
    _, work, trust, cert, _ = lab
    wk = tmp_path / "wk"
    for s in work:
        save_keypair(s, wk)
    (wk / "delegation.json").write_text(json.dumps(cert))
    f = tmp_path / "data.bin"
    f.write_bytes(b"\x00\x01")
    assert main(["sign", str(f), "--work-keys", str(wk)]) == 0
    assert main(["file", str(f), "--trust", str(trust)]) == 0


def test_real_root_fingerprint(capsys):
    assert main(["fingerprint", str(ROOT)]) == 0
    fp = capsys.readouterr().out.strip()
    assert fp == fingerprint(TrustStore.load(ROOT).pubs) and fp.startswith("7TYPX-SH59-")


def test_revoked_certificate(lab, tmp_path, capsys):
    root, _, trust, cert, doc = lab
    revs = tmp_path / "revocations.jsonl"
    revs.write_text(json.dumps(D.make_revocation(root, [D.delegation_id(cert)], reason="test")) + "\n")
    assert main(["file", str(doc), "--trust", str(trust), "--revocations", str(revs)]) == 1
    assert "revoked" in capsys.readouterr().err
