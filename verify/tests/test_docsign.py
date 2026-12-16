"""Detached document signatures by working keys under a root-key certificate."""
import json

import pytest

from typx_verify import delegation as D
from typx_verify import docsign as DS
from typx_verify.signing import generate_signer, save_keypair
from typx_verify.trust import TrustStore

ALGS = ["ed25519", "ml-dsa-65"]
NOW = "2026-12-20T00:00:00Z"


@pytest.fixture()
def lab(tmp_path):
    root = [generate_signer(a) for a in ALGS]
    work = [generate_signer(a) for a in ALGS]
    trust = tmp_path / "trust"
    TrustStore(trust, ALGS, {s.alg: s.public_raw for s in root}, 0, []).save()
    cert = D.make_delegation(root, work, serial=1, days=90, at="2026-12-07T10:00:00Z")
    doc = tmp_path / "REPORT.md"
    doc.write_text("# Report\nnumbers: 48 740 604\n", "utf-8")
    return root, work, trust, cert, doc


def _policy(trust):
    return TrustStore.load(trust).policy()


def test_sign_and_verify(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    info = DS.verify_document(doc, sig, _policy(trust), now="2026-12-09T00:00:00Z")
    assert info["file"] == "REPORT.md" and info["certificate"].startswith("#1 ")
    assert not info["certificate_expired_now"]


def test_expired_certificate_rejected_unless_archival(lab):
    """A stolen key can sign with a backdated time: by default it is rejected after the cert expires."""
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    with pytest.raises(DS.DocSignError, match="expired"):
        DS.verify_document(doc, sig, _policy(trust), now="2028-01-01T00:00:00Z")
    info = DS.verify_document(doc, sig, _policy(trust), now="2028-01-01T00:00:00Z", archival=True)
    assert info["certificate_expired_now"] and "signer's own claim" in info["note"]


def test_future_dated_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2027-01-01T00:00:00Z")
    with pytest.raises(DS.DocSignError, match="future"):
        DS.verify_document(doc, sig, _policy(trust), now="2026-12-10T00:00:00Z")


def test_changed_file_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    doc.write_text("# Report\nnumbers: 48 740 605\n", "utf-8")
    with pytest.raises(DS.DocSignError, match="does not match"):
        DS.verify_document(doc, sig, _policy(trust), now=NOW)


def test_changed_statement_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    sig["statement"]["signed_at"] = "2026-12-09T00:00:00Z"
    with pytest.raises(DS.DocSignError, match="signature is not valid"):
        DS.verify_document(doc, sig, _policy(trust), now=NOW)


def test_one_algorithm_missing_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    del sig["signatures"]["ml-dsa-65"]
    with pytest.raises(DS.DocSignError, match="ml-dsa-65"):
        DS.verify_document(doc, sig, _policy(trust), now=NOW)


def test_other_root_rejected(lab, tmp_path):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    other = tmp_path / "other"
    TrustStore(other, ALGS, {a: generate_signer(a).public_raw for a in ALGS}, 0, []).save()
    with pytest.raises(DS.DocSignError, match="certificate rejected"):
        DS.verify_document(doc, sig, _policy(other), now=NOW)


def test_signed_outside_validity_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2027-06-01T00:00:00Z")
    with pytest.raises(DS.DocSignError, match="outside certificate validity"):
        DS.verify_document(doc, sig, _policy(trust), now="2027-06-02T00:00:00Z")


def test_revoked_certificate_rejected(lab):
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    st = TrustStore.load(trust)
    st.apply_revocations([D.make_revocation(root, [D.delegation_id(cert)], reason="test")])
    st.save()
    with pytest.raises(DS.DocSignError, match="revoked"):
        DS.verify_document(doc, sig, _policy(trust), now=NOW)


def test_dataset_signature_is_not_a_document_signature(lab):
    """A signature with the manifest context is not accepted as a document signature."""
    import base64
    from typx_verify.canon import canonical_json
    root, work, trust, cert, doc = lab
    sig = DS.sign_document(doc, work, cert, at="2026-12-08T00:00:00Z")
    msg = canonical_json(sig["statement"])
    sig["signatures"] = {s.alg: base64.b64encode(s.sign(msg)).decode() for s in work}   # MANIFEST_CONTEXT
    with pytest.raises(DS.DocSignError, match="signature is not valid"):
        DS.verify_document(doc, sig, _policy(trust), now=NOW)


def test_keys_not_matching_certificate_refused(lab):
    root, work, trust, cert, doc = lab
    with pytest.raises(DS.DocSignError, match="do not match"):
        DS.sign_document(doc, [generate_signer(a) for a in ALGS], cert)