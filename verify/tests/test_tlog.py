"""Public release log of the database: append-only, signed checkpoints, rewrite/fork/back-dating detected."""
import json

import pytest

from typx_verify import delegation as D
from typx_verify import tlog as TL
from typx_verify.canon import utc_now
from typx_verify.opencli import main
from typx_verify.signing import generate_signer
from typx_verify.trust import TrustStore

ALGS = ["ed25519", "ml-dsa-65"]


@pytest.fixture()
def lab(tmp_path):
    root = [generate_signer(a) for a in ALGS]
    work = [generate_signer(a) for a in ALGS]
    trust = tmp_path / "trust"
    TrustStore(trust, ALGS, {s.alg: s.public_raw for s in root}, 0, []).save()
    cert = D.make_delegation(root, work, serial=1, days=90, at=utc_now())
    return root, work, cert, trust, tmp_path


def _manifest(d, version, n):
    p = d / f"manifest-{version}.json"
    p.write_text(json.dumps({"db_version": version, "record_count": n, "created_at": utc_now()}))
    return p


def _release(log, d, versions):
    for i, v in enumerate(versions):
        TL.append(log, _manifest(d, v, 100 + i), at=f"2026-12-0{1 + i}T00:00:00Z")


def test_valid_log_and_cli(lab, capsys):
    _, work, cert, trust, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["2026.12.1", "2026.12.2", "2026.12.3"])
    cp = d / "checkpoint.json"
    TL.write_checkpoint(log, cp, work, cert)
    old = d / "old.json"
    old.write_text(json.dumps(TL.make_checkpoint(TL.read_log(log)[:2])))
    assert main(["log", str(log), "--checkpoint", str(cp), "--trust", str(trust), "--previous", str(old),
                 "--manifest", str(d / "manifest-2026.12.2.json")]) == 0
    out = capsys.readouterr().out
    assert "3 releases" in out and "release #1" in out and "no history rewritten" in out


def test_rewritten_entry_detected(lab):
    _, work, cert, trust, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a", "b", "c"])
    cp = d / "checkpoint.json"
    TL.write_checkpoint(log, cp, work, cert)
    lines = log.read_text().splitlines()
    e = json.loads(lines[1])
    e["manifest_sha256"] = "f" * 64              # the lab quietly swaps release "b"
    lines[1] = json.dumps(e)
    log.write_text("\n".join(lines) + "\n")
    with pytest.raises(TL.LogError, match="broken chain"):
        TL.verify_log(TL.read_log(log))


def test_rewrite_with_recomputed_chain_breaks_signed_checkpoint(lab):
    """Even a fully re-chained rewrite fails: the signed checkpoint pins the old head."""
    _, work, cert, trust, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a", "b"])
    cp = d / "checkpoint.json"
    TL.write_checkpoint(log, cp, work, cert)
    sig = json.loads((d / "checkpoint.json.sig.json").read_text())
    forged = d / "forged.jsonl"
    _release(forged, d, ["a", "b-replaced"])
    with pytest.raises(TL.LogError, match="history was rewritten"):
        TL.verify_checkpoint(TL.read_log(forged), cp, sig, TrustStore.load(trust).policy())


def test_fork_against_kept_checkpoint(lab):
    _, _, _, _, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a", "b"])
    kept = TL.make_checkpoint(TL.read_log(log))
    other = d / "other.jsonl"
    _release(other, d, ["a", "x", "y"])          # a different history shown to another client
    with pytest.raises(TL.LogError, match="forked"):
        TL.consistent(kept, TL.read_log(other))
    TL.append(log, _manifest(d, "c", 1), at="2026-12-09T00:00:00Z")
    TL.consistent(kept, TL.read_log(log))       # an honest append is fine


def test_unlisted_snapshot_and_duplicates(lab):
    _, _, _, _, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a"])
    with pytest.raises(TL.LogError, match="not in the public log"):
        TL.included(_manifest(d, "secret", 1).read_bytes(), TL.read_log(log))
    with pytest.raises(TL.LogError, match="twice"):
        TL.append(log, _manifest(d, "a", 5))


def test_backdated_entry_refused(lab):
    _, _, _, _, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a", "b"])
    with pytest.raises(TL.LogError, match="backwards"):
        TL.append(log, _manifest(d, "c", 1), at="2026-11-01T00:00:00Z")


def test_checkpoint_from_other_root_refused(lab, tmp_path):
    _, work, cert, _, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a"])
    cp = d / "checkpoint.json"
    TL.write_checkpoint(log, cp, work, cert)
    other = tmp_path / "other-root"
    TrustStore(other, ALGS, {a: generate_signer(a).public_raw for a in ALGS}, 0, []).save()
    assert main(["log", str(log), "--checkpoint", str(cp), "--trust", str(other)]) == 1


def test_snapshot_after_checkpoint_is_not_vouched(lab, capsys):
    _, work, cert, trust, d = lab
    log = d / "releases.jsonl"
    _release(log, d, ["a"])
    cp = d / "checkpoint.json"
    TL.write_checkpoint(log, cp, work, cert)
    TL.append(log, _manifest(d, "late", 1), at="2026-12-08T00:00:00Z")
    assert main(["log", str(log), "--checkpoint", str(cp), "--trust", str(trust),
                 "--manifest", str(d / "manifest-late.json")]) == 1
    assert "not yet under a signed checkpoint" in capsys.readouterr().err


def test_lab_commands(lab, capsys):
    from typx_verify.signing import save_keypair
    _, work, cert, trust, d = lab
    wk = d / "wk"
    for s in work:
        save_keypair(s, wk)
    (wk / "delegation.json").write_text(json.dumps(cert))
    log = d / "pub" / "releases.jsonl"
    log.parent.mkdir()
    assert main(["log-append", str(_manifest(d, "2026.12.7", 42)), "--log", str(log)]) == 0
    assert main(["log-checkpoint", "--log", str(log), "--work-keys", str(wk)]) == 0
    assert main(["log", str(log), "--checkpoint", str(log.with_name("checkpoint.json")), "--trust", str(trust),
                 "--manifest", str(d / "manifest-2026.12.7.json")]) == 0
