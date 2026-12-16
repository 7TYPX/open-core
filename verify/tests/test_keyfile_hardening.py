"""7TYPX-KEY v1 key file: scrypt parameter bounds, modes, no writing keys without a passphrase."""
import base64
import json
import os
import stat

import pytest

from typx_verify.signing import KEYFILE_MAGIC, decrypt_private, encrypt_private, generate_signer, save_keypair

PW = b"correct horse battery staple long passphrase"


def _forge(data: bytes, **changes) -> bytes:
    m = len(KEYFILE_MAGIC)
    hl = int.from_bytes(data[m:m + 2], "big")
    h = json.loads(data[m + 2:m + 2 + hl])
    h.update(changes)
    head = json.dumps(h, sort_keys=True).encode()
    return KEYFILE_MAGIC + len(head).to_bytes(2, "big") + head + data[m + 2 + hl:]


@pytest.fixture(scope="module")
def enc():
    return encrypt_private(generate_signer("ed25519"), PW, scrypt_log2=14)


def test_roundtrip(enc):
    assert decrypt_private(enc, PW)[0] == "ed25519"


@pytest.mark.parametrize("changes", [{"r": 1}, {"r": 64}, {"p": 0}, {"p": 1000}, {"n": 3 << 14},
                                     {"n": 1 << 13}, {"n": 1 << 23}, {"n": "16384"}, {"kdf": "pbkdf2"},
                                     {"nonce": base64.b64encode(b"x" * 8).decode()},
                                     {"salt": base64.b64encode(b"s" * 8).decode()}])
def test_header_bounds(enc, changes):
    with pytest.raises(ValueError, match="unsupported|damaged"):
        decrypt_private(_forge(enc, **changes), PW)


def test_truncated_and_garbage(enc):
    m = len(KEYFILE_MAGIC)
    with pytest.raises(ValueError):
        decrypt_private(enc[:m + 5], PW)
    with pytest.raises(ValueError):
        decrypt_private(KEYFILE_MAGIC + b"\x00\x05{bad}" + b"\x00" * 32, PW)


def test_wrong_passphrase(enc):
    with pytest.raises(ValueError, match="wrong passphrase"):
        decrypt_private(enc, b"another long wrong passphrase here")


def test_overwrite_keeps_0600(tmp_path):
    s = generate_signer("ed25519")
    p = tmp_path / "ed25519.key"
    p.write_bytes(b"old")
    os.chmod(p, 0o644)
    save_keypair(s, tmp_path, PW, scrypt_log2=14)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert not (tmp_path / "ed25519.key.tmp").exists()