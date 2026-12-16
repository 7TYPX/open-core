"""M1: dataset package signatures. Crypto agility: algorithm registry, hybrid (classical + post-quantum) signature.

No home-made cryptography: Ed25519 and ML-DSA-65 (FIPS 204) come from pyca/cryptography.
ML-DSA signs with a context (FIPS 204 ctx) for domain separation: a manifest signature cannot be
reused as a signature over another 7TYPX data type.
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MANIFEST_CONTEXT = b"7typx-wallet-check/manifest/v1"
ROTATION_CONTEXT = b"7typx-wallet-check/key-rotation/v1"     # M13: rotation sig ≠ dataset sig
PQ_ALGORITHMS = frozenset({"ml-dsa-65", "ml-dsa-87"})


@dataclass(frozen=True)
class Algorithm:
    name: str
    generate: Callable[[], object]
    load_public: Callable[[bytes], object]
    sign: Callable[[object, bytes, bytes], bytes]            # (key, message, context)
    verify: Callable[[object, bytes, bytes, bytes], None]    # raises InvalidSignature


def _ed_sign(k, m, ctx):
    return k.sign(ctx + b"\x00" + m)   # Ed25519 has no ctx: domain prefix in message


def _ed_verify(p, s, m, ctx):
    p.verify(s, ctx + b"\x00" + m)


def _ml(cls_priv, cls_pub, name):
    return Algorithm(name, cls_priv.generate, cls_pub.from_public_bytes,
                     lambda k, m, ctx: k.sign(m, ctx), lambda p, s, m, ctx: p.verify(s, m, ctx))


ALGORITHMS: dict[str, Algorithm] = {
    "ed25519": Algorithm(
        "ed25519", ed25519.Ed25519PrivateKey.generate, ed25519.Ed25519PublicKey.from_public_bytes,
        _ed_sign, _ed_verify),
    "ml-dsa-65": _ml(mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, "ml-dsa-65"),
    "ml-dsa-87": _ml(mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, "ml-dsa-87"),   # reserve: level 5
}


def public_raw(key) -> bytes:
    return key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)


def key_id(alg: str, pub_raw: bytes) -> str:
    """Public key fingerprint: SHA-256(alg || 0x00 || raw public key)."""
    return hashlib.sha256(alg.encode() + b"\x00" + pub_raw).hexdigest()


@dataclass
class Signer:
    alg: str
    private_key: object

    @property
    def public_raw(self) -> bytes:
        return public_raw(self.private_key.public_key())

    @property
    def key_id(self) -> str:
        return key_id(self.alg, self.public_raw)

    def sign(self, message: bytes, context: bytes = MANIFEST_CONTEXT) -> bytes:
        return ALGORITHMS[self.alg].sign(self.private_key, message, context)


class SignerSet(list):
    """Dataset signing key set; delegation is the working-key certificate from the root keys (None: root signs)."""
    delegation: dict | None = None
    revocations: tuple = ()                             # revocations: shipped in every package


def generate_signer(alg: str) -> Signer:
    return Signer(alg, ALGORITHMS[alg].generate())


def _passphrase(p: bytes | None) -> bytes | None:
    if p is None:
        env = os.environ.get("WCHECK_KEY_PASSPHRASE")
        p = env.encode() if env else None
    return p


# Encrypted 7TYPX key file (v1). Standard PKCS#8 from pyca/cryptography stretches the passphrase with PBKDF2
# for only 2048 rounds. For root keys with copies on USB sticks and an external disk, guessing the
# passphrase from a stolen file would be too cheap. Here: scrypt (default N=2^20, r=8, p=1, ~1 GiB of
# memory per guess) → AES-256-GCM over the plain PKCS#8 DER; the header with parameters is associated
# data (AAD), so changing it breaks decryption. No home-made crypto: scrypt and AES-GCM from pyca.
KEYFILE_MAGIC = b"7TYPX-KEY\x00v1\x00"
SCRYPT_LOG2 = 20


def _kek(pw: bytes, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(pw)


def encrypt_private(signer: "Signer", pw: bytes, scrypt_log2: int = SCRYPT_LOG2) -> bytes:
    der = signer.private_key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    salt, nonce = os.urandom(16), os.urandom(12)
    head = json.dumps({"alg": signer.alg, "kdf": "scrypt", "n": 1 << scrypt_log2, "r": 8, "p": 1,
                       "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode(),
                       "aead": "aes-256-gcm"}, sort_keys=True).encode()
    aad = KEYFILE_MAGIC + len(head).to_bytes(2, "big") + head
    return aad + AESGCM(_kek(pw, salt, 1 << scrypt_log2, 8, 1)).encrypt(nonce, der, aad)


def decrypt_private(data: bytes, pw: bytes) -> tuple[str, object]:
    m = len(KEYFILE_MAGIC)
    if len(data) < m + 2 or not data.startswith(KEYFILE_MAGIC):
        raise ValueError("key file: not a 7TYPX-KEY v1 file")
    hl = int.from_bytes(data[m:m + 2], "big")
    if m + 2 + hl + 16 > len(data):                     # header + at least a GCM tag
        raise ValueError("key file: truncated")
    aad = data[:m + 2 + hl]
    try:
        h = json.loads(aad[m + 2:])
        n, r, p = h["n"], h["r"], h["p"]
        ok = (h.get("kdf") == "scrypt" and h.get("aead") == "aes-256-gcm"
              and all(type(v) is int for v in (n, r, p))
              and 1 << 14 <= n <= 1 << 22 and n & (n - 1) == 0 and 8 <= r <= 16 and 1 <= p <= 4
              and len(base64.b64decode(h["salt"], validate=True)) >= 16
              and len(base64.b64decode(h["nonce"], validate=True)) == 12)
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError("key file: damaged header") from e
    if not ok:
        raise ValueError("key file: unsupported parameters")
    try:
        der = AESGCM(_kek(pw, base64.b64decode(h["salt"]), h["n"], h["r"], h["p"])).decrypt(
            base64.b64decode(h["nonce"]), data[len(aad):], aad)
    except Exception as e:                              # InvalidTag: wrong passphrase or damaged file
        raise ValueError("key file: wrong passphrase or damaged file") from e
    return h["alg"], ser.load_der_private_key(der, None)


def is_encrypted_v1(path: Path) -> bool:
    with open(path, "rb") as f:
        return f.read(len(KEYFILE_MAGIC)) == KEYFILE_MAGIC


def save_keypair(signer: Signer, directory: Path, passphrase: bytes | None = None,
                 scrypt_log2: int = SCRYPT_LOG2) -> tuple[Path, Path]:
    """Private key, mode 0600: with a passphrase (argument or WCHECK_KEY_PASSPHRASE) a 7TYPX-KEY v1 file
    (scrypt + AES-256-GCM), without one PKCS#8 DER. Public key raw. The key dir is not committed (.gitignore)."""
    directory.mkdir(parents=True, exist_ok=True)
    priv = directory / f"{signer.alg}.key"
    pub = directory / f"{signer.alg}.pub"
    pw = _passphrase(passphrase)
    if pw:
        data = encrypt_private(signer, pw, scrypt_log2)
    else:
        data = signer.private_key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    tmp = priv.with_name(priv.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        os.fchmod(f.fileno(), 0o600)                    # also if tmp already existed with other modes
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, priv)
    pub.write_bytes(signer.public_raw)
    return priv, pub


_WARNED: set = set()
_ASKED: dict[str, bytes] = {}                           # passphrase typed at the keyboard, once per dir


def load_signer(alg: str, path: Path, passphrase: bytes | None = None) -> Signer:
    """Reads both legacy PKCS#8 (including encrypted) and 7TYPX-KEY v1 files. For v1 with no passphrase in the
    argument or WCHECK_KEY_PASSPHRASE, it is asked at the keyboard (no echo) when running in a terminal."""
    data = path.read_bytes()
    if not data.startswith(KEYFILE_MAGIC):
        if os.environ.get("WCHECK_QUIET_PLAINTEXT_KEYS") != "1" and path not in _WARNED:
            _WARNED.add(path)
            print(f"warning: {path} is not a 7TYPX-KEY v1 file (no scrypt protection)", file=sys.stderr)
        return Signer(alg, ser.load_der_private_key(data, _passphrase(passphrase)))
    pw = _passphrase(passphrase)
    if pw is None:
        d = str(path.parent.resolve())
        if d not in _ASKED:
            if not sys.stdin.isatty():
                raise ValueError(f"{path}: the key is encrypted; run in a terminal to type the passphrase")
            _ASKED[d] = getpass.getpass(f"Passphrase for the keys in {path.parent}: ").encode()
        pw = _ASKED[d]
    got, key = decrypt_private(data, pw)
    if got != alg:
        raise ValueError(f"{path}: holds a {got} key, expected {alg}")
    return Signer(alg, key)


def verify(alg: str, pub_raw: bytes, signature: bytes, message: bytes, context: bytes = MANIFEST_CONTEXT) -> bool:
    a = ALGORITHMS.get(alg)
    if a is None:
        return False
    try:
        a.verify(a.load_public(pub_raw), signature, message, context)
        return True
    except (InvalidSignature, ValueError):
        return False
