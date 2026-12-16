"""The lab's root key ceremony: `wcheck trust init-root`.

What it does (and nothing else):
  1. asks for the passphrase at the keyboard twice, no echo; never taken from arguments or env vars,
     never printed or written to disk; a weak passphrase is rejected;
  2. creates the root keys (default Ed25519 + ML-DSA-65) and writes them to --out: private as
     7TYPX-KEY v1 (scrypt N=2^20 + AES-256-GCM, mode 0600), public as raw, trust.json with fingerprint;
  3. writes copies to each --copy and checks EVERY copy: files equal the original byte for byte, private
     keys decrypt with this passphrase, sign a test message, the signature matches the public key;
  4. writes ceremony.txt (no secrets): time, versions, fingerprint, key ids, file SHA-256, list of copies.
Any mismatch is an error, not a "success".
"""
from __future__ import annotations

import getpass
import hashlib
import os
import platform
import re
import shutil
import sys
from pathlib import Path

from . import trust as TR
from .canon import utc_now
from .signing import ALGORITHMS, ROTATION_CONTEXT, generate_signer, load_signer, save_keypair

MIN_CHARS, MIN_WORDS = 24, 6


ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"         # 31 chars, no lookalikes (l/1,o/0,i)


def suggest_passphrase(groups: int = 6, size: int = 4) -> str:
    """Random passphrase to write on paper: 6 groups of 4 chars ≈ 119 bits (secrets is the OS RNG)."""
    import secrets
    return "-".join("".join(secrets.choice(ALPHABET) for _ in range(size)) for _ in range(groups))


def passphrase_problem(pw: str) -> str | None:
    words = [w for w in re.split(r"[\s\-_.]+", pw) if w]
    if len(words) >= MIN_WORDS and len(pw) >= 20:
        return None
    if len(pw) >= MIN_CHARS and len(set(pw)) >= 12:
        return None
    return (f"too weak: use at least {MIN_WORDS} random words (e.g. dice words) or {MIN_CHARS}+ random characters")


def ask_new_passphrase(what: str = "root keys", forbid: set[bytes] = frozenset()) -> bytes:
    """New passphrase: keyboard only, typed twice; weak or already used (forbid) ones are rejected."""
    if not sys.stdin.isatty():
        raise ValueError(f"run in a terminal: the passphrase for the {what} is typed at the keyboard only")
    for _ in range(3):
        pw = getpass.getpass(f"New passphrase for the {what} (not shown): ")
        why = passphrase_problem(pw)
        if not why and pw.encode() in forbid:
            why = "use a different passphrase from the one you just typed for the other keys"
        if why:
            print(why, file=sys.stderr)
            continue
        if getpass.getpass("Type it again: ") != pw:
            print("the two entries differ, start again", file=sys.stderr)
            continue
        return pw.encode()
    raise ValueError("no passphrase set")


def _ask() -> bytes:
    return ask_new_passphrase("root keys")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _check_dir(d: Path, algs: list[str], pw: bytes, pubs: dict[str, bytes]) -> None:
    msg = b"7typx root key ceremony self-test"
    for alg in algs:
        s = load_signer(alg, d / f"{alg}.key", pw)
        if s.public_raw != pubs[alg] or (d / f"{alg}.pub").read_bytes() != pubs[alg]:
            raise ValueError(f"{d}: {alg} public key does not match")
        sig = s.sign(msg, ROTATION_CONTEXT)
        ALGORITHMS[alg].verify(ALGORITHMS[alg].load_public(pubs[alg]), sig, msg, ROTATION_CONTEXT)
    if TR.fingerprint(TR.TrustStore.load(d).pubs) != TR.fingerprint(pubs):
        raise ValueError(f"{d}: trust.json fingerprint does not match")


def init_root(out: Path, copies: list[Path], algs: list[str], passphrase: bytes | None = None,
              scrypt_log2: int | None = None) -> int:
    for d in [out, *copies]:
        if d.exists() and any(d.iterdir()):
            raise ValueError(f"{d} is not empty: refusing to overwrite keys")
    if len({str(d.resolve()) for d in [out, *copies]}) != 1 + len(copies):
        raise ValueError("--out and --copy must be different directories")
    for alg in algs:
        if alg not in ALGORITHMS:
            raise ValueError(f"unknown algorithm {alg}")
    for d in [out, *copies]:                           # before creating keys: every target is writable
        try:                                           # (e.g. an NTFS disk on a Mac is read-only)
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".write-test"
            probe.write_bytes(b"x")
            probe.unlink()
        except OSError as e:
            raise ValueError(f"cannot write to {d}: {e}") from e
    pw = passphrase if passphrase is not None else _ask()
    kw = {} if scrypt_log2 is None else {"scrypt_log2": scrypt_log2}
    print("creating keys (the passphrase is stretched with scrypt: a few seconds per key)…")
    signers = [generate_signer(a) for a in algs]
    for s in signers:
        save_keypair(s, out, pw, **kw)
    pubs = {s.alg: s.public_raw for s in signers}
    TR.TrustStore(out, sorted(algs), pubs, 0, []).save()
    _check_dir(out, algs, pw, pubs)
    files = sorted(p.name for p in out.iterdir())
    for c in copies:
        c.mkdir(parents=True, exist_ok=True)
        for n in files:
            shutil.copyfile(out / n, c / n)
            try:
                os.chmod(c / n, 0o600 if n.endswith(".key") else 0o644)
            except OSError:
                pass                                    # ExFAT/FAT: no modes; key is encrypted
        if hasattr(os, "sync"):
            os.sync()                                   # to the USB stick, not just cache
        if any(_sha(out / n) != _sha(c / n) for n in files):
            raise ValueError(f"{c}: copy differs from the original")
        _check_dir(c, algs, pw, pubs)
        print(f"copy verified: {c}")
    from . import __version__
    import cryptography
    fp = TR.fingerprint(pubs)
    log = [
        "7TYPX root key ceremony",
        f"time (UTC): {utc_now()}",
        f"tool: wcheck {__version__}, pyca/cryptography {cryptography.__version__}, Python {platform.python_version()}",
        f"system: {platform.system()} {platform.release()} {platform.machine()}",
        "private keys: 7TYPX-KEY v1 (scrypt N=2^%d r=8 p=1, AES-256-GCM)" % (scrypt_log2 or 20),
        f"fingerprint: {fp}",
        *[f"key id {a}: {TR.key_id(a, pubs[a])}" for a in sorted(algs)],
        *[f"sha256 {n}: {_sha(out / n)}" for n in files],
        f"copies (each read back, decrypted and test-signed): {', '.join(str(c) for c in copies) or 'none'}",
        "The passphrase was typed at the keyboard; it was not printed or written anywhere by this program.",
    ]
    for d in [out, *copies]:
        (d / "ceremony.txt").write_text("\n".join(log) + "\n", "utf-8")
    print("\n".join(log[4:6 + len(algs)]))
    print(f"\nRoot keys ready in {out} and {len(copies)} verified cop{'y' if len(copies) == 1 else 'ies'}.")
    return 0
