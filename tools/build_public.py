# SPDX-License-Identifier: MIT
"""Build the public (open-core) tree from an allowlist and refuse to finish if anything private leaks into it.

Usage (repository root):  python3 tools/build_public.py OUT_DIR
Nothing is published by this script. See OPEN-CORE.md for what is open and why.
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PKG = "typx_verify"

FILES = {   # public path: source path (relative to the repository root)
    # public versions: English only (R-001 v1.3, R-002 v1.5)
    "reports/REPORT-001-electrum-key-protection.md": "REPORT-001-electrum-key-protection.v1.3.en.md",
    "reports/REPORT-002-electrum-script-interpreter.md": "REPORT-002-electrum-script-interpreter.v1.5.en.md",
    # detached signatures by the working keys (2026-12-16); a .sig.json covers the file's bytes, not its name,
    # so it stays valid next to the renamed public copy and the README's verify example works as written
    "reports/REPORT-001-electrum-key-protection.md.sig.json": "REPORT-001-electrum-key-protection.v1.3.en.md.sig.json",
    "reports/REPORT-002-electrum-script-interpreter.md.sig.json": "REPORT-002-electrum-script-interpreter.v1.5.en.md.sig.json",
    "STD-001-research-standard.md": "STD-001-research-standard.en.md",
    "OPEN-CORE.md": "OPEN-CORE.md",
    "corpus/wallet_corpus.json": "corpus/wallet_corpus.json",
    "corpus/script_corpus.json": "corpus/script_corpus.json",
    "corpus/edge_corpus.json": "corpus/edge_corpus.json",
    "verify/web/mldsa-verify.js": "wallet_check/web/mldsa-verify.js",
    "verify/tests/test_mldsa_js.py": "wallet_check/tests/test_mldsa_js.py",
    "verify/tests/test_jcs.py": "wallet_check/tests/test_jcs.py",
    "verify/tests/test_opencli.py": "wallet_check/tests/test_opencli.py",
    "verify/tests/test_docsign.py": "wallet_check/tests/test_docsign.py",
    "verify/tests/test_keyfile_hardening.py": "wallet_check/tests/test_keyfile_hardening.py",
    "verify/tests/test_tlog.py": "wallet_check/tests/test_tlog.py",
}
DIRS = {    # public dir: source dir (every tracked file inside)
    "experiments": "experiments",
    "tools/core_oracle": "tools/core_oracle",
    "verify/root-keys": "wallet_check/root-keys",
    "verify/releases": "wallet_check/releases",
    "site": "site",
}
TOOLS = ["diff_fuzz_script.py", "calibrate.py", "gen_wallet_corpus.py", "gen_script_corpus.py", "gen_edge_corpus.py", "fuzz_api_contract.py", "fuzz_internal.py",
         "run_final.sh", "run_v13.sh", "run_v14.sh", "run_cov.sh",
         "build_artifacts.sh", "build_public.py"]
# a test function that touches the closed part is dropped from the public copy
CLOSED_REF = r"\bcli\.main\(|\bmain\(\[\"(sign|verify)-file|from typx_verify\.(model|package|cli|rangeidx|check|update)\b"
VERIFY_MODULES = ["canon", "policy", "signing", "trust", "delegation", "docsign", "ceremony", "opencli", "tlog"]
SITE_EXCLUDE = {"site/build_quantum.py"}

# Anything matching here aborts the build (checked on every public file).
FORBIDDEN = [
    (re.compile(rb"/home/[a-z]|/root/|/private/tmp/|/tmp/[a-z]+-[0-9]+/|/Users/[A-Za-z]"), "local path"),
    (re.compile(rb"gen-lang-client|06f37ab75ef1"), "account or project id"),
    (re.compile(rb"privaterelay|@7typx\.local"), "private e-mail"),
    (re.compile(rb"[A-Za-z]+-Session: https?://|\.ai/code/session"), "session link"),
    (re.compile(rb"-----BEGIN [A-Z ]*PRIV" + rb"ATE KEY-----|7TYPX-KEY\x00"), "private key"),
    (re.compile(rb"autoscan|HYPOTHES|GRANT-DRAFT|TZ-v2|LETTER-DRAFT|recon-"), "internal document reference"),
    (re.compile(rb"[\xd0-\xd3][\x80-\xbf]"), "non-English text (Cyrillic)"),   # the public copy is English only
]
ALLOWED_HITS = {   # (public path, reason) — reviewed false positives
    ("OPEN-CORE.md", "internal document reference"),           # names what stays closed, by design
    ("tools/build_public.py", "local path"), ("tools/build_public.py", "account or project id"),
    ("tools/build_public.py", "private e-mail"), ("tools/build_public.py", "session link"),
    ("tools/build_public.py", "internal document reference"), ("tools/build_public.py", "private key"),
    ("tools/build_public.py", "non-English text (Cyrillic)"),
}


def tracked(path: str) -> list[str]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "--", path], capture_output=True, check=True, text=True)
    return [p for p in out.stdout.splitlines() if p]


def main() -> int:
    out = Path(sys.argv[1]).resolve()
    if out.exists() and any(out.iterdir()):
        sys.exit(f"{out} is not empty")
    plan: dict[str, Path] = {k: REPO / v for k, v in FILES.items()}
    for dst, src in DIRS.items():
        for f in tracked(src):
            if f in SITE_EXCLUDE or "__pycache__" in f:
                continue
            plan[dst + f[len(src):]] = REPO / f
    for t in TOOLS:
        plan[f"tools/{t}"] = REPO / "tools" / t
    for m in VERIFY_MODULES:
        plan[f"verify/{PKG}/{m}.py"] = REPO / "wallet_check" / "wcheck" / f"{m}.py"
    for dst, src in plan.items():
        p = out / dst
        p.parent.mkdir(parents=True, exist_ok=True)
        data = src.read_bytes()
        if dst.startswith("verify/") and dst.endswith(".py"):
            data = data.replace(b"from wcheck.", f"from {PKG}.".encode()).replace(b"from wcheck ", f"from {PKG} ".encode())
        p.write_bytes(data)
    version = re.search(r'version = "([^"]+)"', (REPO / "wallet_check" / "pyproject.toml").read_text()).group(1)
    (out / f"verify/{PKG}/__init__.py").write_text(
        f'"""7TYPX signature verifier (open part of wcheck)."""\n__version__ = "{version}"\n')
    (out / "verify/pyproject.toml").write_text(f'''[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "7typx-verify"
version = "{version}"
description = "Verify 7TYPX signatures (Ed25519 + ML-DSA-65) on published reports and data"
license = {{text = "MIT"}}
requires-python = ">=3.11"
dependencies = ["cryptography>=47"]

[project.scripts]
7typx-verify = "{PKG}.opencli:main"

[tool.setuptools]
packages = ["{PKG}"]
''')
    # Tests of the internal (closed) CLI are dropped; the open CLI is covered by test_opencli.
    for td in (out / "verify/tests").glob("test_*.py"):
        src = re.sub(r"\nfrom typx_verify(\.cli import main| import cli)\n", "\n", td.read_text())
        parts = re.split(r"(?=\n\n\ndef )", src)
        keep = [x for x in parts if not (x.startswith("\n\n\ndef ") and re.search(CLOSED_REF, x))]
        td.write_text("".join(keep))
        if re.search(CLOSED_REF, td.read_text()):
            sys.exit(f"{td.name} still depends on the closed part")
    shutil.copy(REPO / "tools" / "public-README.md", out / "README.md")
    shutil.copy(REPO / "tools" / "public-LICENSE", out / "LICENSE")       # MIT, where GitHub looks for it
    shutil.copy(REPO / "tools" / "public-SECURITY.md", out / "SECURITY.md")
    shutil.copy(REPO / "tools" / "public-NOTICE", out / "NOTICE")         # what each licence asks for; the name
    shutil.copy(REPO / "tools" / "public-CITATION.cff", out / "CITATION.cff")
    (out / "LICENSES").mkdir(exist_ok=True)                               # full texts of both licences
    for lic in sorted((REPO / "tools" / "public-LICENSES").iterdir()):
        shutil.copy(lic, out / "LICENSES" / lic.name)

    problems = []
    for p in sorted(out.rglob("*")):
        if p.is_file():
            rel = p.relative_to(out).as_posix()
            data = p.read_bytes()
            try:
                data.decode("utf-8")
                text = True
            except UnicodeDecodeError:
                text = False                                        # fonts, binary keys: byte patterns, not words
            for rx, what in FORBIDDEN:
                if what.startswith("non-English") and not text:
                    continue
                if rx.search(data) and (rel, what) not in ALLOWED_HITS:
                    problems.append(f"{rel}: {what}")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        sys.exit(f"public tree NOT clean ({len(problems)} problems); fix the sources, do not publish")
    n = sum(1 for p in out.rglob("*") if p.is_file())
    print(f"public tree: {out} ({n} files), leak scan clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
