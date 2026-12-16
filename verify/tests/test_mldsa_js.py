"""Our independent JavaScript ML-DSA verifier (web/mldsa-verify.js) tested against:
1) pyca/cryptography: real ML-DSA-44/65/87 signatures with context, and corrupted ones (message, context, sig bit);
2) official NIST ACVP vectors (ML-DSA-sigVer-FIPS204): external "pure" mode and the internal groups.
Vectors are not stored in the repo (file licence not confirmed): fetched from NIST, file SHA-256 pinned.
Cache: env var WCHECK_ACVP_DIR. Without Node.js or network the test is skipped (it does not "pass")."""
import hashlib
import json
import os
import shutil
import subprocess
import urllib.request
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa

JS = Path(__file__).parents[1] / "web" / "mldsa-verify.js"
NODE = shutil.which("node")
ACVP_URL = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/"
            "ML-DSA-sigVer-FIPS204/internalProjection.json")
ACVP_SHA256 = "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a"
pytestmark = pytest.mark.skipif(not NODE, reason="Node.js not installed")

RUNNER = r"""
const M = require(process.argv[1]); const cases = JSON.parse(require("fs").readFileSync(0, "utf8"));
const h = x => Uint8Array.from(Buffer.from(x || "", "hex"));
const out = cases.map(c => c.kind === "mu" ? M.verifyMu(c.p, h(c.pk), h(c.mu), h(c.sig))
  : c.kind === "internal" ? M.verifyInternal(c.p, h(c.pk), h(c.m), h(c.sig))
  : M.verify(c.p, h(c.pk), h(c.m), h(c.sig), h(c.ctx)));
process.stdout.write(JSON.stringify(out));
"""


def _run(cases):
    r = subprocess.run([NODE, "-e", RUNNER, str(JS)], input=json.dumps(cases), capture_output=True, text=True,
                       timeout=600)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_against_pyca_valid_and_tampered():
    cases = []
    for name, cls in (("ml-dsa-44", mldsa.MLDSA44PrivateKey), ("ml-dsa-65", mldsa.MLDSA65PrivateKey),
                      ("ml-dsa-87", mldsa.MLDSA87PrivateKey)):
        for i in range(3):
            k = cls.generate()
            pk = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
            m, ctx = os.urandom(1 + 53 * i), os.urandom(17 * i)
            sig = k.sign(m, ctx)
            bad = bytearray(sig)
            bad[len(bad) // 3] ^= 4
            base = dict(p=name, pk=pk.hex(), m=m.hex(), ctx=ctx.hex(), sig=sig.hex())
            cases += [dict(base, ok=True), dict(base, m=(m + b"!").hex(), ok=False),
                      dict(base, ctx=(ctx + b"!").hex(), ok=False), dict(base, sig=bytes(bad).hex(), ok=False),
                      dict(base, sig=sig[:-1].hex(), ok=False)]
    got = _run(cases)
    assert got == [c["ok"] for c in cases]


def _acvp():
    cache = Path(os.environ.get("WCHECK_ACVP_DIR", Path.home() / ".cache" / "7typx-acvp"))
    f = cache / "ML-DSA-sigVer-FIPS204-internalProjection.json"
    if not f.exists():
        try:
            data = urllib.request.urlopen(ACVP_URL, timeout=60).read()
        except Exception as e:                                       # no network: skip, not pass
            pytest.skip(f"NIST ACVP vectors not reachable: {e}")
        cache.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
    data = f.read_bytes()
    assert hashlib.sha256(data).hexdigest() == ACVP_SHA256, "ACVP file changed upstream: review and re-pin"
    return json.loads(data)


def test_nist_acvp_sigver_vectors():
    d = _acvp()
    cases = []
    for g in d["testGroups"]:
        p = g["parameterSet"].lower()
        for t in g["tests"]:
            if g["signatureInterface"] == "external" and g["preHash"] == "pure":
                c = dict(kind="pure", m=t["message"], ctx=t["context"])
            elif g["signatureInterface"] == "internal" and g.get("externalMu"):
                c = dict(kind="mu", mu=t["mu"])
            elif g["signatureInterface"] == "internal":
                c = dict(kind="internal", m=t["message"])
            else:
                continue                                             # pre-hash HashML-DSA: not used
            cases.append(dict(c, p=p, pk=t["pk"], sig=t["signature"], ok=t["testPassed"]))
    got = _run(cases)
    assert len(cases) == 135 and sum(not c["ok"] for c in cases) == 108
    assert got == [c["ok"] for c in cases]
