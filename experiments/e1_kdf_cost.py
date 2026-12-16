"""E1. Cost of guessing Electrum wallet passwords (defensive estimate).

Using Electrum's own code, we measure the cost of ONE password check for
the two layers of protection:
  A) key encryption in the keystore: key = sha256d(password), AES-256-CBC (crypto.py:_hash_password)
  B) wallet file encryption: k = PBKDF2-HMAC-SHA512(password, salt=b'', 1024) -> EC privkey,
     ECIES(ECDH + SHA512 + AES-128-CBC + HMAC-SHA256) (storage.py:get_eckey_from_password)
Three independent methods: (1) timing through Electrum's code, (2) timing an equivalent
in plain hashlib, (3) an analytical count of compression-function calls.
Everything runs on test data we created ourselves.
"""
import hashlib, json, os, sys, time, math
sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
OUT = os.environ.get("EXP_OUT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rerun")); os.makedirs(OUT, exist_ok=True)
from electrum import crypto
from electrum.storage import WalletStorage
from electrum_ecc import ECPrivkey

def bench(fn, n):
    t = time.perf_counter()
    for i in range(n):
        fn(i)
    return (time.perf_counter() - t) / n

res = {}
# --- A: keystore layer -------------------------------------------------------
secret_xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
enc = crypto.pw_encode(secret_xprv, "correct horse", version=1)
def try_ks(i):
    try:
        crypto.pw_decode(enc, f"guess{i}", version=1)
    except crypto.InvalidPassword:
        pass
t_ks = bench(try_ks, 20000)
t_sha256d = bench(lambda i: hashlib.sha256(hashlib.sha256(b"guess%d" % i).digest()).digest(), 200000)
res["A_keystore_sec_per_guess_electrum"] = t_ks
res["A_keystore_sec_per_guess_pure_sha256d"] = t_sha256d

# False-positive rate of the wrong-password oracle (padding + utf8 check)
N_FP = 200000
fp_pad = 0; fp_full = 0
key_ok = crypto._hash_password("correct horse", version=1)
raw = __import__("base64").b64decode(enc)
for i in range(N_FP):
    k = crypto._hash_password(f"w{i}", version=1)
    try:
        d = crypto.DecodeAES_bytes(k, raw)
        fp_pad += 1
        d.decode("utf8"); fp_full += 1
    except Exception:
        pass
res["A_wrong_pw_padding_valid_rate"] = fp_pad / N_FP
res["A_wrong_pw_full_accept_count"] = fp_full

# --- B: storage layer ---------------------------------------------------------
import tempfile
path = os.path.join(tempfile.mkdtemp(), "e1_wallet")
if os.path.exists(path): os.remove(path)
st = WalletStorage(path)
st.set_password("correct horse", enc_version=1)  # StorageEncryptionVersion.USER_PASSWORD
st.write(json.dumps({"x": "y" * 2000}))
st2 = WalletStorage(path)
assert st2.is_encrypted()
def try_st(i):
    try:
        st2.check_password(f"guess{i}")
    except Exception:
        pass
t_st = bench(try_st, 300)
t_pbkdf = bench(lambda i: hashlib.pbkdf2_hmac('sha512', b"guess%d" % i, b'', 1024), 2000)
pk = ECPrivkey(os.urandom(32)); pub = ECPrivkey(os.urandom(32)).get_public_key_bytes()
from electrum_ecc import ECPubkey
P = ECPubkey(pub)
t_ecdh = bench(lambda i: (P * pk.secret_scalar).get_public_key_bytes(), 3000)
res["B_storage_sec_per_guess_electrum"] = t_st
res["B_pbkdf2_1024_sha512_sec"] = t_pbkdf
res["B_ecdh_sec"] = t_ecdh
res["B_pbkdf2_fraction_of_pure_cost"] = t_pbkdf / (t_pbkdf + t_ecdh)

# --- Analytic: SHA-512/256 compression calls per guess ---------------------------
# PBKDF2-HMAC-SHA512, 1 output block, c=1024: 2 compressions for ipad/opad keys (cached),
# then 2 per iteration -> ~2048 + small const.  sha256d on short pw: 2 compressions.
res["analytic_compressions_storage"] = 2 * 1024 + 2
res["analytic_compressions_keystore"] = 2
res["analytic_ratio"] = res["analytic_compressions_storage"] / res["analytic_compressions_keystore"]
res["measured_ratio_pure"] = t_pbkdf / t_sha256d
# Reference point: OWASP Password Storage Cheat Sheet recommends >=210,000 iterations for PBKDF2-HMAC-SHA512.
res["owasp_pbkdf2_sha512_iterations"] = 210000
res["electrum_vs_owasp_factor"] = 210000 / 1024

# Exhaustive-search time on ONE CPU core of this container for passwords of given entropy
for bits in (30, 40, 50, 60):
    res[f"core_years_keystore_{bits}bit"] = (2 ** bits) * t_ks / 3.156e7
    res[f"core_years_storage_{bits}bit"] = (2 ** bits) * t_st / 3.156e7
print(json.dumps(res, indent=1))
json.dump(res, open(os.path.join(OUT, "e1_results.json"), "w"), indent=1)
