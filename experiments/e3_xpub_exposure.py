"""E3. Consequence of an xpub leak together with ONE child private key (BIP32, non-hardened).

BIP32 property (described in BIP32 itself, Security section): k_child = k_parent + IL (mod n),
where IL = HMAC-SHA512(chaincode, K_parent || index)[:32] is computable from the xpub.
Hence xpub + any non-hardened child privkey => privkey of the whole account.
Post-quantum reading: an adversary with a CRQC who solves ONE ECDLP for a public
(after spending) child key, and knows the xpub, gets every key of the account.
Checked on our own random keys through Electrum's code; 3 methods:
 (1) algebraic recovery, (2) comparison with the xprv from Electrum,
 (3) a check that the same trick does NOT work for a hardened child.
"""
import os, sys, hmac, hashlib, json
sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
OUT = os.environ.get("EXP_OUT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rerun")); os.makedirs(OUT, exist_ok=True)
from electrum.bip32 import BIP32Node, BIP32_PRIME
from electrum_ecc import CURVE_ORDER, ECPrivkey

ok_nonhard = 0; ok_hard = 0; T = 1000
for t in range(T):
    root = BIP32Node.from_rootseed(os.urandom(32), xtype="p2wpkh")
    acct = root.subkey_at_private_derivation("m/0h")          # Electrum segwit account m/0'
    xpub = acct.to_xpub()
    pubnode = BIP32Node.from_xkey(xpub)
    idx = int.from_bytes(os.urandom(2), "big")                 # receive chain m/0'/0/idx -> do 2 levels
    chain = acct.subkey_at_private_derivation([0])             # m/0'/0
    child = chain.subkey_at_private_derivation([idx])
    k_child = int.from_bytes(child.eckey.get_secret_bytes(), "big")
    # attacker side: knows xpub (m/0') and k_child only
    pub_chain = pubnode.subkey_at_public_derivation([0])
    I = hmac.digest(pub_chain.chaincode, pub_chain.eckey.get_public_key_bytes() + idx.to_bytes(4, "big"), hashlib.sha512)
    k_chain = (k_child - int.from_bytes(I[:32], "big")) % CURVE_ORDER
    I0 = hmac.digest(pubnode.chaincode, pubnode.eckey.get_public_key_bytes() + (0).to_bytes(4, "big"), hashlib.sha512)
    k_acct = (k_chain - int.from_bytes(I0[:32], "big")) % CURVE_ORDER
    if k_acct.to_bytes(32, "big") == acct.eckey.get_secret_bytes():
        ok_nonhard += 1
    # control: hardened child, same algebra with pubkey in HMAC -> must fail
    hchild = acct.subkey_at_private_derivation([idx | BIP32_PRIME])
    Ih = hmac.digest(pubnode.chaincode, pubnode.eckey.get_public_key_bytes() + (idx | BIP32_PRIME).to_bytes(4, "big"), hashlib.sha512)
    guess = (int.from_bytes(hchild.eckey.get_secret_bytes(), "big") - int.from_bytes(Ih[:32], "big")) % CURVE_ORDER
    if guess.to_bytes(32, "big") == acct.eckey.get_secret_bytes():
        ok_hard += 1
res = {"trials": T, "nonhardened_account_key_recovered": ok_nonhard, "hardened_control_recovered": ok_hard}
print(json.dumps(res)); json.dump(res, open(os.path.join(OUT, "e3_results.json"), "w"))
