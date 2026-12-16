"""E2. Effective entropy of an Electrum seed phrase (segwit, 12 words).

make_seed(): takes uniform entropy in [2^121, 2^132), then steps forward (nonce += 1)
to the first number whose phrase has HMAC-SHA512("Seed version", phrase) with hex prefix '100',
rejecting phrases that are valid as BIP39 or as an old-style seed.
Question: how many bits of entropy does the result have?
Method 1: analysis (share of valid phrases + bias of choosing "the next one after a uniform point").
Method 2: exact entropy of the selection distribution on a scaled-down model with the real HMAC.
Method 3: empirical, on Electrum's real code (prefix frequencies, number of nonce steps in make_seed).
"""
import hashlib, hmac, json, math, os, random, sys, statistics
sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
OUT = os.environ.get("EXP_OUT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rerun")); os.makedirs(OUT, exist_ok=True)
from electrum.mnemonic import Mnemonic, is_new_seed, is_old_seed
from electrum.keystore import bip39_is_checksum_valid
from electrum import version

res = {}
GAMMA = 0.5772156649015329
# ---------------- Method 1: analytic ----------------
p_prefix = 2 ** -12                      # '100' = 3 hex digits
p_not_bip39 = 1 - 1 / 16                 # 12 words -> 4 checksum bits
p_valid = p_prefix * p_not_bip39         # old-seed rejection negligible for 12 words (needs 12/24 words of old list)
log2_space = math.log2(2 ** 132 - 2 ** 121)
log2_N = log2_space + math.log2(p_valid)
bias_loss = (1 - GAMMA) / math.log(2)   # size-biased exponential gaps
res["m1_log2_valid_seeds"] = log2_N
res["m1_selection_bias_loss_bits"] = bias_loss
res["m1_effective_entropy_bits"] = log2_N - bias_loss

# ---------------- Method 2: exact entropy on reduced model ----------------
# Space: integers [0, 2^22), "valid" iff HMAC-SHA512 prefix '100' over its decimal string
# (same filter family, scaled). Start uniform; output = first valid > start (cyclic).
L = 2 ** 22
valid = [i for i in range(L) if hmac.digest(b"Seed version", str(i).encode(), hashlib.sha512).hex().startswith("100")]
gaps = [(valid[(k + 1) % len(valid)] - valid[k]) % L or L for k in range(len(valid))]
# probability of selecting valid[k+1] = gap preceding it / L
H = -sum((g / L) * math.log2(g / L) for g in gaps)
res["m2_reduced_space_bits"] = 22
res["m2_num_valid"] = len(valid)
res["m2_log2_num_valid"] = math.log2(len(valid))
res["m2_exact_selection_entropy"] = H
res["m2_measured_loss_bits"] = math.log2(len(valid)) - H

# ---------------- Method 3: empirical on Electrum code ----------------
m = Mnemonic("en")
N = 300000
cnt = {"01": 0, "100": 0, "101": 0, "102": 0}; bip39_ok = 0
rnd = random.SystemRandom()
for _ in range(N):
    s = m.mnemonic_encode(rnd.randrange(2 ** 121, 2 ** 132))
    for pre in cnt:
        if is_new_seed(s, pre): cnt[pre] += 1
    if bip39_is_checksum_valid(s, wordlist=m.wordlist) == (True, True): bip39_ok += 1
res["m3_samples"] = N
res["m3_prefix_freq"] = {k: v / N for k, v in cnt.items()}
res["m3_prefix_expected"] = {"01": 1 / 256, "100": 1 / 4096, "101": 1 / 4096, "102": 1 / 4096}
res["m3_bip39_valid_freq"] = bip39_ok / N

# Real make_seed: count steps by re-implementing the loop counter around Electrum's own predicates
steps = []
for _ in range(60):
    e = rnd.randrange(2 ** 121, 2 ** 132); n = 0
    while True:
        n += 1; s = m.mnemonic_encode(e + n)
        if is_old_seed(s) or bip39_is_checksum_valid(s, wordlist=m.wordlist) == (True, True):
            continue
        if is_new_seed(s, version.SEED_PREFIX_SW): break
    steps.append(n)
res["m3_mean_nonce_steps"] = statistics.mean(steps)
res["m3_expected_nonce_steps"] = 1 / p_valid
seeds = [m.make_seed(seed_type="segwit") for _ in range(20)]
res["m3_make_seed_word_counts"] = sorted(set(len(s.split()) for s in seeds))
print(json.dumps(res, indent=1))
json.dump(res, open(os.path.join(OUT, "e2_results.json"), "w"), indent=1)
