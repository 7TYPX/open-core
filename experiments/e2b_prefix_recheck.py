"""E2b. Re-check of the prefix frequency (discrepancy in E2, method 3). 4 processes x 1.5M."""
import os, sys, json, random, math
from multiprocessing import Pool
sys.path.insert(0, os.environ.get("ELECTRUM_DIR", os.path.expanduser("~/electrum")))
OUT = os.environ.get("EXP_OUT", os.path.join(os.path.dirname(os.path.abspath(__file__)), "rerun")); os.makedirs(OUT, exist_ok=True)
def work(n):
    from electrum.mnemonic import Mnemonic, is_new_seed
    m = Mnemonic("en"); r = random.SystemRandom(); c = {"01":0,"100":0,"101":0,"102":0}
    for _ in range(n):
        s = m.mnemonic_encode(r.randrange(2**121, 2**132))
        for p in c:
            if is_new_seed(s, p): c[p] += 1
    return c
if __name__ == "__main__":
    N = 1_500_000
    with Pool(4) as pool: parts = pool.map(work, [N]*4)
    tot = {k: sum(p[k] for p in parts) for k in parts[0]}; T = 4*N
    exp = {"01": T/256, "100": T/4096, "101": T/4096, "102": T/4096}
    out = {k: {"observed": tot[k], "expected": exp[k], "z": (tot[k]-exp[k])/math.sqrt(exp[k])} for k in tot}
    out["samples"] = T
    print(json.dumps(out, indent=1)); json.dump(out, open(os.path.join(OUT, "e2b_results.json"),"w"), indent=1)
