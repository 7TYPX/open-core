"""Builds the address risk check data for the public site into OUT/risk/ (not committed: it is regenerated from the
signed database snapshot):

  risk/range/00.json … ff.json   256 partial-lookup buckets with Merkle proofs (wcheck.rangeidx)
  risk/range/range.json          the Merkle root, UNSIGNED until the lab Mac runs scripts/sign-range.sh
  risk/risk.json                 database facts, the "not found" texts, the release-log summary
  risk/releases/                 the public release log, its signed checkpoint and this snapshot's manifest

Results are computed by wcheck itself (web/build_beta.collect), so the site cannot disagree with the program.
The page trusts only the lab root keys in site/keys/ (embedded into index.html at build time by build_headers.py's
companion step below); the working-key certificate travels inside range.json.

  python3 build_risk.py --db DB --db-trust DB_KEYS --out STAGING
"""
import argparse, json, shutil, sys
from pathlib import Path

here = Path(__file__).parent
WC = here.parent / "wallet_check"
sys.path[:0] = [str(WC), str(WC / "web")]
from build_beta import collect, unpack_all, publish_release  # noqa: E402
from wcheck import rangeidx as RX  # noqa: E402
from wcheck.trust import TrustStore  # noqa: E402

ROOT = WC / "root-keys" / "2026-12-07"
LOG = WC / "releases" / "releases.jsonl"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--db-trust", type=Path, required=True, help="keys that signed the database package")
    ap.add_argument("--out", type=Path, required=True, help="staging copy of the site; risk/ is written inside")
    a = ap.parse_args(argv)
    ts, ds, S, data, notfound, meta = collect(a.db, a.db_trust)
    full, nf = unpack_all(S, data, notfound)
    out = a.out / "risk"
    if out.exists():
        shutil.rmtree(out)
    st = RX.build(full, out / "range", None, {"db_version": meta["db_version"], "created_at": meta["created_at"]})
    root = TrustStore.load(ROOT)
    rel = publish_release(a.db, LOG, out / "releases", root.policy())
    info = {"db_version": meta["db_version"], "created_at": meta["created_at"], "records": meta["records"],
            "addresses": meta["addresses"], "sources": meta["sources"], "notfound": nf,
            "release": rel, "range": {"base": "risk/range/", "entries": st["entries"], "prefix_hex": st["prefix_hex"]}}
    (out / "risk.json").write_text(json.dumps(info, ensure_ascii=False, separators=(",", ":")), "utf-8")
    print(json.dumps({"addresses": st["entries"], "root": st["root"], "release": rel["seq"],
                      "files": sum(1 for _ in out.rglob("*") if _.is_file())}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
