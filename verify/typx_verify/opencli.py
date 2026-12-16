# SPDX-License-Identifier: MIT
"""7typx-verify: check (and, for the lab, make) 7TYPX signatures on published files.

  7typx-verify fingerprint ROOT_DIR                    show the root key fingerprint to compare with 7typx.com/#keys
  7typx-verify file FILE --trust ROOT_DIR [--sig S] [--revocations R] [--archival]
  7typx-verify log LOG --checkpoint CP --trust ROOT_DIR [--previous OLD_CP] [--manifest MANIFEST]
                                                       database release log: signed, append-only, snapshot included
  7typx-verify sign FILE... --work-keys DIR            (lab only; the passphrase is typed at the keyboard)
  7typx-verify log-append MANIFEST --log LOG           (lab only) record a database release
  7typx-verify log-checkpoint --log LOG --work-keys DIR (lab only) sign checkpoint.json next to LOG
  7typx-verify range DIR --trust ROOT_DIR              partial-lookup index: root signed, buckets match it
  7typx-verify range-sign DIR --work-keys DIR          (lab only) sign DIR/range.json after recomputing its root

Exit codes: 0 valid · 1 invalid signature, untrusted key, revoked or expired certificate · 2 usage or I/O error.
Depends only on `cryptography`; nothing here talks to the network.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import docsign as DS
from .delegation import DelegationError
from .trust import TrustError, TrustStore, fingerprint, read_rotations


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="7typx-verify", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    fp = sub.add_parser("fingerprint", help="root key fingerprint")
    fp.add_argument("trust", type=Path)
    vf = sub.add_parser("file", help="verify a detached signature")
    vf.add_argument("file", type=Path)
    vf.add_argument("--sig", type=Path, help="default: FILE.sig.json")
    vf.add_argument("--trust", type=Path, required=True, help="directory with ed25519.pub, ml-dsa-65.pub, trust.json")
    vf.add_argument("--revocations", type=Path, help="revocations.jsonl signed by the root keys")
    vf.add_argument("--archival", action="store_true",
                    help="accept a certificate that has expired since signing (it must have been valid then)")
    lg = sub.add_parser("log", help="verify the public database release log")
    lg.add_argument("log", type=Path)
    lg.add_argument("--checkpoint", type=Path, required=True, help="checkpoint.json (its .sig.json next to it)")
    lg.add_argument("--trust", type=Path, required=True)
    lg.add_argument("--revocations", type=Path)
    lg.add_argument("--previous", type=Path, help="a checkpoint.json you saved earlier: today's log must extend it")
    lg.add_argument("--manifest", type=Path, help="manifest.json of the snapshot you received: must be in the log")
    sf = sub.add_parser("sign", help="sign files with the lab working keys")
    sf.add_argument("files", type=Path, nargs="+")
    sf.add_argument("--work-keys", type=Path, required=True)
    la = sub.add_parser("log-append", help="record a database release in the log")
    la.add_argument("manifest", type=Path)
    la.add_argument("--log", type=Path, required=True)
    lc = sub.add_parser("log-checkpoint", help="sign a checkpoint of the release log")
    lc.add_argument("--log", type=Path, required=True)
    lc.add_argument("--work-keys", type=Path, required=True)
    rv = sub.add_parser("range", help="verify a partial-lookup index (range.json + bucket files)")
    rv.add_argument("dir", type=Path)
    rv.add_argument("--trust", type=Path, required=True)
    rv.add_argument("--revocations", type=Path)
    rs = sub.add_parser("range-sign", help="sign a partial-lookup index with the lab working keys")
    rs.add_argument("dir", type=Path)
    rs.add_argument("--work-keys", type=Path, required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "range-sign":
            from . import rangeidx as RX
            from .signing import load_signer
            cert = json.loads((a.work_keys / "delegation.json").read_text("utf-8"))
            work = [load_signer(x, a.work_keys / f"{x}.key") for x in sorted(cert["statement"]["work"])]
            st = RX.sign_head(a.dir, work, cert)
            print(f"signed range root {st['root']} ({st['entries']} addresses, {st['buckets']} buckets) at {st['signed_at']}")
            return 0
        if a.cmd == "fingerprint":
            print(fingerprint(TrustStore.load(a.trust).pubs))
            return 0
        if a.cmd in ("log-append", "log-checkpoint"):
            from . import tlog as TL
            if a.cmd == "log-append":
                e = TL.append(a.log, a.manifest)
                print(f"release #{e['seq']} {e['db_version']} recorded; sign a new checkpoint next")
                return 0
            from .signing import load_signer
            cert = json.loads((a.work_keys / "delegation.json").read_text("utf-8"))
            work = [load_signer(x, a.work_keys / f"{x}.key") for x in sorted(cert["statement"]["work"])]
            cp = TL.write_checkpoint(a.log, a.log.with_name("checkpoint.json"), work, cert)
            print(f"checkpoint: {cp['size']} releases, head {cp['head']}")
            return 0
        if a.cmd == "sign":
            from .signing import load_signer
            cert = json.loads((a.work_keys / "delegation.json").read_text("utf-8"))
            work = [load_signer(x, a.work_keys / f"{x}.key") for x in sorted(cert["statement"]["work"])]
            for f in a.files:
                sig = DS.sign_document(f, work, cert)
                out = f.with_name(f.name + ".sig.json")
                out.write_text(json.dumps(sig, sort_keys=True, indent=1) + "\n")
                print(f"signed {f.name}: sha256 {sig['statement']['sha256']} -> {out.name}")
            return 0
        st = TrustStore.load(a.trust)
        if a.revocations:
            st.apply_revocations(read_rotations(a.revocations))
        if a.cmd == "range":
            from . import rangeidx as RX
            head = json.loads((a.dir / "range.json").read_text("utf-8"))
            pol = st.policy()
            root = RX.verify_root(head, pol.required_algs, pol.trusted_keys, revoked=pol.revoked)
            if RX.root_of(a.dir) != root:
                raise RX.RangeError("bucket files do not match the signed root")
            s0 = head["statement"]
            print(f"range index {s0.get('db_version', '')}: {s0['entries']} addresses in {s0['buckets']} buckets, "
                  f"root {root[:16]}…, signed {s0['signed_at']}")
            print(f"VALID: range index signed by 7TYPX root {fingerprint(st.pubs)}", file=sys.stderr)
            return 0
        if a.cmd == "log":
            from . import tlog as TL
            entries = TL.read_log(a.log)
            cp = TL.verify_checkpoint(entries, a.checkpoint,
                                      json.loads(a.checkpoint.with_name(a.checkpoint.name + ".sig.json").read_text()),
                                      st.policy())
            msg = [f"log: {len(entries)} releases, signed checkpoint covers {cp['size']} (head {cp['head'][:16]}…)"]
            if a.previous:
                old = json.loads(a.previous.read_text())
                TL.consistent(old, entries)
                msg.append(f"extends your earlier checkpoint of {old['size']} releases: no history rewritten")
            if a.manifest:
                e = TL.included(a.manifest.read_bytes(), entries)
                if e["seq"] >= cp["size"]:
                    raise TL.LogError("your snapshot is in the log but not yet under a signed checkpoint")
                msg.append(f"your snapshot {e['db_version']} is release #{e['seq']}, published {e['at']}")
            print("\n".join(msg))
            print(f"VALID: release log signed by 7TYPX root {fingerprint(st.pubs)}", file=sys.stderr)
            return 0
        sig = json.loads((a.sig or a.file.with_name(a.file.name + ".sig.json")).read_text("utf-8"))
        info = DS.verify_document(a.file, sig, st.policy(), archival=a.archival)
    except (OSError, json.JSONDecodeError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except (DS.DocSignError, DelegationError, TrustError, ValueError) as e:
        print(f"INVALID: {e}", file=sys.stderr)
        return 1
    print(json.dumps(info, ensure_ascii=False, indent=1))
    print(f"VALID: {a.file.name} signed by 7TYPX root {fingerprint(st.pubs)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
