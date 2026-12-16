# Public release log of the 7TYPX address database

`releases.jsonl` is append-only: one line per published database snapshot (version, record count, SHA-256 of the
signed manifest, time it was logged, hash of the previous line). It contains hashes, not data.

`checkpoint.json` + `checkpoint.json.sig.json` (added after each signing session) is the log head signed by the
lab's working keys under the root keys in `../root-keys/`. With it, rewriting, back-dating or forking the history
is detectable:

    7typx-verify log releases.jsonl --checkpoint checkpoint.json --trust ../root-keys/2026-12-07 \
        --manifest manifest.json [--previous an-older-checkpoint.json]

The beta page publishes the same files next to the database under `releases/`.

Lab steps per release: `web/build_beta.py ... --release-log releases/releases.jsonl --log-trust root-keys/2026-12-07`
appends the snapshot; then on the Mac: `7typx-verify log-checkpoint --log releases/releases.jsonl --work-keys DIR`.

Note: release #0 (`m8-2026-12-04-1104`) is the beta snapshot built on 2026-12-04 and logged on 2026-12-07, when the
log was started; it is signed with the beta test keys, not the root.
