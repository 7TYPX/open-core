# Lab root public keys

Public halves only. The private root keys exist only on offline USB media, encrypted with a passphrase
(7TYPX-KEY v1: scrypt N=2^20 + AES-256-GCM); they are never committed, never on a networked machine.

| Set | Created (UTC) | Fingerprint | Status |
|---|---|---|---|
| `2026-12-07/` | 2026-12-07T10:01:02Z | `7TYPX-SH59-WVU8-C4H9-LEQG-VVJ3-9GHM-QYDD-83AX` | active; published at https://7typx.com/#keys |

`ceremony.txt` is the program's own log (versions, key ids, SHA-256 of every file). The public files here were
checked against it: SHA-256 of `ed25519.pub`, `ml-dsa-65.pub` and `trust.json` match, and the fingerprint
recomputed from the public keys equals the one recorded at the ceremony (`tests/test_root_keys.py`).

Copies of the encrypted private keys: two USB sticks (each read back, decrypted and test-signed by the program at
creation), kept apart from the paper copy of the passphrase. The lab decided two sticks are enough; if one fails,
a new stick gets a copy from the other at once.

## Working key certificates

| Certificate | Valid (UTC) | Id | Files |
|---|---|---|---|
| #1 | 2026-12-07T10:27:57Z – 2027-03-07T10:27:57Z | `49b38ceeef75b83ede213e9b6a432464` | `work-1/` |

The working private keys stay on the lab Mac, encrypted with their own passphrase (not the root one).
