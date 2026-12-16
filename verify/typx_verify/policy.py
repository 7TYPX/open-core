# SPDX-License-Identifier: MIT
"""Client trust policy: required signature algorithms, trusted root keys, revoked certificates."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrustPolicy:
    """Client policy: which algorithms are required and which keys to trust."""
    required_algs: frozenset[str]
    trusted_keys: dict[str, frozenset[bytes]]   # alg -> set of raw public keys (root)
    revoked: frozenset[str] = frozenset()       # ids of revoked working-key certificates

    @staticmethod
    def hybrid(ed25519_pub: bytes, mldsa_pub: bytes) -> "TrustPolicy":
        return TrustPolicy(frozenset({"ed25519", "ml-dsa-65"}),
                           {"ed25519": frozenset({ed25519_pub}), "ml-dsa-65": frozenset({mldsa_pub})})
