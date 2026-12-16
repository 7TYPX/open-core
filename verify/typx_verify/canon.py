# SPDX-License-Identifier: MIT
"""Canonical JSON (RFC 8785, JCS) and UTC timestamps: the byte forms everything signed by 7TYPX is built on."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any


def _jcs_number(x: Any) -> str:
    """RFC 8785 §3.2.2.3: a number as in ECMAScript Number.prototype.toString."""
    if isinstance(x, bool):
        raise TypeError("bool is not a number")
    if isinstance(x, int):
        if abs(x) > 2 ** 53 - 1:
            raise ValueError(f"integer {x} is outside the IEEE-754 exact range (RFC 8785 §3.2.2.3)")
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("NaN and Infinity are not allowed in JSON (RFC 8785)")
    if x == 0:
        return "0"
    from decimal import Decimal
    sign = "-" if x < 0 else ""
    t = Decimal(repr(abs(x))).as_tuple()               # repr = shortest digits, as in ECMAScript
    full = "".join(map(str, t.digits))
    digits = full.rstrip("0") or "0"
    k = len(digits)
    n = t.exponent + len(full)                          # value = 0.digits × 10^n
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mant = digits if k == 1 else digits[0] + "." + digits[1:]
        out = f"{mant}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + out


def _jcs(obj: Any, out: list) -> None:
    if obj is None or obj is True or obj is False:
        out.append({None: "null", True: "true", False: "false"}[obj])
    elif isinstance(obj, str):
        obj.encode("utf-8")                             # lone surrogate → UnicodeEncodeError
        out.append(json.dumps(obj, ensure_ascii=False))
    elif isinstance(obj, (int, float)):
        out.append(_jcs_number(obj))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, v in enumerate(obj):
            if i:
                out.append(",")
            _jcs(v, out)
        out.append("]")
    elif isinstance(obj, dict):
        if not all(isinstance(k, str) for k in obj):
            raise TypeError("object keys must be strings")
        out.append("{")
        for i, k in enumerate(sorted(obj, key=lambda s: s.encode("utf-16-be"))):   # RFC 8785 §3.2.3
            if i:
                out.append(",")
            _jcs(k, out)
            out.append(":")
            _jcs(obj[k], out)
        out.append("}")
    else:
        raise TypeError(f"not JSON-serialisable: {type(obj).__name__}")


def canonical_json(obj: Any) -> bytes:
    """Canonical JSON form per RFC 8785 (JCS), UTF-8.

    For data with no fractional numbers and no keys outside the BMP it is byte-identical to the old
    form (json.dumps(sort_keys, no spaces)), so earlier signatures stay valid;
    tests/test_jcs.py checks this on every signed object in the repository.
    """
    out: list = []
    _jcs(obj, out)
    return "".join(out).encode("utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
