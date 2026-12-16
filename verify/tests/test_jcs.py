"""canonical_json follows RFC 8785 (JCS) and is byte-identical to the previous form on every signed object we hold."""
import json
import struct
from pathlib import Path

import pytest

from typx_verify.canon import canonical_json

# RFC 8785, Appendix B: IEEE-754 bit pattern → expected serialisation
NUMBERS = [
    ("0000000000000000", "0"), ("8000000000000000", "0"), ("0000000000000001", "5e-324"),
    ("8000000000000001", "-5e-324"), ("7fefffffffffffff", "1.7976931348623157e+308"),
    ("ffefffffffffffff", "-1.7976931348623157e+308"), ("4340000000000000", "9007199254740992"),
    ("c340000000000000", "-9007199254740992"), ("4430000000000000", "295147905179352830000"),
    ("44b52d02c7e14af5", "9.999999999999997e+22"), ("44b52d02c7e14af6", "1e+23"),
    ("44b52d02c7e14af7", "1.0000000000000001e+23"), ("444b1ae4d6e2ef4e", "999999999999999700000"),
    ("444b1ae4d6e2ef4f", "999999999999999900000"), ("444b1ae4d6e2ef50", "1e+21"),
    ("3eb0c6f7a0b5ed8c", "9.999999999999997e-7"), ("3eb0c6f7a0b5ed8d", "0.000001"),
    ("41b3de4355555553", "333333333.3333332"), ("41b3de4355555554", "333333333.33333325"),
    ("41b3de4355555555", "333333333.3333333"), ("41b3de4355555556", "333333333.3333334"),
    ("41b3de4355555557", "333333333.33333343"), ("becbf647612f3696", "-0.0000033333333333333333"),
    ("43143ff3c1cb0959", "1424953923781206.2"),
]


@pytest.mark.parametrize("bits,expected", NUMBERS)
def test_rfc8785_numbers(bits, expected):
    x = struct.unpack(">d", bytes.fromhex(bits))[0]
    assert canonical_json(x) == expected.encode()


def test_rfc8785_example_object():
    src = ('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],'
           '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}')
    want = ('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
            '"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}')
    assert canonical_json(json.loads(src)) == want.encode("utf-8")


def test_rfc8785_key_order_utf16():
    keys = ["€", "\r", "דּ", "1", "\U0001F600", "\u0080", "ö"]
    out = canonical_json({k: 0 for k in keys}).decode("utf-8")
    order = [k for k in json.loads(out)]
    assert order == ["\r", "1", "\u0080", "ö", "€", "\U0001F600", "דּ"]


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 2 ** 53, {1: 2}, "\ud800", object()])
def test_rejects_non_canonicalisable(bad):
    with pytest.raises((ValueError, TypeError, UnicodeEncodeError)):
        canonical_json(bad)


def _old(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def test_same_bytes_as_before_on_all_repository_json():
    """Signatures made before the switch to RFC 8785 must stay valid: no committed JSON may serialise differently."""
    repo = Path(__file__).parents[2]
    n = 0
    for p in list(repo.rglob("*.json")) + list(repo.rglob("*.jsonl")):
        # experiments/: raw measurement outputs with floats, never signed
        skip = {"node_modules", ".git", "fuzz_out", "corpus", "target", "build", "experiments"}
        if any(part in skip for part in p.parts):
            continue
        text = p.read_text("utf-8", errors="strict")
        docs, pos, dec = [], 0, json.JSONDecoder()      # one document, JSON Lines, or concatenated documents
        while pos < len(text):
            if text[pos].isspace():
                pos += 1
                continue
            d, pos = dec.raw_decode(text, pos)
            docs.append(d)
        for d in docs:
            assert canonical_json(d) == _old(d), p
            n += 1
    assert n >= 5
