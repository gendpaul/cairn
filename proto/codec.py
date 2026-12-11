"""
proto.codec — canonical, deterministic binary serialization.

ISOLATED PROTOTYPE (Phase III). Architecture-neutral.

Rules (so every node produces byte-identical encodings, enabling deterministic
state roots and reproducible hashing):
  - integers: unsigned LEB128-free fixed scheme -> varint (little-endian base-128)
  - bytes: varint length prefix + raw bytes
  - str: utf-8 bytes, same as bytes
  - lists: varint count + each element
  - maps: keys SORTED (lexicographic on encoded key) + varint count + k,v pairs
  - no floats anywhere (monetary/consensus values are integers)
A decode(encode(x)) round-trip must reproduce x exactly; encode is canonical
(one and only one byte string per value).
"""
from __future__ import annotations
from typing import Any


def _w_varint(out: bytearray, n: int):
    if n < 0:
        raise ValueError("varint is unsigned")
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            break


def _r_varint(buf: bytes, i: int):
    shift = 0; result = 0
    while True:
        b = buf[i]; i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7


# type tags
_INT, _BYTES, _STR, _LIST, _MAP = 0, 1, 2, 3, 4


def encode(x: Any) -> bytes:
    out = bytearray()
    _enc(out, x)
    return bytes(out)


def _enc(out: bytearray, x: Any):
    if isinstance(x, bool):
        raise TypeError("encode bool as int explicitly")
    if isinstance(x, int):
        out.append(_INT); _w_varint(out, x)
    elif isinstance(x, (bytes, bytearray)):
        out.append(_BYTES); _w_varint(out, len(x)); out.extend(x)
    elif isinstance(x, str):
        bb = x.encode("utf-8")
        out.append(_STR); _w_varint(out, len(bb)); out.extend(bb)
    elif isinstance(x, list):
        out.append(_LIST); _w_varint(out, len(x))
        for e in x:
            _enc(out, e)
    elif isinstance(x, dict):
        # canonical: sort by encoded key bytes
        items = [(encode(k), k, v) for k, v in x.items()]
        items.sort(key=lambda t: t[0])
        out.append(_MAP); _w_varint(out, len(items))
        for ek, k, v in items:
            out.extend(ek)          # key already encoded
            _enc(out, v)
    else:
        raise TypeError(f"cannot encode {type(x).__name__}")


def decode(buf: bytes):
    x, i = _dec(buf, 0)
    if i != len(buf):
        raise ValueError("trailing bytes after decode (non-canonical)")
    return x


def _dec(buf: bytes, i: int):
    tag = buf[i]; i += 1
    if tag == _INT:
        return _r_varint(buf, i)
    if tag == _BYTES:
        n, i = _r_varint(buf, i); return bytes(buf[i:i+n]), i+n
    if tag == _STR:
        n, i = _r_varint(buf, i); return buf[i:i+n].decode("utf-8"), i+n
    if tag == _LIST:
        n, i = _r_varint(buf, i); out = []
        for _ in range(n):
            e, i = _dec(buf, i); out.append(e)
        return out, i
    if tag == _MAP:
        n, i = _r_varint(buf, i); d = {}
        prev = None
        for _ in range(n):
            start = i
            k, i = _dec(buf, i)
            ek = buf[start:i]
            if prev is not None and ek <= prev:
                raise ValueError("map keys not strictly sorted (non-canonical)")
            prev = ek
            v, i = _dec(buf, i)
            d[k] = v
        return d, i
    raise ValueError(f"bad type tag {tag}")
