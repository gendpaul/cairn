"""
proto.smt — incremental Sparse Merkle Tree (authorized Phase III/IV M1).

ISOLATED PROTOTYPE. Architecture-neutral (opaque key->value).

Replaces the O(n) full-root recompute (proto/state.py) with O(depth) incremental
updates: updating one key touches only the `depth` nodes on its path, so update cost
is INDEPENDENT of the number of entries n.

Design:
  - hash H = SHA-384 (192-bit collision margin; PHASE_III_CORRECTIONS #1/#2).
  - key path P = int(H("smt-key"||key)) ; MSB = bit 0 ; depth = 384.
  - node identified by (level, prefix) where prefix = top `level` bits of P (an int).
  - leaf hash = H("smt-leaf"||key||value) (binds key).
  - empty subtrees use precomputed per-level default hashes -> O(1).
  - only NON-DEFAULT nodes are stored (sparse).
Supports deterministic root (order-independent), incremental update, INCLUSION and
NON-INCLUSION proofs, deterministic replay / cross-process reproducibility.
"""
from __future__ import annotations
import hashlib

_DEPTH = 384
def H(*p: bytes) -> bytes:
    return hashlib.sha384(b"".join(p)).digest()

_DEFAULT = [b""] * (_DEPTH + 1)
_DEFAULT[_DEPTH] = H(b"smt-empty-leaf")
for _i in range(_DEPTH - 1, -1, -1):
    _DEFAULT[_i] = H(b"smt-node", _DEFAULT[_i + 1], _DEFAULT[_i + 1])

MAX_KEY = 1024
MAX_VALUE = 1 << 20


def _path_int(key: bytes) -> int:
    return int.from_bytes(H(b"smt-key", key), "big")   # 384-bit

def _leaf(key: bytes, value: bytes) -> bytes:
    return H(b"smt-leaf", len(key).to_bytes(2, "big"), key, value)


class SparseMerkleTree:
    def __init__(self):
        self._nodes: dict[tuple[int, int], bytes] = {}      # (level, prefix_int) -> hash
        self._leafmeta: dict[int, tuple[bytes, bytes]] = {} # path_int -> (key, value)

    def _node(self, level: int, prefix: int) -> bytes:
        return self._nodes.get((level, prefix), _DEFAULT[level])

    def root(self) -> bytes:
        return self._node(0, 0)

    def update(self, key: bytes, value: bytes):
        if not (0 < len(key) <= MAX_KEY):
            raise ValueError("key length out of bounds")
        if len(value) > MAX_VALUE:
            raise ValueError("value too large")
        P = _path_int(key)
        self._leafmeta[P] = (key, value)
        cur = _leaf(key, value)
        self._nodes[(_DEPTH, P)] = cur
        for level in range(_DEPTH, 0, -1):
            node_prefix = P >> (_DEPTH - level)
            b = node_prefix & 1
            sib = self._node(level, node_prefix ^ 1)
            cur = H(b"smt-node", cur, sib) if b == 1 else H(b"smt-node", sib, cur)
            parent_prefix = P >> (_DEPTH - (level - 1))
            if cur == _DEFAULT[level - 1]:
                self._nodes.pop((level - 1, parent_prefix), None)
            else:
                self._nodes[(level - 1, parent_prefix)] = cur

    def get(self, key: bytes):
        lm = self._leafmeta.get(_path_int(key))
        return lm[1] if lm and lm[0] == key else None

    def prove(self, key: bytes):
        P = _path_int(key)
        siblings = []
        for level in range(_DEPTH, 0, -1):
            node_prefix = P >> (_DEPTH - level)
            siblings.append(self._node(level, node_prefix ^ 1))
        lm = self._leafmeta.get(P)
        if lm and lm[0] == key:
            return ("inclusion", lm[1], siblings)
        return ("non-inclusion", None, siblings)

    @staticmethod
    def verify(root: bytes, key: bytes, kind: str, value, siblings) -> bool:
        P = _path_int(key)
        cur = _leaf(key, value) if kind == "inclusion" else _DEFAULT[_DEPTH]
        for level in range(_DEPTH, 0, -1):
            b = (P >> (_DEPTH - level)) & 1
            sib = siblings[_DEPTH - level]
            cur = H(b"smt-node", cur, sib) if b == 1 else H(b"smt-node", sib, cur)
        return cur == root

    def leaves(self) -> dict[bytes, bytes]:
        return {k: v for (k, v) in self._leafmeta.values()}
