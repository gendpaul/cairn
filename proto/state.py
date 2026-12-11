"""
proto.state — hash-based authenticated state commitment.

ISOLATED PROTOTYPE (Phase III). Architecture-neutral: state is an opaque
key(bytes) -> value(bytes) map. Knows nothing about accounts vs UTXO.

Commitment: a deterministic Merkle root over the state entries, sorted by key.
Leaf = SHA-384("leaf" || key || SHA-384(value)). Internal = SHA-384("node" || L || R).
SHA-384 chosen for a 192-bit collision margin (PHASE_II_CRITICAL_REVIEW §2).

This is a reference commitment for determinism + inclusion proofs, not a
production trie (no incremental update yet). It proves: identical state -> identical
root, on any independent node, which is the property deterministic reconstruction needs.
"""
from __future__ import annotations
import hashlib

H = lambda *parts: hashlib.sha384(b"".join(parts)).digest()


def leaf_hash(key: bytes, value: bytes) -> bytes:
    return H(b"leaf\x00", key, H(b"val\x00", value))


def merkle_root(state: dict[bytes, bytes]) -> bytes:
    if not state:
        return H(b"empty")
    leaves = [leaf_hash(k, state[k]) for k in sorted(state.keys())]
    level = leaves
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(H(b"node\x00", level[i], level[i+1]))
            else:
                nxt.append(H(b"node\x00", level[i], level[i]))  # duplicate last
        level = nxt
    return level[0]


def inclusion_proof(state: dict[bytes, bytes], key: bytes):
    """Return (leaf_index, siblings[]) proving `key` is in the committed root."""
    keys = sorted(state.keys())
    if key not in state:
        raise KeyError("key not in state")
    idx = keys.index(key)
    level = [leaf_hash(k, state[k]) for k in keys]
    siblings = []
    i = idx
    while len(level) > 1:
        sib = i ^ 1
        if sib < len(level):
            siblings.append((level[sib], sib < i))  # (hash, is_left)
        else:
            siblings.append((level[i], False))       # duplicated self
        nxt = []
        for j in range(0, len(level), 2):
            a = level[j]; b = level[j+1] if j+1 < len(level) else level[j]
            nxt.append(H(b"node\x00", a, b))
        level = nxt; i //= 2
    return idx, siblings


def verify_proof(root: bytes, key: bytes, value: bytes, proof) -> bool:
    _, siblings = proof
    h = leaf_hash(key, value)
    for sib_hash, is_left in siblings:
        h = H(b"node\x00", sib_hash, h) if is_left else H(b"node\x00", h, sib_hash)
    return h == root
