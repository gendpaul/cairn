"""
proto.jmt — path-compressed authenticated state tree (M1b).

ISOLATED PROTOTYPE. Architecture-neutral (opaque key->value).

A binary Patricia/Jellyfish-style Merkle trie over the 384-bit key path. Stores only
leaves + branch nodes (O(n) memory) instead of the naive SMT's O(n*depth) nodes, while
producing BYTE-IDENTICAL roots and proofs to proto.smt (so it is cross-validated against
that known-correct implementation). SHA-384 throughout.

  - deterministic root (order-independent)
  - inclusion AND non-inclusion proofs verifiable by proto.smt.SparseMerkleTree.verify
  - O(n) memory; incremental O(branch-depth + fold) updates
"""
from __future__ import annotations
import hashlib
from .smt import H, _DEFAULT, _DEPTH, _leaf, _path_int, MAX_KEY, MAX_VALUE, SparseMerkleTree

_sha384 = hashlib.sha384


def _bit(path: int, i: int) -> int:          # i = 0-indexed from MSB
    return (path >> (_DEPTH - 1 - i)) & 1

def _first_diff(a: int, b: int) -> int:      # first differing bit index (MSB=0)
    x = a ^ b
    if x == 0:
        return _DEPTH
    # highest set bit position from MSB
    return _DEPTH - 1 - (x.bit_length() - 1)

def _fold(cur: bytes, path: int, frm: int, to: int) -> bytes:
    """Lift a node hash sitting at depth `frm` up to depth `to` (to<frm) through defaults.
    Same hashes as H(b"smt-node", left, right); written out because this loop is most of the
    cost of a state root (a leaf is lifted through ~380 levels)."""
    d = _DEFAULT; sha = _sha384
    for level in range(frm, to, -1):
        if (path >> (_DEPTH - level)) & 1:       # bit at index level-1
            cur = sha(b"smt-node" + cur + d[level]).digest()
        else:
            cur = sha(b"smt-node" + d[level] + cur).digest()
    return cur


class _Leaf:
    __slots__ = ("path", "key", "value", "_top", "_fh")
    def __init__(self, path, key, value):
        self.path, self.key, self.value = path, key, value
        self._top = -1; self._fh = None         # cached hash lifted to depth _top; None = dirty

class _Branch:
    __slots__ = ("bit", "zero", "one", "rep", "_h", "_top", "_fh")
    def __init__(self, bit, zero, one, rep):
        self.bit, self.zero, self.one, self.rep = bit, zero, one, rep
        self._h = None          # cached NATURAL-depth hash (at depth=bit); None = dirty
        self._top = -1; self._fh = None         # cached hash lifted to depth _top; None = dirty


class JMT:
    def __init__(self):
        self._root = None
        self._n = 0
        self._nodes = 0      # branch-node count (memory proxy)

    def __len__(self): return self._n

    def node_count(self) -> int: return self._nodes + self._n   # branches + leaves

    # ---- hashing (cached natural-depth hash per branch; folded to any placement) ----
    def _nat(self, node) -> bytes:
        """Hash of node at its NATURAL depth (leaf->384, branch->node.bit). Cached."""
        if isinstance(node, _Leaf):
            return _leaf(node.key, node.value)
        if node._h is not None:
            return node._h
        # NOTE: proto.smt orders siblings as H(1-side, 0-side) (self-consistent but
        # reversed from the usual left/right); match it so roots/proofs are identical.
        h = H(b"smt-node", self._subtree_hash(node.one, node.bit + 1),
              self._subtree_hash(node.zero, node.bit + 1))
        node._h = h
        return h

    def _subtree_hash(self, node, top: int) -> bytes:
        """Hash of `node` placed at depth `top`. Cached per node: an unchanged neighbour of a
        changed account is not lifted through hundreds of levels again on every root."""
        if node is None:
            return _DEFAULT[top]
        if node._fh is not None and node._top == top:
            return node._fh
        if isinstance(node, _Leaf):
            h = _fold(_leaf(node.key, node.value), node.path, _DEPTH, top)
        else:
            h = _fold(self._nat(node), node.rep, node.bit, top)
        node._top = top; node._fh = h
        return h

    def root(self) -> bytes:
        return self._subtree_hash(self._root, 0)

    # ---- update ----
    def update(self, key: bytes, value: bytes):
        if not (0 < len(key) <= MAX_KEY): raise ValueError("key length out of bounds")
        if len(value) > MAX_VALUE: raise ValueError("value too large")
        p = _path_int(key)
        self._root, created = self._insert(self._root, _Leaf(p, key, value))
        if created: self._n += 1

    def _insert(self, node, leaf):
        if node is None:
            return leaf, True
        if isinstance(node, _Leaf):
            if node.path == leaf.path:
                node.value = leaf.value          # update in place
                node._fh = None
                return node, False
            d = _first_diff(node.path, leaf.path)
            self._nodes += 1
            if _bit(leaf.path, d) == 1:
                return _Branch(d, node, leaf, node.path), True
            return _Branch(d, leaf, node, node.path), True
        # branch
        dd = _first_diff(node.rep, leaf.path)
        if dd < node.bit:
            self._nodes += 1
            if _bit(leaf.path, dd) == 1:
                return _Branch(dd, node, leaf, node.rep), True
            return _Branch(dd, leaf, node, node.rep), True
        if _bit(leaf.path, node.bit) == 0:
            node.zero, created = self._insert(node.zero, leaf)
        else:
            node.one, created = self._insert(node.one, leaf)
        node._h = None; node._fh = None          # dirty: a descendant changed
        return node, created

    def get(self, key: bytes):
        p = _path_int(key); node = self._root
        while node is not None:
            if isinstance(node, _Leaf):
                return node.value if node.path == p else None
            node = node.zero if _bit(p, node.bit) == 0 else node.one
        return None

    # ---- proofs (emit 384 siblings; verifiable by SparseMerkleTree.verify) ----
    def prove(self, key: bytes):
        p = _path_int(key)
        sibs_by_level: dict[int, bytes] = {}
        found_value = self._collect(self._root, 0, p, sibs_by_level)
        siblings = [sibs_by_level.get(level, _DEFAULT[level]) for level in range(_DEPTH, 0, -1)]
        if found_value is not None:
            return ("inclusion", found_value, siblings)
        return ("non-inclusion", None, siblings)

    def _collect(self, node, top, p, sibs):
        """Fill sibs[level] for the key path; return value if key present else None."""
        if node is None:
            return None
        if isinstance(node, _Leaf):
            if node.path == p:
                return node.value
            # diverges: sibling at dd+1 is this leaf's subtree; key slot empty
            dd = _first_diff(node.path, p)
            sibs[dd + 1] = _fold(_leaf(node.key, node.value), node.path, _DEPTH, dd + 1)
            return None
        dd = _first_diff(node.rep, p)
        if dd < node.bit:
            # key splits above this branch: sibling is the whole branch subtree
            sibs[dd + 1] = self._subtree_hash(node, dd + 1)
            return None
        # key shares prefix down to node.bit; off-path child is the sibling at bit+1
        if _bit(p, node.bit) == 0:
            sibs[node.bit + 1] = self._subtree_hash(node.one, node.bit + 1)
            return self._collect(node.zero, node.bit + 1, p, sibs)
        else:
            sibs[node.bit + 1] = self._subtree_hash(node.zero, node.bit + 1)
            return self._collect(node.one, node.bit + 1, p, sibs)

    @staticmethod
    def verify(root, key, kind, value, siblings) -> bool:
        return SparseMerkleTree.verify(root, key, kind, value, siblings)

    def leaves(self):
        out = {}
        def walk(n):
            if n is None: return
            if isinstance(n, _Leaf): out[n.key] = n.value
            else: walk(n.zero); walk(n.one)
        walk(self._root)
        return out
