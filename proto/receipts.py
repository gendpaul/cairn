"""
proto.receipts — Program E: transparent, verifiable personal receipts (prototype).

A receipt proves a key/value was in the committed state at height H, verifiable against
the permanent root EVEN AFTER the block body is pruned (the proof binds to the root, not
the block). Transparent-first (no shielding). Pure stdlib + JMT.
"""
from __future__ import annotations
from dataclasses import dataclass
from .jmt import JMT


@dataclass
class Receipt:
    key: bytes
    value: bytes
    height: int
    root: bytes          # the committed state root at `height` (permanent L1 evidence)
    kind: str
    siblings: list

def make_receipt(tree: JMT, key: bytes, height: int) -> Receipt:
    kind, value, sibs = tree.prove(key)
    return Receipt(key, value if value is not None else b"", height, tree.root(), kind, sibs)

def verify_receipt(r: Receipt) -> bool:
    # verifies against the committed root alone — no block body, no full chain needed
    return JMT.verify(r.root, r.key, r.kind, (r.value if r.kind == "inclusion" else None), r.siblings)
