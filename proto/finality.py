"""
proto.finality — finality certificates + QC-verified incremental sync (Phase VIII §5, V-015).

A FINALITY CERTIFICATE for a block is the set of signed PRECOMMIT votes that formed its
>2/3 quorum. A syncing node verifies each certificate against the validator set AT THAT HEIGHT
(historical validator-set verification) before applying the block — it never trusts a block's
contents merely because a serving peer supplied them.
"""
from __future__ import annotations
from .crypto_core import address
from .bft import PRECOMMIT
from .bft_net import vote_bytes, SUITE, block_id


def verify_finality_cert(height: int, bid: str, cert_votes: list, vset_stakes: dict, reg) -> bool:
    """True iff cert_votes is a valid >2/3 precommit QC for `bid` at `height` under `vset_stakes`.
    Each vote dict: {h,r,s,b,v,pk,sig}. Dedup by validator; only validators in the set count;
    each signature independently verified over the canonical precommit preimage."""
    total = sum(vset_stakes.values())
    if total <= 0:
        return False
    seen = {}
    for m in cert_votes:
        v = m.get("v")
        if v not in vset_stakes or v in seen:
            continue                                     # unknown validator or duplicate (no inflation)
        if m.get("s") != PRECOMMIT or m.get("h") != height or m.get("b") != bid:
            continue                                     # wrong step/height/block
        try:
            pk = bytes.fromhex(m["pk"])
            if address(SUITE, pk) != v:
                continue                                 # pubkey must match the claimed validator
            if not reg.verify(SUITE, "vote", pk, vote_bytes(m["h"], m["r"], PRECOMMIT, m["b"]),
                              bytes.fromhex(m["sig"])):
                continue                                 # signature invalid
        except Exception:
            continue
        seen[v] = vset_stakes[v]
    return sum(seen.values()) * 3 > total * 2            # STRICTLY > 2/3


def incremental_sync(node, items, vset_by_height, reg) -> int:
    """Apply a sequence of finalized blocks, each with its finality certificate, verifying the
    certificate against the validator set at that height BEFORE applying. Returns the number of
    blocks applied; stops at the first block whose certificate fails to verify.

    `items`: iterable of (block, cert_votes). `vset_by_height(h)`: returns the stake map at h."""
    applied = 0
    for blk, cert in items:
        if blk.height != node.height() + 1:
            break                                        # must be contiguous
        vset = vset_by_height(blk.height)
        if not verify_finality_cert(blk.height, block_id(blk), cert, vset, reg):
            break                                        # unverified certificate -> refuse
        node.apply_block(blk)                            # V-010 monetary enforcement runs here
        node.record_final(blk.height, blk.new_root)
        applied += 1
    return applied
