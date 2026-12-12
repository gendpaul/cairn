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
from .p2p import block_from_dict


def verify_finality_cert(height: int, bid: str, cert_votes: list, vset_stakes: dict, reg) -> bool:
    """True iff cert_votes is a valid >2/3 precommit QC for `bid` at `height` under `vset_stakes`.
    Each vote dict: {h,r,s,b,v,pk,sig}. Dedup by validator; only validators in the set count;
    each signature independently verified over the canonical precommit preimage."""
    total = sum(vset_stakes.values())
    if total <= 0:
        return False
    if not isinstance(cert_votes, list) or len(cert_votes) > 2 * len(vset_stakes):
        return False                                     # V-041: bound work on oversized certificates
    seen = {}; tried = set()
    for m in cert_votes:
        v = m.get("v")
        if v not in vset_stakes or v in seen or v in tried:
            continue                                     # unknown, duplicate, or already-failed validator
        tried.add(v)                                     # (at most ONE signature check per validator)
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
        if hasattr(node, "adopt_set_for"):
            node.adopt_set_for(blk.height)               # V-031: historical set for proposer check
        node.apply_block(blk)                            # V-010 monetary enforcement runs here
        node.record_final(blk.height, blk.new_root)
        applied += 1
    return applied


def sync_from_dicts(node, dict_items, reg) -> int:
    """Live-sync entry point: `dict_items` is an iterable of {"blk": <block dict>, "cert": [votes]}
    as produced by certstore / the `get_blocks` wire reply. Reconstructs each Block and applies it
    via QC-verified `incremental_sync`, checking every certificate against the validator set active
    AT THAT HEIGHT (node.validator_set_at — historical verification, V-031). A serving peer is NEVER
    trusted for block contents: an unverifiable certificate halts the sync at that height.

    Returns the number of blocks applied (0 if the first item is non-contiguous or unverifiable)."""
    def items():
        for it in dict_items:
            yield block_from_dict(it["blk"]), it["cert"]
    return incremental_sync(node, items(), node.validator_set_at, reg)
