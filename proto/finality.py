"""
proto.finality — finality certificates + QC-verified incremental sync (Phase VIII §5, V-015).

A FINALITY CERTIFICATE for a block is the set of signed PRECOMMIT votes that formed its
>2/3 quorum. A syncing node verifies each certificate against the validator set AT THAT HEIGHT
(historical validator-set verification) before applying the block — it never trusts a block's
contents merely because a serving peer supplied them.
"""
from __future__ import annotations
import contextlib
from .crypto_core import address
from .bft import PRECOMMIT
from .bft_net import vote_bytes, SUITE, block_id
from .evidence import strict_vote, signer
from .p2p import block_from_dict
from .checkpoints import CheckpointConflict


def verify_finality_cert(height: int, bid: str, cert_votes: list, vset_stakes: dict, reg,
                         chain=None, keys=None) -> bool:
    return canonical_cert(height, bid, cert_votes, vset_stakes, reg, chain, keys) is not None


def canonical_cert(height: int, bid: str, cert_votes: list, vset_stakes: dict, reg,
                   chain=None, keys=None) -> list | None:
    """V-070: the verified quorum itself, in strict form and sorted by validator, or None. A node stores
    and serves THIS, never the list a peer sent: entries that do not count (junk, padding, duplicates,
    other rounds) were kept as received, could fill a syncing node's disk, and later broke the
    commit record built from the stored certificate.

    The check: cert_votes must contain a >2/3 precommit quorum for `bid` at `height` under `vset_stakes`,
    ALL IN ONE ROUND. Each vote dict: {h,r,s,b,v,pk,sig}. Dedup by validator; only validators in the
    set count; each signature independently verified over the canonical precommit preimage.

    V-055: the round requirement was missing. Precommits for B from different rounds do not show that
    B was decided: their signers may have unlocked since and finalized another block. Under an
    adversarial network they can exist for a block that lost, with every validator honest.

    `keys`: the consensus keys in force at `height` (V-094, Node.consensus_keys_at); a validator
    without one signs with its account key."""
    total = sum(vset_stakes.values())
    if total <= 0:
        return None
    if not isinstance(cert_votes, list) or len(cert_votes) > 2 * len(vset_stakes):
        return None                                     # V-041: bound work on oversized certificates
    rounds = {}                                          # round -> {validator: vote}, first one wins
    for m in cert_votes:
        if not isinstance(m, dict): continue
        v, r = m.get("v"), m.get("r")
        if not isinstance(v, str) or v not in vset_stakes or not isinstance(r, int): continue
        if m.get("s") != PRECOMMIT or m.get("h") != height or m.get("b") != bid:
            continue                                     # wrong step/height/block
        rounds.setdefault(r, {}).setdefault(v, m)
    # at most one round can hold a quorum worth checking: the one claiming the most stake. This keeps
    # the V-041 bound of ONE signature check per validator.
    best = max(rounds, key=lambda r: sum(vset_stakes[v] for v in rounds[r]), default=None)
    if best is None: return None
    ok = 0; good = []
    for v, m in rounds[best].items():
        try:
            pk = bytes.fromhex(m["pk"]); want, sv = signer(keys, v)
            if address(SUITE, pk) == want and reg.verify(SUITE, "vote", pk,
                    vote_bytes(height, best, PRECOMMIT, bid, chain, sv), bytes.fromhex(m["sig"])):
                ok += vset_stakes[v]; good.append(strict_vote(m))
        except Exception:
            continue
    if ok * 3 <= total * 2: return None                  # STRICTLY > 2/3
    return sorted(good, key=lambda m: m["v"])


def incremental_sync(node, items, vset_by_height, reg, ids=None, certs=None) -> int:
    """Apply a sequence of finalized blocks, each with its finality certificate, verifying the
    certificate against the validator set at that height BEFORE applying. Returns the number of
    blocks applied; stops at the first block whose certificate fails to verify.

    `items`: iterable of (block, cert_votes). `vset_by_height(h)`: returns the stake map at h.
    `ids`: a list that receives (height, block_id) of each applied block, in order (the id is
    computed once, here). `certs`: receives each applied block's canonical certificate (V-070).

    V-080: a block at one of the node's trusted checkpoints (node.checkpoints) with another id raises
    CheckpointConflict; so does the checkpoint's own block when it does not follow from the node's
    state (raised by Node.check_block). Blocks applied before it stay applied (and are listed in
    `ids` and `certs`).

    proto.blocktime: a certified block more than two hours ahead of the node's clock raises
    BlockFromFuture the same way (blocks before it stay applied). It is not invalid: the caller retries
    it later, without blaming the sender, and it applies once the clock reaches its time - 7200 s."""
    cps = getattr(node, "checkpoints", None) or {}
    applied = 0
    # one durable commit for the whole run instead of one per block; each block still applies
    # whole or not at all, and what applied before a refusal or error is kept (Node.batch)
    with (node.batch() if hasattr(node, "batch") else contextlib.nullcontext()):
        for blk, cert in items:
            if blk.height != node.height() + 1:
                break                                    # must be contiguous
            vset = vset_by_height(blk.height)
            bid = block_id(blk)
            want = cps.get(blk.height)
            if want is not None and bid != want:
                # V-080: a trusted checkpoint names another block here. Checked BEFORE the certificate:
                # a conflicting block is refused (and its sender treated as hostile) whatever it carries.
                raise CheckpointConflict(blk.height, want, bid)
            keys = node.consensus_keys_at(blk.height) if hasattr(node, "consensus_keys_at") else None
            canon = canonical_cert(blk.height, bid, cert, vset, reg, getattr(node, "chain_id", None), keys)
            if canon is None:
                break                                    # unverified certificate -> refuse
            if hasattr(node, "adopt_set_for"):
                node.adopt_set_for(blk.height)           # V-031: historical set for proposer check
            if hasattr(node, "batch"):
                node.apply_block(blk, final=True, bid=bid)   # V-010 enforcement; finality record in
            else:                                            # the same transaction (V-050)
                node.apply_block(blk, final=True)
            applied += 1
            if ids is not None: ids.append((blk.height, bid))
            if certs is not None: certs.append(canon)
    return applied


def sync_from_dicts(node, dict_items, reg, ids=None, certs=None) -> int:
    """Live-sync entry point: `dict_items` is an iterable of {"blk": <block dict>, "cert": [votes]}
    as produced by certstore / the `get_blocks` wire reply. Reconstructs each Block and applies it
    via QC-verified `incremental_sync`, checking every certificate against the validator set active
    AT THAT HEIGHT (node.validator_set_at — historical verification, V-031). A serving peer is NEVER
    trusted for block contents: an unverifiable certificate halts the sync at that height.

    Returns the number of blocks applied (0 if the first item is non-contiguous or unverifiable)."""
    def items():
        for it in dict_items:
            yield block_from_dict(it["blk"]), it["cert"]
    return incremental_sync(node, items(), node.validator_set_at, reg, ids, certs)
