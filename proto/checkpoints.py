"""
proto.checkpoints: trusted checkpoints and the weak-subjectivity window (V-080).

A checkpoint is a pair (height, block id) that a node treats as final whatever its peers say.
It is the proof-of-stake version of Bitcoin's hard-coded checkpoints: a node refuses any block at
a checkpoint height whose id differs, refuses to start if its own stored chain disagrees with one,
and bans a peer that serves a conflicting block.

Why a node needs one. Keys that once held stake and have since unbonded can sign an alternative
history at no cost (a "long-range attack"); a node that knows only the genesis state cannot tell
such a history from the real one by its signatures. A checkpoint from a source the operator trusts
pins the real history up to that height.

Checkpoints are NODE POLICY, not a chain rule: they change what one node accepts, never the chain
id, block validity for others, or any message format. Sources, all merged:
  - the network file:  "checkpoints": [[height, "block id"], ...]  (does not change the chain id)
  - the node's config.json "checkpoints" (written by `init --checkpoint` / `run --checkpoint`)
  - the command line:  --checkpoint HEIGHT:BLOCKID
Two sources that name different ids for the same height are an error: the node refuses to start.

The WEAK-SUBJECTIVITY WINDOW is the unbonding delay (admission `unbond_delay`, in blocks): keys that
signed within it are still bonded, so a conflicting history signed by them is double-signing that
can be punished. A node whose newest trusted point (its own height at start, or its newest
checkpoint) is further than that behind the network's tip has no such protection
(see ConsensusValidator._ws_tick in proto.bft_net).

V-106: the tip is what peers report, and peers can lie (or be the only peers a node has). So the
node also judges its newest trusted point by its OWN clock: if the trusted block's time (block.time,
proto.blocktime) is more than the window in seconds (ws_window_seconds) plus MAX_FUTURE (two hours of
allowed clock difference) in the past, the node is stale whatever its peers report. For a checkpoint
above the node's stored height, the time is not known until the node has the checkpoint's block: it
is judged when that block is applied (its id equals the checkpoint's, so its time is the one the
checkpoint vouches for). Until then a "refuse" node syncs no further than the checkpoint.
"""
from __future__ import annotations
import re

_BID = re.compile(r"[0-9a-f]{64}")


class CheckpointConflict(ValueError):
    """A block at a checkpoint height whose id is not the checkpoint's id (own=False), or the
    checkpoint's own block that does not follow from this node's stored state (own=True: the node's
    chain below the checkpoint is not the real one)."""
    def __init__(self, height: int, want: str, got: str, own: bool = False):
        self.height, self.want, self.got, self.own = height, want, got, own
        if own:
            msg = (f"this node's stored chain conflicts with checkpoint {height}:{want[:16]}…: the "
                   f"checkpoint's block does not follow from the stored state (a false history was synced)")
        else:
            msg = f"block {height} is {got[:16]}…, not checkpoint {height}:{want[:16]}…"
        super().__init__(msg)


def _entry(h, bid, where):
    if type(h) is not int or h < 1:
        raise ValueError(f"{where}: the height must be a whole number, 1 or more (got {h!r})")
    if not isinstance(bid, str) or not _BID.fullmatch(bid):
        raise ValueError(f"{where}: the block id must be 64 lowercase hex characters (got {bid!r})")
    return h, bid


def parse_checkpoint(s: str):
    """'HEIGHT:BLOCKID' -> (height, block id). Raises ValueError with the reason."""
    if not isinstance(s, str) or s.count(":") != 1:
        raise ValueError(f"checkpoint {s!r}: write it as HEIGHT:BLOCKID")
    h, bid = s.split(":")
    if not h.isdigit():
        raise ValueError(f"checkpoint {s!r}: the height must be a whole number")
    return _entry(int(h), bid.strip().lower(), f"checkpoint {s!r}")


def from_list(entries, where="checkpoints") -> dict:
    """[[height, "block id"], ...] (the network-file / config.json form) -> {height: block id}."""
    if not isinstance(entries, list):
        raise ValueError(f"{where} must be a list of [height, \"block id\"] pairs")
    out = {}
    for e in entries:
        if not isinstance(e, (list, tuple)) or len(e) != 2:
            raise ValueError(f"{where}: each entry is [height, \"block id\"] (got {e!r})")
        h, bid = _entry(e[0], e[1], where)
        if out.get(h, bid) != bid:
            raise ValueError(f"{where}: height {h} is listed twice with different block ids")
        out[h] = bid
    return out


def to_list(cps: dict) -> list:
    return [[h, cps[h]] for h in sorted(cps)]


def merge(*sources) -> dict:
    """Merge {height: id} maps given as (name, map) pairs. Different ids for one height: ValueError."""
    out, src = {}, {}
    for name, cps in sources:
        for h, bid in (cps or {}).items():
            if h in out and out[h] != bid:
                raise ValueError(f"checkpoint conflict at height {h}: {src[h]} says {out[h][:16]}…, "
                                 f"{name} says {bid[:16]}…. One of them is wrong; remove it")
            out[h] = bid; src.setdefault(h, name)
    return out


def check_stored(height: int, cps: dict, stored_id):
    """Compare the checkpoints at or below `height` with this node's own record of its chain.
    `stored_id(h)` returns the id of our block h, or None if we keep no record of it.
    Returns (conflicts [(h, want, have)], unconfirmed [h])."""
    conflicts, unconfirmed = [], []
    for h in sorted(cps):
        if h > height: break
        have = stored_id(h)
        if have is None: unconfirmed.append(h)
        elif have != cps[h]: conflicts.append((h, cps[h], have))
    return conflicts, unconfirmed


def passed(height: int, cps: dict):
    """The newest checkpoint at or below `height`, as (h, id), or None."""
    hs = [h for h in cps if h <= height]
    return (max(hs), cps[max(hs)]) if hs else None


def ws_window_seconds(params, block_interval) -> int | None:
    """V-106: the weak-subjectivity window in seconds, for the clock check (ConsensusValidator
    ws_window_s). `params`: the chain's AdmissionParams (None: no admission, no window).
    It is the unbonding period in time (`unbond_time`, seconds, V-104), which a network file always
    has. A chain without it (library default 0) falls back to unbond_delay blocks at the network's
    block interval (the block-pace target, not a chain rule)."""
    if params is None: return None
    t = getattr(params, "unbond_time", 0)
    if t: return int(t)
    bi = float(block_interval or 0)
    d = getattr(params, "unbond_delay", None)
    if not d or bi <= 0: return None
    return int(d * bi)
