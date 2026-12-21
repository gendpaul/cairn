"""
proto.blocktime — block timestamps, with Bitcoin's two rules (chains with on-chain admission).

Every block carries `time`, whole Unix seconds (UTC), chosen by its proposer. It is part of the
block id, so proposals, prevotes and precommits cover it.

  1. CONSENSUS (deterministic, in block execution): a block's time must be greater than the median
     time past (MTP) of its parent: the median of the times of the parent and the blocks before it,
     up to MTP_WINDOW (11) blocks, counting the genesis time while the chain is shorter. This is
     Bitcoin's rule (BIP113 median). The last MTP_WINDOW times live in the state trie (K_TIME), so
     the MTP is covered by the state root and every node computes the same value.
  2. NODE POLICY (local, not a chain rule): a block more than MAX_FUTURE (600 s, ten minutes) ahead
     of this node's clock is NOT YET VALID. It raises BlockFromFuture, which is not "invalid": a
     validator prevotes nil on such a proposal, and a node that receives such a finalized block waits
     and tries again (it never bans the sender). Once the node's clock reaches time - 600 the block
     applies. Bitcoin allows two hours with ten-minute blocks; a BFT chain with five-second blocks
     needs far less, and every bound below shrinks with it (RC8; review finding T-3).
     A time that no clock can make valid (not whole seconds, or past MAX_TIME) is INVALID, not early
     (T-6): check_future refuses it before the future comparison.

Together the two rules bound the MTP: a proposer can push it no further than MAX_FUTURE past the
clocks of the honest validators whose prevotes it needs, and producing blocks fast does not move it
faster than the clock (the median of 11 strictly increasing times advances by at least one second
per six blocks, so a burst of fast blocks reaches the limit after at most 6 x 600 = 3,600 blocks and
then goes no faster than six blocks per second of real time).

Stake locks (proto.admission) are evaluated at the MTP of the parent block, like Bitcoin's
time-based lock times since BIP113: a value no single proposer can push forward. A lock, an
unbonding period or a jail time can end at most about MAX_FUTURE (ten minutes) early by honest
clocks (docs/NODE.md, "Block times", says who can reach that bound).
"""
from __future__ import annotations
import calendar, re, time
from . import codec

K_TIME = b"sys:time:recent"     # times of the last MTP_WINDOW blocks, oldest first (genesis time at genesis)
K_GTIME = b"sys:time:genesis"   # the genesis time (Unix seconds), written at genesis only
MTP_WINDOW = 11                 # blocks in the median (Bitcoin: 11)
MAX_FUTURE = 600                # s a block may be ahead of the node's clock (RC8; Bitcoin: 2 hours)
MAX_TIME = 253402300799         # 9999-12-31T23:59:59Z: the last second an ISO date can name

_ISO = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z")


class BlockFromFuture(Exception):
    """A block that is valid as far as this node can tell, except that its time is more than
    MAX_FUTURE ahead of this node's clock. Not an invalid block: retry it later (`wait`: seconds until
    this node's clock reaches time - MAX_FUTURE)."""
    def __init__(self, height: int, t: int, now: float):
        self.height, self.time, self.now = height, t, now
        self.wait = max(0.0, t - MAX_FUTURE - now)
        super().__init__(f"block {height} has time {iso(t)}, more than {MAX_FUTURE} s ahead of this node's "
                         f"clock ({iso(int(now))}): not valid yet, tried again in {self.wait:.0f} s "
                         "(check this computer's clock if this persists)")


def iso(t: int) -> str:
    """Unix seconds -> 'YYYY-MM-DDTHH:MM:SSZ'."""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(t)))
    except (OverflowError, OSError, ValueError):
        return str(t)


def parse_time(v, what="time") -> int:
    """Unix seconds (an integer) or an ISO-8601 UTC string 'YYYY-MM-DDTHH:MM:SSZ' -> Unix seconds."""
    if type(v) is int:
        t = v
    elif isinstance(v, str):
        m = _ISO.fullmatch(v)
        if not m:
            raise ValueError(f"{what}: {v!r} is not a date written as YYYY-MM-DDTHH:MM:SSZ (UTC)")
        y, mo, d, hh, mi, ss = (int(x) for x in m.groups())
        if not (1 <= mo <= 12 and 1 <= d <= 31 and hh <= 23 and mi <= 59 and ss <= 59):
            raise ValueError(f"{what}: {v!r} is not a valid date and time")
        t = calendar.timegm((y, mo, d, hh, mi, ss, 0, 0, 0))
        if iso(t) != v:                                  # e.g. 2027-02-30: timegm would roll it over
            raise ValueError(f"{what}: {v!r} is not a valid date")
    else:
        raise ValueError(f"{what}: expected Unix seconds (an integer) or a date YYYY-MM-DDTHH:MM:SSZ")
    if not 0 < t <= MAX_TIME:
        raise ValueError(f"{what}: {t} is out of range (1 .. {MAX_TIME})")
    return t


def median(times) -> int:
    """Bitcoin's GetMedianTimePast: sort, take the element at index n // 2."""
    s = sorted(times)
    return s[len(s) // 2]


def recent_times(state):
    raw = state.t.get(K_TIME)
    return codec.decode(raw) if raw is not None else None


def genesis_time(state):
    raw = state.t.get(K_GTIME)
    return codec.decode(raw) if raw is not None else None


def median_time_past(state):
    """The MTP of the newest block applied to `state` (the bound for the next block, and the time at
    which the next block's transactions evaluate locks), or None on a chain without block times."""
    r = recent_times(state)
    return median(r) if r else None


def set_genesis_time(state, t):
    """Genesis only (proto.node.Node.genesis), before the chain id is computed, so the id covers it."""
    t = parse_time(t, "genesis_time")
    if recent_times(state) is not None: raise ValueError("genesis time already set")
    state._w(K_GTIME, codec.encode(t))
    state._w(K_TIME, codec.encode([t]))
    return t


def check_mtp(state, height: int, t) -> int:
    """The consensus rule: `t` must be an integer greater than the MTP. Returns the MTP."""
    if type(t) is not int or not 0 <= t <= MAX_TIME:
        raise ValueError(f"block {height}: time must be whole Unix seconds")
    r = recent_times(state)
    if not r:
        raise ValueError("this chain has no block-time record (created by older software): relaunch it "
                         "(docs/NODE.md, \"Upgrading: block timestamps\")")
    mtp = median(r)
    if t <= mtp:
        raise ValueError(f"block {height}: time {t} ({iso(t)}) is not after the median time past "
                         f"{mtp} ({iso(mtp)}) of the last {len(r)} blocks")
    return mtp


def record_time(state, t: int):
    """After the block's transactions: the block's time joins the window (the oldest leaves)."""
    r = recent_times(state) or []
    state._w(K_TIME, codec.encode((r + [t])[-MTP_WINDOW:]))


def check_future(height: int, t: int, now: float):
    """Node policy: raise BlockFromFuture if `t` is more than MAX_FUTURE ahead of `now`.
    T-6: a time no clock can make valid (not whole Unix seconds in 0 .. MAX_TIME) raises ValueError
    first: such a block is invalid, never "early" (a certified one must not be retried forever)."""
    if type(t) is not int or not 0 <= t <= MAX_TIME:
        raise ValueError(f"block {height}: time must be whole Unix seconds")
    if t > now + MAX_FUTURE:
        raise BlockFromFuture(height, t, now)


def next_time(state, now: float) -> int:
    """A proposer's time: its clock, but at least MTP + 1 (a valid block whatever the clock says)."""
    mtp = median_time_past(state)
    return max(int(now), (mtp + 1) if mtp is not None else 0)
