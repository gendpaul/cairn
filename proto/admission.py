"""
proto.admission — deterministic on-chain validator admission (V-031, Phase X item 1).

The validator set is a pure function of committed state. Nobody (no founder, no operator, no
harness) chooses it:

  1. BOND tx      moves the sender's balance into stake (the sender becomes a candidate).
  2. UNBOND tx    moves stake into an unbonding queue; it returns to the balance only after
                  UNBOND_DELAY blocks, so it stays slashable while its old voting power can matter.
  2b. SETKEY tx   registers the account's consensus key (V-094): the key its node signs votes with,
                  so the funds key can stay offline. In force from the next set change (see below).
  3. At every epoch boundary h (h % epoch == 0), after the block's transactions, every node computes
                  select(candidates) and schedules it effective at h + delay.
  4. The schedule lives in the state trie (covered by the state root, so nodes that disagree on it
     cannot finalize the same block) and is mirrored into the node's height-indexed history
     atomically with the block commit (historical certificate verification).

Selection (deterministic, no randomness):
  - candidates with stake >= min_bond, ranked by (-stake, address); at most max_validators;
  - voting weight: a newcomer's is its stake; an incumbent keeps its weight, lowered at once to its
    stake if the stake fell, raised towards its stake only as far as the entry cap allows (V-103).
    So weight <= stake holds at every boundary, and weight < stake while an increase waits;
  - ENTRY CAP: weight entering in one transition must stay < 1/3 of the new total. Entering weight is
    a newcomer's whole weight AND every incumbent's increase (V-103: before, an incumbent could bond
    any amount and hold all of it one epoch later, because the cap counted only newcomers). RC8 (W-2):
    incumbents' increases come first and share the budget in proportion to their current weight (the
    rest waits for later boundaries), so an increase never raises a holder's share of the weight while
    others still wait; then newcomers in rank order (stake descending, then address), each whole or
    not at all. When the set is
    full, a newcomer takes the place of the lowest-ranked member only if it outranks it AND the cap
    still holds (V-085: newcomers that outbid every member can no longer replace the whole set in one
    step). The cap bounds the speed of change (entering weight < half the old total per transition),
    not where it ends. Only the genesis set is taken uncapped. If no member of the latest set is
    eligible any more, the chain HALTS (RC8, W-1; "halted chain" below) instead of admitting a new set
    uncapped;
  - EXIT LIMIT (V-085): UNBOND txs may lower the voting weight of the most recently scheduled set by
    less than 1/3 of its total within one epoch window; beyond that they are refused until the next
    window. Together with the entry cap, the set can never be swapped out at once, and its last stake
    can never leave (a sole validator can withdraw less than a third per epoch, never everything);
  - CANDIDATE LIST: at most max_candidates (> max_validators). When it is full, a bond takes the place
    of a tombstoned candidate, or of the smallest candidate outside the scheduled set if it outbids it.
    It never pushes a member of the set out of the list (that let newcomers bypass the entry cap and
    take the whole set at once);
  - the exit limit counts only unbonds. Members removed for a jailing or a tombstone, and members
    replaced in a full set, leave without counting (they cannot be refused); so the set has no lower
    bound of overlap with the OLD set, only with the new one (docs/VSET_INVARIANTS.md, O1/O2, W-3).

Supply: bond/unbond/release only move value between balance, stake and the unbonding queue.
Total supply is unchanged (checked by test_admission: supply == sum(bal + stake + unbonding)).

Accountability (V-030, all inside block execution, so every node applies it at the same height):
  - DOUBLE-SIGN: a block may carry evidence (two conflicting signed votes). The penalty is a fraction
    of the offender's PEAK VOTING WEIGHT over the heights its evidence could be from (RC8; it was
    the weight at the infraction), burned from its stake and then from its unbonding queue, so
    unbonding first does not escape it. The key is tombstoned: it never validates again and can be
    punished only once.
    CORRELATED PENALTY (V-107, RC8: after Ethereum's proportional slashing, by inclusion): the base
    fraction (double_sign_bps) burns when the evidence is included. About one evidence window later,
    when no more evidence included near it can arrive, the total becomes min(100 %, max(base,
    corr_mult * S / T)) of that weight, where S is the weight of every validator whose evidence was
    included within the correlation window of this one (itself included) and T the set's total weight
    (see "correlated double-sign penalty" below for the exact rule). Offences at one height always
    fall in one window, whichever evidence of them is included. Until then the offender's stake is
    held: its unbonding entries return to its stake and it cannot unbond.
  - DOWNTIME: every `commit_every`-th block must carry the precommit certificate of the block
    `commit_lag` heights earlier. A validator absent from too many of these in its window is jailed:
    out of the set until it sends an UNJAIL tx after `jail_blocks` AND `jail_time`. No stake is
    burned by default. RC8 (W-4): a proposer chooses which precommits its record carries, so an
    absence stays OPEN for `late_blocks`: any later block in that time may carry the missing precommit
    (block field `late`, checked against the key in force at that height) and the validator counts
    as present; only absences still open at the end count as misses.

Security periods in time as well as blocks (V-104). Nothing makes blocks come every 5 s, so periods
counted only in blocks shrink in real time when blocks come faster. Like Bitcoin's relative lock times
(BIP68, judged by the median time past since BIP113), each period also has a length in seconds of
median time past (proto.blocktime), and the stricter of the two applies:
  - an unbonded amount is released only after unbond_delay blocks (from the unbond) AND unbond_time
    seconds (from the time mark after the set change that stops the amount voting);
  - evidence is refused only when BOTH evidence_max_age blocks and evidence_max_age_time seconds have
    passed since the infraction (its time is read from the time marks, rounded up: in favour of
    accepting);
  - unjail needs jail_blocks AND jail_time.
TIME MARKS: at every height k*epoch + delay the parent's median time past is recorded in a ring of
marks (bounded, see _mark_ring). The mark k is an upper bound of the median time past seen by every
block from (k-1)*epoch + delay + 1 to k*epoch + delay.
Epochs stay in blocks: they are a cadence of set changes, not a protection period. A time parameter
of 0 turns that time condition off (the library default, for tests); a network file always has them
(proto.cairn_node derives missing ones from the block counts and block_interval).
  - A jailed or tombstoned validator leaves the set `delay` blocks later, without waiting for the
    epoch boundary. Other validators' weights do not change.

PROVISIONAL: every parameter is a testnet value, not a mainnet decision.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
import hashlib, re
from . import codec
from . import evidence as evd
from . import blocktime as bt
from .crypto_core import is_address, parse_address, is_consensus_suite

K_CANDS = b"sys:adm:cands"      # sorted list of addresses with stake > 0
K_UNBQ = b"sys:adm:unbq"        # [first pending batch, next batch number] (V-104: FIFO of unbond batches)
K_UNB_B = b"sys:adm:unbb@"       # + str(n % ring) -> [n, unbond_h, release_h, mark k, [[addr, amount], ...]]
K_UNB_OF = b"sys:adm:unbof:"     # + addr -> [[release_h, amount, batch n], ...] ascending
K_UNB_TOT = b"sys:adm:unbtot"    # total amount waiting in the queue
K_VSET = b"sys:adm:vset"        # LEGACY (before the history rings): the whole set history in one value
H_VSET = b"sys:adm:vset"        # history ring of scheduled sets (see "validator-set history" below)
K_PARAMS = b"sys:adm:params"    # the parameters, so the state root commits to them
K_GSUP = b"sys:adm:gsup"        # genesis supply (the issuance schedule derives from it)
K_CHAIN = b"sys:adm:chain"      # chain id (hash of genesis), bound into every vote
K_GINFO = b"sys:adm:genesis"    # [chain id version, network name, genesis message] (V-081)
K_BIDS = b"sys:adm:bids"        # [[height, block id], ...] for the last commit_lag blocks
K_LIVE = b"sys:adm:live"        # {addr: [samples seen, samples missed]} for the current set
K_JAIL = b"sys:adm:jail:"       # + addr -> [jailed until height, tombstoned 0/1, until median time (V-104, 0 = none)]
K_TMARK = b"sys:adm:tmark"      # newest time mark k (V-104); + b"@" + str(k % ring) -> [k, median time past]
K_CORR = b"sys:adm:corr"        # V-107 (RC8 layout): correlation records by inclusion height (see below)
K_BURN = b"sys:adm:burned"      # total burned by slashing
K_LOCK = b"sys:adm:lock:"       # + addr -> [amount, cliff, end] (Unix seconds): genesis stake lock (written at genesis only)
K_EXIT = b"sys:adm:exit"        # [epoch window, voting weight unbonded from the scheduled set in it] (V-085)
K_CKEY = b"sys:adm:ckey:"       # + addr -> address of the consensus key it registered (V-094)
K_HALT = b"sys:adm:halt"        # RC8 (W-1): [height, reason] once no member of the latest set is eligible
K_LATE = b"sys:adm:late"        # RC8 (W-4): open commit records [[record h, target h, block id, [[v, key, w], ...]], ...]
K_VKEYS = b"sys:adm:vkeys"      # LEGACY: the whole key-map history in one value (V-094)
H_VKEYS = b"sys:adm:vkeys"      # history ring of key maps {addr: consensus key address}, beside the sets

KIND_TRANSFER, KIND_BOND, KIND_UNBOND, KIND_UNJAIL = "transfer", "bond", "unbond", "unjail"
KIND_SETKEY = "setkey"
PRECOMMIT_STEP = evd.PRECOMMIT
KINDS = (KIND_TRANSFER, KIND_BOND, KIND_UNBOND, KIND_UNJAIL, KIND_SETKEY)


class AdmissionError(Exception): pass


@dataclass(frozen=True)
class AdmissionParams:
    epoch: int = 100            # blocks between set computations
    delay: int = 2              # set computed at boundary h is effective from h + delay
    min_bond: int = 1_000 * 10**8   # pebbles (1,000 CRN); minimum stake of a candidate (owner decision, V-085)
    max_validators: int = 100   # cap on set size
    unbond_delay: int = 300     # blocks an unbonded amount stays slashable before release
    max_unbonding: int = 7      # pending withdrawals per account
    max_candidates: int = 400   # candidate list size; when full, a newcomer must outbid the smallest non-member
    # accountability (V-030)
    double_sign_bps: int = 500  # penalty, in 1/10000 of the voting weight at the infraction
    evidence_max_age: int = 100 # evidence older than this many blocks is not accepted
    commit_every: int = 10      # every k-th block carries a commit record (1 = every block)
    commit_lag: int = 2         # it certifies the block this many heights earlier
    live_window: int = 100      # commit records per liveness window (per validator)
    min_signed_bps: int = 500   # must appear in at least this fraction of the window (RC8: 5 %, as the Cosmos Hub)
    downtime_bps: int = 0       # stake burned on jailing (default: none, only removal)
    jail_blocks: int = 600      # earliest unjail after this many blocks
    # V-104: the same periods in seconds of median time past; 0 = no time condition (module docstring)
    unbond_time: int = 0            # s from the time mark after the stake stopped voting to its release
    evidence_max_age_time: int = 0  # s after the infraction during which evidence stays acceptable
    jail_time: int = 0              # s after a downtime jailing before unjail
    # V-107: correlated double-sign penalty (Ethereum: PROPORTIONAL_SLASHING_MULTIPLIER = 3). RC8 (S-1):
    # offences correlate by when their evidence is INCLUDED, over a window derived from the evidence
    # window (correlation_window); there is no separate window parameter any more.
    corr_mult: int = 3              # total = min(1, max(base, corr_mult * S / T)) of the weight; 0 = base only
    # RC8 (W-4): blocks after a commit record during which later blocks may still carry the precommits
    # it left out; a miss counts only when that time is over. 0 = off (the library default, for tests;
    # a network file always has it: network_params derives a missing value)
    late_blocks: int = 0

    def validate(self):
        if self.epoch < 2: raise ValueError("epoch must be >= 2")
        if not 1 <= self.delay < self.epoch: raise ValueError("need 1 <= delay < epoch")
        if self.min_bond < 1: raise ValueError("min_bond must be >= 1")
        if self.max_validators < 1: raise ValueError("max_validators must be >= 1")
        if self.max_unbonding < 1: raise ValueError("max_unbonding must be >= 1")
        if self.max_candidates <= self.max_validators:
            # a full list then always holds a candidate outside the set, which a newcomer can outbid
            raise ValueError("max_candidates must be > max_validators")
        if self.evidence_max_age < 1: raise ValueError("evidence_max_age must be >= 1")
        if self.unbond_delay < self.epoch + self.delay + self.evidence_max_age:
            # stake unbonded at u can still vote until u + epoch + delay, and evidence of that vote
            # may arrive evidence_max_age later: it must still be in the queue then
            raise ValueError("unbond_delay must be >= epoch + delay + evidence_max_age")
        for k in ("double_sign_bps", "min_signed_bps", "downtime_bps"):
            if not 0 <= getattr(self, k) <= 10_000: raise ValueError(f"{k} must be in 0..10000")
        if self.commit_every < 1 or self.commit_lag < 1: raise ValueError("commit_every/commit_lag must be >= 1")
        if self.live_window < 1 or self.jail_blocks < 1: raise ValueError("live_window/jail_blocks must be >= 1")
        for k in ("unbond_time", "evidence_max_age_time", "jail_time", "corr_mult"):
            if type(getattr(self, k)) is not int or getattr(self, k) < 0:
                raise ValueError(f"{k} must be a whole number >= 0")
        if type(self.late_blocks) is not int or not 0 <= self.late_blocks <= MAX_LATE_BLOCKS:
            raise ValueError(f"late_blocks must be a whole number in 0..{MAX_LATE_BLOCKS}")
        if self.late_blocks and late_slots(self) > MAX_LATE_SLOTS:
            # the open records live in one state value: (records open at once) x (validators missing)
            raise ValueError(f"late_blocks too long: (late_blocks // commit_every + 1) * max_validators "
                             f"must be at most {MAX_LATE_SLOTS}")
        if self.evidence_max_age_time and self.unbond_time <= self.evidence_max_age_time:
            # V-104, the time form of the rule above. The release clock of an unbonded amount starts
            # at the time mark after the set change that stops it voting: no earlier than the mark of
            # any infraction it can still commit. Evidence of that infraction is then refused before
            # the release. Strictly greater: the median time past may stay equal over several blocks.
            raise ValueError("unbond_time must be > evidence_max_age_time")
        return self

    def to_dict(self): return asdict(self)
    @staticmethod
    def from_dict(d):
        if isinstance(d, dict) and any(k in d for k in RC7_ONLY_FIELDS):
            raise ValueError(RC7_CHAIN_REFUSED)
        return AdmissionParams(**d).validate()


# Parameters added in RC7 (V-104, V-107). A chain whose stored parameters lack them was made by older
# software, with another unbonding-queue layout and other rules: proto.node refuses to open it.
RC7_FIELDS = ("unbond_time", "evidence_max_age_time", "jail_time", "corr_mult")
# RC8 (S-1) removed `corr_window`: the correlated penalty correlates by inclusion over a window derived
# from the evidence window. Parameters that still carry it were written by RC7 software, whose
# correlation records and burns differ: that chain cannot be run by this software.
RC7_ONLY_FIELDS = ("corr_window",)
RC7_CHAIN_REFUSED = ("this chain database was written by RC7 software (its parameters still have "
                     "corr_window); the correlated double-sign penalty changed in RC8 and this software "
                     "cannot run that chain. Relaunch the network (docs/NODE.md, \"Upgrading: correlated "
                     "penalty by inclusion\")")
# Added in RC8 (W-4, released with the halt of W-1 and the pro-rata entry cap of W-2): refused the same way.
RC8_FIELDS = ("late_blocks",)

MAX_LATE_BLOCKS = 1_000         # bounds the votes a node keeps for late precommits (proto.bft_net)
MAX_LATE_SLOTS = 512            # bounds the open absences: the state value (about 100 bytes each) and the
                                # late precommits one block may carry (about 7.5 KB each on the wire)
LATE_RECORDS = 4                # a network file's default: absences stay open for 4 commit records

def late_slots(p) -> int:
    """Most absences open at once: records open at once times validators each can miss. Also the most
    late precommits one block may carry (all open absences, so an honest proposer never falls behind)."""
    return (p.late_blocks // p.commit_every + 1) * p.max_validators

# V-104: a network file's time periods. Each may be stated (whole seconds, > 0); one left out (or 0) is derived
# from its block count and the file's block_interval, rounded so that the derived values always meet
# the rule unbond_time > evidence_max_age_time (unbond and jail times up, the evidence time down). The
# result enters the genesis state, so the chain id commits to the values actually used.
TIME_FIELDS = (("unbond_time", "unbond_delay", "up"), ("evidence_max_age_time", "evidence_max_age", "down"),
               ("jail_time", "jail_blocks", "up"))

def network_params(admission: dict, block_interval) -> AdmissionParams:
    from fractions import Fraction
    if not isinstance(admission, dict): raise ValueError("admission must be an object of parameters")
    if "corr_window" in admission:
        raise ValueError("admission.corr_window was removed in RC8: the correlated double-sign penalty now "
                         "counts offences by when their evidence is included, over a window that follows "
                         "from the evidence window (evidence_max_age + epoch + delay blocks, and "
                         "evidence_max_age_time seconds). Remove the field (docs/NODE.md, \"Upgrading: "
                         "correlated penalty by inclusion\")")
    d = dict(admission)
    base = AdmissionParams(**{k: v for k, v in d.items() if k not in {f for f, _b, _r in TIME_FIELDS}})
    for f, blocks, rnd in TIME_FIELDS:
        if d.get(f, 0) != 0:                     # stated. Left out or 0: derived (a network cannot turn it off)
            if type(d[f]) is not int or d[f] < 1:
                raise ValueError(f"admission.{f} must be a whole number of seconds, at least 1")
            continue
        if isinstance(block_interval, bool) or not isinstance(block_interval, (int, float)) or not block_interval > 0:
            raise ValueError(f"admission.{f} is not stated and cannot be derived: block_interval must be "
                             "a number of seconds above 0")
        x = getattr(base, blocks) * Fraction(str(block_interval))
        d[f] = max(1, -(-x.numerator // x.denominator) if rnd == "up" else x.numerator // x.denominator)
    if not admission.get("unbond_time") and d["unbond_time"] <= d["evidence_max_age_time"]:
        d["unbond_time"] = d["evidence_max_age_time"] + 1        # only with a block_interval below 1 s
    if d.get("late_blocks", 0) != 0:                             # RC8 (W-4): stated, at least 1
        if type(d["late_blocks"]) is not int or d["late_blocks"] < 1:
            raise ValueError("admission.late_blocks must be a whole number of blocks, at least 1")
    else:                    # left out (or 0): the next LATE_RECORDS commit records, as far as
        ce, k = base.commit_every, MAX_LATE_SLOTS // base.max_validators       # MAX_LATE_SLOTS allows
        d["late_blocks"] = min(MAX_LATE_BLOCKS, LATE_RECORDS * ce, (k - 1) * ce + ce - 1) if k else 0
    return AdmissionParams(**d).validate()


# ---- trie helpers (work on State and on an overlay State alike) ----
def _get(state, key, default):
    raw = state.t.get(key)
    return codec.decode(raw) if raw is not None else default

def candidates(state) -> list:  return _get(state, K_CANDS, [])
def _unb_entries(state, addr) -> list: return _get(state, K_UNB_OF + addr.encode(), [])
def unbonding_of(state, addr) -> list:
    """[[release height, amount], ...] (earliest first). With unbond_time the release also waits for
    the time (unbonding_detail)."""
    return [[r, a] for r, a, _n in _unb_entries(state, addr)]
def unbonding_total(state) -> int:     return _get(state, K_UNB_TOT, 0)


# ---- time marks (V-104) ----
MAX_BLOCKS_PER_MTP_SECOND = bt.MTP_WINDOW // 2 + 1     # 6: the median time past rises >= 1 s per 6 blocks

def times_on(p) -> bool: return bool(p.unbond_time or p.evidence_max_age_time)

def _mark_ring(p) -> int:
    """Marks kept. Enough for every block whose evidence the time window can still accept, at the
    fastest pace the chain rules allow (6 blocks per second of median time past), plus rounding."""
    if not times_on(p): return 0
    return MAX_BLOCKS_PER_MTP_SECOND * (p.evidence_max_age_time + 1) // p.epoch + 3

def mark_index(h: int, p) -> int:
    """The first time mark at or after height h (marks are at heights k*epoch + delay)."""
    return max(0, -(-(h - p.delay) // p.epoch))

def marks_last(state) -> int: return _get(state, K_TMARK, -1)

def _mark_key(k, p): return K_TMARK + b"@" + str(k % _mark_ring(p)).encode()

def _mark(state, k, p) -> int:
    e = _get(state, _mark_key(k, p), None)
    if e is None or e[0] != k: raise AdmissionError("time-mark ring is inconsistent")
    return e[1]

def mark_upper(state, k: int, p, now: int) -> int:
    """An upper bound of the median time past at mark k: the mark itself, the oldest one kept if it is
    gone (a later, so larger, value), or `now` if it is not recorded yet."""
    last = marks_last(state)
    if k > last: return now
    return _mark(state, max(k, last - _mark_ring(p) + 1, 0), p)

def _record_mark(state, height, p):
    """end_block: at heights k*epoch + delay, record the parent's median time past."""
    if not times_on(p) or height < p.delay or (height - p.delay) % p.epoch: return
    now = bt.median_time_past(state)
    if now is None: return
    k = (height - p.delay) // p.epoch
    state._w(_mark_key(k, p), codec.encode([k, now]))
    state._w(K_TMARK, codec.encode(k))

def evidence_fresh(state, h: int, height: int, p) -> bool:
    """Whether evidence of an infraction at height h is still within the age limit in the block at
    `height` on this state: within evidence_max_age blocks, OR within evidence_max_age_time seconds by
    the time marks (V-104). Accepting is a suffix of heights, and it only shrinks as the chain grows."""
    if h >= height - p.evidence_max_age: return True
    if not p.evidence_max_age_time: return False
    now = bt.median_time_past(state)
    if now is None: return False
    k, last = mark_index(h, p), marks_last(state)
    if k > last: return True                              # its mark is not written yet: at most `now`
    if k < last - _mark_ring(p) + 1: return False         # older than the kept marks
    return now - _mark(state, k, p) <= p.evidence_max_age_time

def evidence_horizon(state, height: int, p) -> int:
    """The lowest infraction height that evidence (or a commit record) in a block at `height` or later
    can still refer to on this chain. The validator-set history is kept back to it."""
    hz = height - max(p.evidence_max_age, p.commit_lag)
    now = bt.median_time_past(state)
    if not p.evidence_max_age_time or now is None: return hz
    last = marks_last(state)
    lo, hi = max(0, last - _mark_ring(p) + 1), last + 1          # first fresh mark in [lo, last], else last + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if now - _mark(state, mid, p) <= p.evidence_max_age_time: hi = mid
        else: lo = mid + 1
    first = 1 if lo == 0 else (lo - 1) * p.epoch + p.delay + 1
    return min(hz, first)


# ---- validator-set history (bounded per-change cost) ----
# The sets (and, beside them, the consensus-key maps) that evidence and commit records can still refer
# to, plus any set scheduled but not yet in force. Each scheduled entry gets a sequence number s and is
# stored ONCE, in its own keys:
#     <H>:head          [next sequence number, oldest live sequence number, ring size R]
#     <H>@<s % R>       [s, effective height, {addr: value}]
#     <H>#<s % R>       [s, effective height]            (small: searched without decoding the map)
# Effective heights rise strictly with s. A new entry costs one map write plus two small values,
# whatever the window length; a lookup is a binary search over the live sequence numbers.
# Entries older than the evidence horizon stop mattering: the live range starts at the newest entry in
# force at the horizon, and older slots are overwritten as the ring wraps (the trie cannot delete).
# R = max(evidence_max_age, commit_lag) + delay + 1 suffices: entries are written at most one per block,
# so the live ones (the one in force at the horizon, and those effective after it, up to height + delay)
# number at most R, and a new entry only overwrites one that is already dead.
# V-104: with evidence_max_age_time the horizon (evidence_horizon) can lie further back, by at most the
# blocks the kept time marks span, (marks + 1) * epoch; R covers that too. R is only a modulus: keys
# exist for entries actually written.
def _ring_size(p) -> int:
    n = _mark_ring(p) if p.evidence_max_age_time else 0
    return max(p.evidence_max_age, p.commit_lag, (n + 1) * p.epoch if n else 0) + p.delay + 1

def _hk(H, tag, s, R): return H + tag + str(s % R).encode()

def _hist_head(state, H):
    return _get(state, H + b":head", None)

def _hist_eff(state, H, s, R) -> int:
    e = _get(state, _hk(H, b"#", s, R), None)
    if e is None or e[0] != s: raise AdmissionError("validator-set history ring is inconsistent")
    return e[1]

def _hist_entry(state, H, s, R):
    e = _get(state, _hk(H, b"@", s, R), None)
    if e is None or e[0] != s: raise AdmissionError("validator-set history ring is inconsistent")
    return e[1], e[2]

def _hist_search(state, H, head, height):
    """Largest live sequence number whose effective height is <= height, or None."""
    nxt, lo, R = head
    hi = nxt - 1
    if hi < lo or _hist_eff(state, H, lo, R) > height: return None
    while lo < hi:                                   # invariant: eff(lo) <= height
        mid = (lo + hi + 1) // 2
        if _hist_eff(state, H, mid, R) <= height: lo = mid
        else: hi = mid - 1
    return lo

def _hist_at(state, H, height):
    """The map in force at `height`, or None if the live history has none that early."""
    head = _hist_head(state, H)
    if head is None: return None
    s = _hist_search(state, H, head, height)
    return None if s is None else _hist_entry(state, H, s, head[2])[1]

def _hist_latest(state, H):
    """(effective height, map) of the most recently scheduled entry, or None."""
    head = _hist_head(state, H)
    if head is None or head[0] <= head[1]: return None
    return _hist_entry(state, H, head[0] - 1, head[2])

def _hist_since(state, H, after: int) -> list:
    """Live entries with effective height > `after`, oldest first: [[eff, map], ...]."""
    head = _hist_head(state, H)
    if head is None: return []
    nxt, lo, R = head
    s = _hist_search(state, H, head, after)
    first = lo if s is None else s + 1
    return [list(_hist_entry(state, H, i, R)) for i in range(first, nxt)]

def _hist_append(state, H, eff: int, value: dict, horizon: int, p):
    """Schedule `value` from `eff` (> every live effective height), dropping from the live range every
    entry superseded at `horizon` (the newest one in force there stays)."""
    head = _hist_head(state, H)
    if head is None: head = [0, 0, _ring_size(p)]
    nxt, lo, R = head
    if nxt > lo:
        last = _hist_eff(state, H, nxt - 1, R)
        if eff <= last: raise AdmissionError(f"history entry {eff} is not after {last}")
        keep = _hist_search(state, H, head, horizon)
        if keep is not None: lo = keep
    if nxt - lo + 1 > R:                             # cannot happen with one entry per block (above)
        raise AdmissionError("validator-set history ring overflow")
    state._w(_hk(H, b"@", nxt, R), codec.encode([nxt, eff, value]))
    state._w(_hk(H, b"#", nxt, R), codec.encode([nxt, eff]))
    state._w(H + b":head", codec.encode([nxt + 1, lo, R]))

def _hist_all(state, H) -> list:
    head = _hist_head(state, H)
    if head is None: return []
    nxt, lo, R = head
    return [list(_hist_entry(state, H, i, R)) for i in range(lo, nxt)]

def schedule(state) -> list:
    """[[effective_h, {addr: weight}], ...]: every live scheduled set, oldest first. Reads every live
    entry (up to one per epoch of the evidence window): for tests, tools and snapshots, not per block."""
    return _hist_all(state, H_VSET)

def latest_set(state) -> dict:
    """The most recently scheduled set (it may not be in force yet), or {}."""
    e = _hist_latest(state, H_VSET)
    return e[1] if e else {}

def legacy_history(state) -> bool:
    """True for a state written before the history rings (one K_VSET value): this software cannot
    run that chain (docs/NODE.md, "Upgrading: validator-set history storage")."""
    return state.t.get(K_VSET) is not None or state.t.get(K_VKEYS) is not None

def chain_id(state):            return _get(state, K_CHAIN, None)
def genesis_info(state):
    """(version, network name, genesis message) recorded at genesis, or None (chains before V-081)."""
    g = _get(state, K_GINFO, None)
    return tuple(g) if g else None
def stored_params(state):
    d = _get(state, K_PARAMS, None)
    return AdmissionParams.from_dict(d) if d else None
def burned(state) -> int:       return _get(state, K_BURN, 0)
def liveness(state) -> dict:    return _get(state, K_LIVE, {})
def jail_info(state, addr):
    """(jailed until height, tombstoned 0/1)."""
    return tuple(_get(state, K_JAIL + addr.encode(), [0, 0])[:2])
def jail_until_time(state, addr) -> int:
    """V-104: the median time past an unjail also needs (0: none)."""
    j = _get(state, K_JAIL + addr.encode(), [0, 0])
    return j[2] if len(j) > 2 else 0
def is_jailed(state, addr) -> bool:
    until, tomb = jail_info(state, addr)
    return bool(until or tomb)          # `until` stays set until an UNJAIL tx clears it
def _set_jail(state, addr, until, tomb, until_t=0):
    state._w(K_JAIL + addr.encode(), codec.encode([until, tomb, until_t] if until_t else [until, tomb]))

def eligible(state, addr, p, cands=None) -> bool:
    """A candidate that may be selected: in the candidate list, not jailed or tombstoned, and with at
    least min_bond of stake. `cands`: the candidate list as a set, when the caller already read it."""
    if addr not in (cands if cands is not None else set(candidates(state))): return False
    return not is_jailed(state, addr) and state._get_acct(addr)["stake"] >= p.min_bond

# ---- halted chain (RC8, W-1) ----
# When no member of the most recently scheduled set is eligible any more (all tombstoned, jailed, unbonded
# or below min_bond), the chain HALTS: the block that found it records [its height, the reason], and no
# later block is valid (consensus_min.execute_block). Before, the old set kept voting with nothing at stake
# (tombstoned keys cannot be punished again) and the next epoch admitted any min_bond candidate as the
# whole set, past the entry cap. Halting is the honest outcome: the Cosmos SDK also stops when its set
# empties. Only a coordinated release leaves it (docs/UPGRADES.md, "Emergencies").
HALT_NO_ELIGIBLE = "no member of the validator set is eligible any more (tombstoned, jailed, unbonded or below min_bond)"

def halted(state):
    """[height of the halting block, reason] if the chain has halted, else None."""
    return _get(state, K_HALT, None)

# ---- genesis stake locks ----
# A lock is part of the genesis and nothing else can create, change or remove one. It limits only
# UNBOND: the account's stake may not fall below locked_at(lock, now) through an unbond. It does not
# limit validating, rewards (paid to the balance, unlocked), bonding more, or slashing (a burn may take
# stake below the locked amount; the lock then simply leaves nothing to unbond until enough is released).
# Cliff and end are TIMES (Unix seconds), and "now" is the median time past of the parent block
# (proto.blocktime), as for Bitcoin's time-based lock times since BIP113. Block heights would let the
# validators holding most of the stake release a lock early by producing blocks fast; the MTP cannot
# run ahead of the honest validators' clocks by more than about two hours.
def lock_of(state, addr):
    """[amount, cliff, end] of addr's genesis lock (cliff and end in Unix seconds), or None."""
    return _get(state, K_LOCK + addr.encode(), None)

def locked_at(lock, now: int) -> int:
    """Stake still locked at time `now` (an MTP): all of it before `cliff` (and at `cliff`), none from
    `end` on, and in between released evenly per second, rounded so the locked part is never understated."""
    if not lock: return 0
    amount, cliff, end = lock
    if now <= cliff: return amount
    if now >= end: return 0
    span = end - cliff
    return (amount * (end - now) + span - 1) // span

def set_genesis_lock(state, addr: str, amount: int, cliff: int, end: int):
    """Genesis only (proto.node.Node.genesis), after the genesis time is set. Validated so a bad
    network file fails loudly."""
    if not all(type(x) is int for x in (amount, cliff, end)):
        raise ValueError("lock amount, cliff and end must be integers (cliff and end in Unix seconds)")
    if amount <= 0: raise ValueError("lock amount must be positive")
    g = bt.genesis_time(state)
    if g is None: raise ValueError("stake locks need the genesis time")
    if not g <= cliff <= end:
        raise ValueError(f"lock needs genesis_time <= cliff <= end (dates); genesis is {bt.iso(g)}, "
                         f"cliff {bt.iso(cliff)}, end {bt.iso(end)}")
    if lock_of(state, addr) is not None: raise ValueError(f"two locks for {addr}")
    if amount > state._get_acct(addr)["stake"]:
        raise ValueError(f"lock of {amount} exceeds the genesis stake of {addr}")
    state._w(K_LOCK + addr.encode(), codec.encode([amount, cliff, end]))

# ---- consensus keys (V-094) ----
# A validator's account key holds its balance and stake. Signing votes with it put that key on an
# always-online server. An account may instead register a separate CONSENSUS key (SETKEY tx, signed by
# the account key) and run its node with only that key: a compromised server can then misbehave in
# consensus (and be slashed for it) but cannot move funds or unbond.
#   * Registered by address (hash of the public key), like an account; votes carry the public key.
#   * A registration takes effect at the next validator-set change (epoch boundary + delay, or a
#     jailing removal + delay). The key map for the set is written next to the set (K_VKEYS), with
#     the same history, so votes, commit records and evidence of every height are checked against
#     the key in force AT that height. The previous key stays valid for every height before.
#   * No registration (or the account's own address): the account key signs, exactly as before.
#   * Votes and proposals signed with a registered key also sign the validator's address, so a
#     signature can never be relabelled as another validator's vote.
def registered_key(state, addr):
    """The consensus key address `addr` registered (the one the next set change uses), or None."""
    return _get(state, K_CKEY + addr.encode(), None)

def key_schedule(state) -> list:
    """[[effective_h, {validator: consensus key address}], ...]: every live key map (see schedule)."""
    return _hist_all(state, H_VKEYS)

def keys_at(state, height) -> dict:
    """{validator: consensus key address} in force at `height`; a validator not in it signs with its
    account key. Covers the same history as set_at."""
    return _hist_at(state, H_VKEYS, height) or {}

def latest_keys(state) -> dict:
    e = _hist_latest(state, H_VKEYS)
    return e[1] if e else {}

def _set_keys(state, members) -> dict:
    out = {}
    for a in members:
        k = registered_key(state, a)
        if k and k != a: out[a] = k
    return out

def set_genesis_key(state, addr: str, key: str):
    """Genesis only: a genesis account names its consensus key (so no validator needs its funds key on
    a server, from block 1). Enters the state, so the chain id commits to it."""
    for x in (addr, key):
        if not is_address(x): raise ValueError(f"consensus key entry {x!r}: not a valid address")
    if not is_consensus_suite(parse_address(key)[0]):
        raise ValueError(f"consensus key {key}: not a consensus-suite (ML-DSA-44) key")
    if registered_key(state, addr) is not None: raise ValueError(f"two consensus keys for {addr}")
    state._w(K_CKEY + addr.encode(), codec.encode(key))

def set_at(state, height) -> dict:
    """The voting set in force at `height`, from the trie (covers the evidence window)."""
    hit = _hist_at(state, H_VSET, height)
    if hit is None: raise AdmissionError(f"no validator set recorded for height {height}")
    return hit

def _set_cands(state, cands): state._w(K_CANDS, codec.encode(sorted(set(cands))))

# ---- exit limit (V-085) ----
# Window w holds heights w*epoch+1 .. (w+1)*epoch: exactly the unbonds the selection at (w+1)*epoch sees.
def exit_window(height: int, p: "AdmissionParams") -> int: return (height - 1) // p.epoch
def next_exit_window(height: int, p: "AdmissionParams") -> int: return (exit_window(height, p) + 1) * p.epoch + 1

def exit_room(state, height: int, p: "AdmissionParams"):
    """(weight that may still leave the scheduled set in this window, the set, weight already gone)."""
    cur = latest_set(state)
    w, used = _get(state, K_EXIT, [-1, 0])
    if w != exit_window(height, p): used = 0
    return max(0, (sum(cur.values()) + 2) // 3 - 1 - used), cur, used     # used + x < total / 3

def exit_leaving(cur: dict, addr: str, before: int, after: int) -> int:
    """How much an unbond from `before` to `after` stake lowers addr's weight in the set `cur`
    (stake bonded above that weight since the boundary leaves freely)."""
    w = cur.get(addr, 0)
    return max(0, min(before, w) - min(after, w))

# The withdrawal queue (V-104: bounded work per block, release by blocks AND time). The unbonds of one
# block form a BATCH, numbered in order; a ring of batches holds the pending ones (the trie cannot
# delete: a released slot is overwritten with its number only, and slots are reused as the ring
# wraps). Each batch records its release height (unbond height + unbond_delay) and the time mark whose
# median time past starts its release clock: the first mark after the set change that stops the
# unbonded stake voting (mark ceil(u / epoch), at height b + delay for the boundary b >= u). Release
# heights rise with the batch number and marks never fall, so batches mature in order: each block
# reads only the oldest pending batch, and releases at most UNBOND_RELEASES_PER_BLOCK of them.
# Each account also has its own list, capped at max_unbonding, which slashing reads.
UNBOND_RELEASES_PER_BLOCK = 64

def _unb_ring(p) -> int: return 2 * p.unbond_delay     # pending batches; more waits (_queue_room)

def unbond_mark(u: int, p) -> int:
    """The time mark from which an amount unbonded at height u counts its unbond_time."""
    return -(-u // p.epoch)

def _batch_key(n, p): return K_UNB_B + str(n % _unb_ring(p)).encode()

def _batch(state, n, p):
    b = _get(state, _batch_key(n, p), None)
    if b is None or b[0] != n or len(b) < 5: raise AdmissionError("unbonding queue is inconsistent")
    return b

def _queue_room(state, height, p):
    """Raise if an unbond at `height` would need a new batch and the ring is full (only with a backlog
    of about twice unbond_delay blocks that each carried an unbond)."""
    head, nxt = _get(state, K_UNBQ, [0, 0])
    if nxt > head and _batch(state, nxt - 1, p)[1] == height: return
    if nxt - head >= _unb_ring(p):
        raise AdmissionError("the unbonding queue is full; try again in a later block")

def _queue_add(state, addr, height, amount, p):
    head, nxt = _get(state, K_UNBQ, [0, 0])
    b = _batch(state, nxt - 1, p) if nxt > head else None
    if b is None or b[1] != height:
        b = [nxt, height, height + p.unbond_delay, unbond_mark(height, p), []]; nxt += 1
        state._w(K_UNBQ, codec.encode([head, nxt]))
    for e in b[4]:
        if e[0] == addr: e[1] += amount; break
    else: b[4].append([addr, amount])
    state._w(_batch_key(b[0], p), codec.encode(b))
    mine = _unb_entries(state, addr)
    if mine and mine[-1][2] == b[0]: mine[-1][1] += amount            # same block: one entry
    else: mine.append([b[2], amount, b[0]])
    state._w(K_UNB_OF + addr.encode(), codec.encode(mine))
    state._w(K_UNB_TOT, codec.encode(unbonding_total(state) + amount))

def _queue_take(state, addr, n, amount, p):
    """Remove `amount` of addr's entry in batch n (slashing)."""
    mine = [[r, a - (amount if m == n else 0), m] for r, a, m in _unb_entries(state, addr)]
    state._w(K_UNB_OF + addr.encode(), codec.encode([e for e in mine if e[1] > 0]))
    b = _batch(state, n, p)
    b[4] = [[v, a - (amount if v == addr else 0)] for v, a in b[4]]
    b[4] = [e for e in b[4] if e[1] > 0]
    state._w(_batch_key(n, p), codec.encode(b))
    state._w(K_UNB_TOT, codec.encode(unbonding_total(state) - amount))

def batch_due(state, b, height, p, now) -> bool:
    """Whether batch `b` may be released in the block at `height` (`now`: the parent's median time past)."""
    if height < b[2]: return False
    if not p.unbond_time: return True
    return now is not None and now >= mark_upper(state, b[3], p, now) + p.unbond_time

def _queue_release(state, height, p):
    q = _get(state, K_UNBQ, None)
    if not q: return
    head, nxt = q; done = 0; now = bt.median_time_past(state); gone = 0
    while head < nxt and done < UNBOND_RELEASES_PER_BLOCK:
        b = _batch(state, head, p)
        if not batch_due(state, b, height, p, now): break
        for addr, amt in b[4]:
            a = state._get_acct(addr); a["bal"] += amt; state._put_acct(addr, a)
            state._w(K_UNB_OF + addr.encode(),
                     codec.encode([e for e in _unb_entries(state, addr) if e[2] != head]))
            gone += amt
        state._w(_batch_key(head, p), codec.encode([head]))         # released: only its number stays
        head += 1; done += 1
    if done:
        state._w(K_UNBQ, codec.encode([head, nxt]))
        if gone: state._w(K_UNB_TOT, codec.encode(unbonding_total(state) - gone))

def unbonding_detail(state, addr, p) -> list:
    """[{"amount", "height": release height, "not_before": median time past it also needs, or None if
    there is no time condition, "mark_height": where that time is read if it is not known yet}, ...]."""
    out = []
    for rel, amt, n in _unb_entries(state, addr):
        b = _batch(state, n, p); t = None
        if p.unbond_time and b[3] <= marks_last(state):
            t = mark_upper(state, b[3], p, 0) + p.unbond_time
        out.append({"amount": amt, "height": rel, "not_before": t,
                    "mark_height": b[3] * p.epoch + p.delay if p.unbond_time else None})
    return out

def _add_candidate(state, addr, p):
    """Keep the candidate list bounded. When full, a tombstoned candidate (it can never be selected
    again) gives way first; otherwise the smallest-stake candidate outside the most recently scheduled
    set (ties: highest address) is dropped if the newcomer has more stake, and the bond is refused if not.
    Members of that set are never dropped here: only the epoch selection replaces them, under the entry
    cap. (Before, a bond could push members out of the list, and newcomers could then take the whole set
    at the next boundary: the "no incumbent left" case of select.)"""
    c = candidates(state)
    if addr in c: return
    if len(c) >= p.max_candidates:
        rank = lambda x: (-state._get_acct(x)["stake"], x)
        dead = [x for x in c if jail_info(state, x)[1]]
        if dead:
            low = max(dead, key=rank)
        else:
            cur = latest_set(state)
            free =[x for x in c if x not in cur]
            if not free:                         # unreachable while max_candidates > max_validators
                raise AdmissionError(f"candidate list full ({p.max_candidates}) of validators")
            low = max(free, key=rank)
            if state._get_acct(addr)["stake"] <= state._get_acct(low)["stake"]:
                raise AdmissionError(f"candidate list full ({p.max_candidates}): need more than "
                                     f"{state._get_acct(low)['stake']} stake to enter")
        c = [x for x in c if x != low]          # it keeps its stake and may unbond or bond more later
    _set_cands(state, c + [addr])


# ---- transactions ----
def _debit_fee_and_nonce(state, frm, nonce, need_bal, fee, fee_to):
    a = state._get_acct(frm)
    if nonce != a["nonce"] + 1: raise AdmissionError(f"bad nonce {nonce} != {a['nonce'] + 1}")
    if a["bal"] < need_bal + fee: raise AdmissionError("insufficient balance")
    return a

def apply_bond(state, frm, amount, nonce, fee, fee_to, p: AdmissionParams):
    if amount <= 0 or fee < 0: raise AdmissionError("bond amount must be positive")
    a = _debit_fee_and_nonce(state, frm, nonce, amount, fee, fee_to)
    if jail_info(state, frm)[1]: raise AdmissionError("tombstoned for double-signing: cannot bond")
    if a["stake"] + amount < p.min_bond: raise AdmissionError("stake below min_bond")
    a["bal"] -= amount + fee; a["stake"] += amount; a["nonce"] = nonce
    state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    _add_candidate(state, frm, p)

def apply_unbond(state, frm, amount, nonce, fee, fee_to, height, p: AdmissionParams):
    if amount <= 0 or fee < 0: raise AdmissionError("unbond amount must be positive")
    a = _debit_fee_and_nonce(state, frm, nonce, 0, fee, fee_to)
    if amount > a["stake"]: raise AdmissionError("unbond exceeds stake")
    left = a["stake"] - amount
    lk = lock_of(state, frm)
    if lk is not None:
        now = bt.median_time_past(state)                 # the parent's MTP (BIP113): this block's
        if now is None:                                  # txs run before its time joins the window
            raise AdmissionError("stake is locked: this chain records no block times")
        need = locked_at(lk, now)
        if left < need:
            free = max(0, a["stake"] - need)
            when = (f"release starts after {bt.iso(lk[1])}" if now <= lk[1]
                    else f"fully released at {bt.iso(lk[2])}")
            raise AdmissionError(f"stake is locked: {need} must stay bonded at chain time {bt.iso(now)} "
                                 f"(median time past; at most {free} can be unbonded now; {when})")
    if 0 < left < p.min_bond: raise AdmissionError("remaining stake below min_bond (unbond all or less)")
    if left and amount < p.min_bond:
        raise AdmissionError(f"unbond below min_bond ({p.min_bond}); unbond at least that, or everything")
    held = slash_pending(state, frm)
    if held is not None:                                 # V-107: held until the penalty is settled
        raise AdmissionError(f"stake is held until the correlated double-sign penalty for height {held[R_H]} "
                             f"is settled (blocks after {held[R_X] + correlation_window(p)[0]}: when no more "
                             "evidence included near its own can arrive)")
    rel = height + p.unbond_delay
    mine = _unb_entries(state, frm)
    head, nxt = _get(state, K_UNBQ, [0, 0])
    same = bool(mine) and nxt > head and mine[-1][2] == nxt - 1 and _batch(state, nxt - 1, p)[1] == height
    if len(mine) >= p.max_unbonding and not same:
        raise AdmissionError(f"too many pending withdrawals ({p.max_unbonding}); "
                             f"wait for one to be released (next at height {mine[0][0]})")
    _queue_room(state, height, p)
    room, cur, used = exit_room(state, height, p)
    leaving = exit_leaving(cur, frm, a["stake"], left)
    if leaving > room:
        raise AdmissionError(
            f"exit limit: validators may withdraw less than a third of the set's stake "
            f"({sum(cur.values())}) per epoch; {room} can still leave before height "
            f"{next_exit_window(height, p)}, this unbond takes {leaving} out of the set")
    if leaving:
        state._w(K_EXIT, codec.encode([exit_window(height, p), used + leaving]))
    a["bal"] -= fee; a["stake"] = left; a["nonce"] = nonce
    state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    _queue_add(state, frm, height, amount, p)
    if left == 0:
        _set_cands(state, [x for x in candidates(state) if x != frm])


def apply_unjail(state, frm, amount, nonce, fee, fee_to, height, p: AdmissionParams):
    if amount != 0 or fee < 0: raise AdmissionError("unjail carries no amount")
    a = _debit_fee_and_nonce(state, frm, nonce, 0, fee, fee_to)
    until, tomb = jail_info(state, frm)
    if tomb: raise AdmissionError("tombstoned for double-signing: cannot unjail")
    if not until: raise AdmissionError("not jailed")
    if height < until: raise AdmissionError(f"jailed until height {until}")
    until_t = jail_until_time(state, frm)                # V-104: and until a median time past
    if until_t:
        now = bt.median_time_past(state)
        if now is None or now < until_t:
            raise AdmissionError(f"jailed until chain time {bt.iso(until_t)} (median time past; now "
                                 f"{bt.iso(now) if now is not None else 'unknown'})")
    if a["stake"] < p.min_bond: raise AdmissionError("stake below min_bond")
    a["bal"] -= fee; a["nonce"] = nonce; state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    _set_jail(state, frm, 0, 0)


def apply_setkey(state, frm, key, amount, nonce, fee, fee_to, p: AdmissionParams):
    """Register `key` (an address) as frm's consensus key; `frm` itself means "the account key
    again". Any account may register one (before bonding is the recommended order)."""
    if amount != 0 or fee < 0: raise AdmissionError("setkey carries no amount")
    if not is_address(key): raise AdmissionError("setkey: the key must be written as a Cairn address")
    if not is_consensus_suite(parse_address(key)[0]):            # V-099: ML-DSA-44 only
        raise AdmissionError("setkey: the key is not of the consensus signature suite (only ML-DSA-44)")
    a = _debit_fee_and_nonce(state, frm, nonce, 0, fee, fee_to)
    if (registered_key(state, frm) or frm) == key: raise AdmissionError("setkey: this key is already registered")
    a["bal"] -= fee; a["nonce"] = nonce; state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    state._w(K_CKEY + frm.encode(), codec.encode(key))


# ---- accountability (V-030) ----
def burn_bonded(state, addr, amount: int, p: "AdmissionParams") -> int:
    """Burn up to `amount` of addr's bonded value: stake first, then its unbonding entries (latest
    release first). Supply falls by exactly what is burned; nothing is ever minted or paid out."""
    left = max(0, amount)
    a = state._get_acct(addr)
    take = min(left, a["stake"])
    if take:
        a["stake"] -= take; state._put_acct(addr, a); left -= take
        if a["stake"] == 0: _set_cands(state, [x for x in candidates(state) if x != addr])
    for _rel, amt, n in reversed(_unb_entries(state, addr)):
        if not left: break
        t = min(left, amt); _queue_take(state, addr, n, t, p); left -= t
    done = max(0, amount) - left
    if done:
        state._set_supply(state.supply() - done)
        state._w(K_BURN, codec.encode(burned(state) + done))
    return done

def evidence_error(reg, state, ev, height, p: AdmissionParams):
    """None if `ev` may be included in the block at `height` on this state, else the reason."""
    try:
        _check_evidence(reg, state, ev, height, p); return None
    except Exception as e:
        return f"{type(e).__name__}: {e}"

def _check_evidence(reg, state, ev, height, p):
    if not isinstance(ev, dict) or not isinstance(ev.get("a"), dict): raise AdmissionError("evidence: wrong fields")
    h, v = ev["a"].get("h"), ev["a"].get("v")            # cheap state checks before any signature work
    # V-104: within evidence_max_age blocks OR evidence_max_age_time seconds (evidence_fresh)
    if type(h) is not int or not 1 <= h < height or not evidence_fresh(state, h, height, p):
        raise AdmissionError("evidence outside the accepted age")
    vset = set_at(state, h)
    if not isinstance(v, str) or v not in vset: raise AdmissionError("evidence against a non-validator")
    if jail_info(state, v)[1]: raise AdmissionError("already tombstoned")
    evd.check_evidence(reg, ev, chain_id(state), keys_at(state, h))
    return v, vset[v], h, sum(vset.values())

# ---- correlated double-sign penalty (V-107; RC8: correlated by inclusion, S-1/S-3) ----
# Ethereum's proportional slashing, kept integer-only and deterministic. Ethereum adds a slashed
# validator's balance to a vector indexed by the epoch the slashing is PROCESSED in, and about 18 days
# later charges 3 x (sum of the vector, about 36 days of slashings) / (total balance). Cairn does the
# same by inclusion height. RC7 correlated by INFRACTION height, which let a coalition pick, through
# decoy evidence at past heights of its own choice, which height each member was punished for, and so
# split itself into windows of its own (review S-1).
#
# Each offender gets one record in K_CORR (sorted by inclusion height, then address):
#     [addr, h, x, t, tau, w, c, tot_h, tot_x, burned, settled]
#   h      the infraction height of the evidence that was included
#   x      the inclusion height (the block that carried the evidence)
#   t      the median time past the block at x was judged by (0 on a chain without block times)
#   tau    [the time mark at or after x + delay - 1], or [] until it is written (used only with
#          evidence_max_age_time)
#   w      the offender's PEAK voting weight: the largest it had in any set in force from the evidence
#          horizon of x to x - 1 (every height its evidence could have been from). The weight at the
#          height of the evidence that happened to be included would let a decoy pick a smaller one
#   c      its weight in the set in force at x (0 if none)
#   tot_h  the total weight of the set in force at h; tot_x: at x
# Two records e and l, e included no later than l, are CORRELATED if
#     x_l - x_e <= X     or     t_l - tau_e <= evidence_max_age_time   (the second only if that is > 0)
# with X = evidence_max_age + epoch + delay (correlation_window). This covers every pair of offences at
# one height H, whatever evidence of them was included: a member of the set at H was included no
# earlier than H - delay + 1 (else it had left the set by H), and evidence of H is included while it is
# fresh: within evidence_max_age blocks of H (then x_l - x_e <= evidence_max_age + delay - 1), before
# the time mark of H is written (x_l - x_e <= epoch + delay - 2), or within evidence_max_age_time of
# that mark, which is at most tau_e. A decoy is included no later than the real evidence would have
# been, so decoys change nothing.
# A record SETTLES at the first block y with y > x + X and, with evidence_max_age_time, tau known and
# the median time past at y more than evidence_max_age_time after tau: no later record can correlate
# with it. Then, with S = the sum of w over the records correlated with it (itself included) and
#     T = min(tot_h + R(h), tot_x + R(x)),  R(g) = sum of c_j over correlated records j with x_j + delay <= g
# (correlated offenders that had already left the set at g count as if still in it: review S-3), the
# offender's total penalty becomes
#     min(w, max(w * double_sign_bps / 10000, w * corr_mult * S / T))
# and the part not yet burned is burned from what is left of its holdings (held since x). Records stay
# while an unsettled record correlated with them may still count them.
def correlation_window(p) -> tuple:
    """(blocks, seconds) of the correlation window: offences whose evidence is included this close
    count together. Derived from the evidence window, so it covers every offence of one height."""
    return p.evidence_max_age + p.epoch + p.delay, p.evidence_max_age_time

R_ADDR, R_H, R_X, R_T, R_TAU, R_W, R_C, R_TOTH, R_TOTX, R_BURNED, R_SETTLED = range(11)

def slash_pending(state, addr):
    """addr's unsettled correlation record, or None."""
    return next((r for r in _get(state, K_CORR, []) if r[R_ADDR] == addr and not r[R_SETTLED]), None)

def correlation_records(state) -> list: return _get(state, K_CORR, [])

def _hold_for_penalty(state, addr, p):
    """Return addr's unbonding entries to its stake: they stay until the penalty is settled."""
    back = 0
    for _rel, amt, n in _unb_entries(state, addr):
        _queue_take(state, addr, n, amt, p); back += amt
    if back:
        a = state._get_acct(addr); a["stake"] += back; state._put_acct(addr, a)

def correlated(a, b, p) -> bool:
    """Whether records a and b count together (symmetric)."""
    e, l = (a, b) if (a[R_X], a[R_ADDR]) <= (b[R_X], b[R_ADDR]) else (b, a)
    if l[R_X] - e[R_X] <= correlation_window(p)[0]: return True
    return bool(p.evidence_max_age_time) and bool(e[R_TAU]) and l[R_T] - e[R_TAU][0] <= p.evidence_max_age_time

def correlated_target(rec, recs, p) -> int:
    """The total penalty of record `rec` given the records `recs` (integer pebbles)."""
    w = rec[R_W]
    group = [x for x in recs if correlated(x, rec, p)]
    s = sum(x[R_W] for x in group)
    back = lambda g: sum(x[R_C] for x in group if x[R_X] + p.delay <= g)
    total = min(rec[R_TOTH] + back(rec[R_H]), rec[R_TOTX] + back(rec[R_X]))
    base = w * p.double_sign_bps // 10_000
    corr = w * p.corr_mult * s // total if total > 0 else w
    return min(w, max(base, corr))

def _corr_closed(r, height, p, now) -> bool:
    """No record included in a block after `height` can correlate with r."""
    if height <= r[R_X] + correlation_window(p)[0]: return False
    if not p.evidence_max_age_time or now is None: return True
    return bool(r[R_TAU]) and now - r[R_TAU][0] > p.evidence_max_age_time

def _settle_correlated(state, height, p):
    recs = _get(state, K_CORR, None)
    if not recs: return
    changed = False
    now = bt.median_time_past(state)
    if p.evidence_max_age_time:                           # tau: the mark at or after x + delay - 1
        last = marks_last(state)
        for r in recs:
            if not r[R_TAU] and not r[R_SETTLED]:
                k = mark_index(r[R_X] + p.delay - 1, p)
                if k <= last:
                    r[R_TAU] = [mark_upper(state, k, p, now if now is not None else 0)]; changed = True
    for r in recs:                                        # by inclusion height: settles in order
        if r[R_SETTLED]: continue
        if not _corr_closed(r, height, p, now): break
        extra = correlated_target(r, recs, p) - r[R_BURNED]
        if extra > 0: r[R_BURNED] += burn_bonded(state, r[R_ADDR], extra, p)
        r[R_SETTLED] = 1; changed = True
    if changed:
        live = [x for x in recs if not x[R_SETTLED]]
        state._w(K_CORR, codec.encode([x for x in recs if not x[R_SETTLED] or
                                       any(correlated(x, y, p) for y in live)]))

def _sets_between(state, lo: int, hi: int) -> list:
    """Every live set in force at some height in [lo, hi], oldest first."""
    head = _hist_head(state, H_VSET)
    if head is None: return []
    nxt, first, R = head
    s = _hist_search(state, H_VSET, head, lo)
    out = []
    for i in range(first if s is None else s, nxt):
        eff, m = _hist_entry(state, H_VSET, i, R)
        if eff > hi: break
        out.append(m)
    return out

def commit_target(height: int, p: AdmissionParams) -> int:
    """The height whose precommits the block at `height` must record, or 0 if it must carry none."""
    t = height - p.commit_lag
    return t if height % p.commit_every == 0 and t >= 1 else 0

def process_accountability(reg, state, blk, bid: str, p: AdmissionParams) -> set:
    """Apply a block's evidence and commit record. Raises if either is invalid, absent when required
    or present when not. Returns the validators that must now leave the set."""
    out = set(); h = blk.height
    if len(blk.evidence) > evd.MAX_EVIDENCE_PER_BLOCK: raise AdmissionError("too much evidence")
    window = here = None                                 # sets in force since the evidence horizon
    for ev in blk.evidence:
        v, at_w, at, tot_h = _check_evidence(reg, state, ev, h, p)
        if window is None:
            window = _sets_between(state, max(1, evidence_horizon(state, h, p)), h - 1)
            here = set_at(state, h)
        # RC8 (S-1): the peak weight over every height its evidence could be from, not the weight at
        # the height of the evidence that happened to be included (a decoy could pick a smaller one)
        weight = max([at_w] + [m.get(v, 0) for m in window])
        done = burn_bonded(state, v, weight * p.double_sign_bps // 10_000, p)
        _set_jail(state, v, h, 1); out.add(v)            # a repeat in this block now fails the check
        if p.corr_mult:                                  # V-107: the rest once the window is closed
            _hold_for_penalty(state, v, p)
            now = bt.median_time_past(state)
            rec = [v, at, h, now if now is not None else 0, [], weight, here.get(v, 0), tot_h,
                   sum(here.values()), done, 0]
            recs = _get(state, K_CORR, []) + [rec]
            state._w(K_CORR, codec.encode(sorted(recs, key=lambda x: (x[R_X], x[R_ADDR]))))
    # liveness (V-030; RC8 W-4: absences stay open for late_blocks, and later blocks may close them)
    late = getattr(blk, "late", None) or []
    target = commit_target(h, p)
    pend = _get(state, K_LATE, []) if p.late_blocks else []
    if not (late or target or pend):
        if blk.commit: raise AdmissionError("unexpected commit record")
        state._w(K_BIDS, codec.encode((_get(state, K_BIDS, []) + [[h, bid]])[-p.commit_lag:]))
        return out
    live = liveness(state)
    need = -(-p.live_window * p.min_signed_bps // 10_000)              # ceil
    def tally(v, miss, w):
        """One more record for v (a miss or not); jail it if it can no longer reach the minimum."""
        seen, missed = live.get(v, [0, 0])
        seen += 1; missed += miss
        live.pop(v, None)
        if missed > p.live_window - need:                # can no longer reach the minimum
            burn_bonded(state, v, w * p.downtime_bps // 10_000, p)
            now = bt.median_time_past(state)             # V-104: unjail also waits jail_time
            _set_jail(state, v, h + p.jail_blocks, 0,
                      now + p.jail_time if p.jail_time and now is not None else 0); out.add(v)
        elif seen < p.live_window:
            live[v] = [seen, missed]                     # a full window starts afresh
    if late:                                             # 1. precommits earlier records left out
        _check_late(reg, state, late, pend, p)
        for m in late:
            if not is_jailed(state, m["v"]): tally(m["v"], 0, 0)
    if not target:                                       # 2. this block's own record
        if blk.commit: raise AdmissionError("unexpected commit record")
    else:
        want = next((b for x, b in _get(state, K_BIDS, []) if x == target), None)
        vset = set_at(state, target); keys = keys_at(state, target)
        signed = evd.check_commit(reg, blk.commit, target, want, vset, chain_id(state), keys)
        live = {v: c for v, c in live.items() if v in vset and not is_jailed(state, v)}   # the current set
        absent = []
        for v in sorted(vset):
            if is_jailed(state, v): continue             # on its way out: nothing more to count
            if v in signed: tally(v, 0, vset[v])
            elif p.late_blocks: absent.append([v, keys.get(v, ""), vset[v]])
            else: tally(v, 1, vset[v])
        if absent: pend = pend + [[h, target, want, absent]]
    if p.late_blocks:                                    # 3. records whose late time is over: misses
        keep = []
        for e in pend:
            if e[0] + p.late_blocks > h:
                if e[3]: keep.append(e)                  # (one whose absences were all filled closes)
                continue
            for v, _k, w in e[3]:
                if not is_jailed(state, v): tally(v, 1, w)
        enc = codec.encode(keep)
        if state.t.get(K_LATE) != enc and (keep or state.t.get(K_LATE) is not None): state._w(K_LATE, enc)
    state._w(K_LIVE, codec.encode(live))
    state._w(K_BIDS, codec.encode((_get(state, K_BIDS, []) + [[h, bid]])[-p.commit_lag:]))
    return out


def late_pending(state) -> list:
    """RC8 (W-4): the open commit records, oldest first: [[record height, target height, block id,
    [[validator, consensus key address or "", weight], ...]], ...]: who is still counted absent."""
    return _get(state, K_LATE, [])

def _check_late(reg, state, late, pend, p):
    """Raise unless every vote in `late` is a valid precommit for the block an open record certified,
    by a validator that record still counts absent, with the key in force at that height; strictly
    sorted by (height, validator), so none counts twice. Closes each absence it fills (in `pend`)."""
    if not isinstance(late, list) or len(late) > late_slots(p):
        raise AdmissionError("late precommits: not a list, or more than can be open at once")
    by_t = {e[1]: e for e in pend}; prev = None; chain = chain_id(state)
    for m in late:
        if not isinstance(m, dict) or type(m.get("h")) is not int or not isinstance(m.get("v"), str):
            raise AdmissionError("late precommit: wrong fields")
        k = (m["h"], m["v"])
        if prev is not None and k <= prev: raise AdmissionError("late precommits not strictly sorted")
        prev = k
        e = by_t.get(m["h"])
        if e is None: raise AdmissionError(f"late precommit for height {m['h']}: no open commit record")
        hit = next((x for x in e[3] if x[0] == m["v"]), None)
        if hit is None: raise AdmissionError("late precommit of a validator that record does not count absent")
        if m.get("s") != PRECOMMIT_STEP or m.get("b") != e[2]:
            raise AdmissionError("late precommit for another step or block")
        evd.check_vote(reg, m, chain, {hit[0]: hit[1]} if hit[1] else None)
        e[3] = [x for x in e[3] if x[0] != m["v"]]


# ---- set selection ----
def _prorata(w0: dict, want: dict, budget: int) -> dict:
    """RC8 (W-2): share `budget` among incumbents' wanted increases in proportion to their current
    weight `w0` (water-filling: one that wants less than its share gets all it wants, and the rest is
    shared again among the others). Integer shares are rounded down, and the pebbles left over go one
    each to the smallest (then lowest address), so rounding never favours a large holder. Returns
    {addr: increase}; each increase <= want, and the sum <= budget."""
    inc = {}; want = {a: x for a, x in want.items() if x > 0}
    while want and budget > 0:
        tw = sum(w0[a] for a in want)
        small = [a for a in sorted(want) if want[a] * tw <= budget * w0[a]]
        if not small: break
        for a in small:
            inc[a] = want.pop(a); budget -= inc[a]
    if want and budget > 0:              # everyone left wants more than its share
        tw = sum(w0[a] for a in want)
        for a in want: inc[a] = budget * w0[a] // tw
        dust = budget - sum(inc[a] for a in want)          # < len(want); each want > its floor
        for a in sorted(want, key=lambda a: (w0[a], a))[:dust]: inc[a] += 1
    return {a: x for a, x in inc.items() if x > 0}


def select(state, current: dict, p: AdmissionParams) -> dict:
    """The deterministic set function. `current` is the set most recently scheduled ({} at genesis).

    V-103: an incumbent starts from min(stake, its weight in `current`): a fall in stake applies at
    once, so weight never exceeds stake. RC8 (W-2): the incumbents' increases (stake - weight) then
    share the entry budget, the largest B with B * 3 < total + B, IN PROPORTION TO THEIR CURRENT
    WEIGHT (_prorata). Before, increases were granted in rank order, so one large identity took the
    whole budget every epoch while honest top-ups waited, and a minority of the stake could hold most
    of the weight. Now increases cannot raise a holder's share of the weight while others still wait
    (up to one pebble of rounding per member). Then newcomers, in rank order (stake descending, then
    address), each whole if the cap still allows: `came` is all weight that entered, increases and
    newcomers alike, and came * 3 < total holds for the result. Members are ranked by stake, not
    weight: a member whose increase waits is not displaced by a newcomer with less stake.
    Returns {} when `current` is not empty but none of its members is eligible: end_block halts the
    chain then (W-1). Only genesis (`current` empty) takes the ranked set without a cap."""
    stake, ranked = {}, []
    for addr in candidates(state):
        if is_jailed(state, addr): continue
        s = state._get_acct(addr)["stake"]
        if s >= p.min_bond: ranked.append((-s, addr)); stake[addr] = s
    ranked.sort()
    ranked = [addr for _ns, addr in ranked]
    if not current:                  # genesis: no incumbents, so no cap to apply
        return {a: stake[a] for a in ranked[:p.max_validators]}
    stay = [a for a in ranked if a in current][:p.max_validators]
    if not stay:                     # no eligible incumbent: never admit a set uncapped (W-1)
        return {}
    out = {a: min(stake[a], current[a]) for a in stay}
    base = sum(out.values())
    inc = _prorata(dict(out), {a: stake[a] - out[a] for a in out}, (base - 1) // 2)
    for a, x in inc.items(): out[a] += x
    came = sum(inc.values()); total = base + came
    rank = lambda x: (-stake[x], x); blocked = False
    for a in ranked:                 # newcomers, in rank order
        if a in out or a in current or blocked: continue   # incumbents; or nobody further can enter
        w = stake[a]
        if len(out) < p.max_validators:
            if (came + w) * 3 < total + w:
                out[a] = w; inc[a] = w; came += w; total += w
            continue
        # full: take the lowest-ranked member's place, if this newcomer outranks it and the cap holds
        low = max(out, key=rank)
        if rank(a) > rank(low):
            blocked = True           # nobody further down outranks it either
            continue
        came_after = came - inc.get(low, 0) + w
        if came_after * 3 < total - out[low] + w:
            total += w - out[low]; came = came_after
            del out[low]; inc.pop(low, None); out[a] = w; inc[a] = w
    return out


def end_block(state, height: int, p: AdmissionParams, removed=()):
    """Run after a block's transactions and accountability: release matured unbonding, then schedule
    the next set at an epoch boundary, or at once if validators were `removed`. At most one entry per
    block, and the activation delay is constant, so effective heights are strictly increasing.
    RC8 (W-1): at those blocks, if no member of the latest set is eligible any more, the chain halts
    instead (see "halted chain"). Deterministic in (state, height, params)."""
    _record_mark(state, height, p)                               # V-104
    _settle_correlated(state, height, p)                         # V-107: before any release
    _queue_release(state, height, p)
    if height % p.epoch != 0 and not removed:
        return                   # nobody became ineligible but by unbonding, which the exit limit
                                 # keeps below a third of the latest set: someone eligible remains
    current = latest_set(state)
    cands = set(candidates(state))
    if not any(a not in removed and eligible(state, a, p, cands) for a in current):
        state._w(K_HALT, codec.encode([height, HALT_NO_ELIGIBLE]))      # W-1: never hand over the
        return                                                         # set, never vote on unbacked
    if height % p.epoch == 0:
        new = select(state, current, p)
    else:
        new = {a: w for a, w in current.items() if a not in removed}
    if not new: return           # (unreachable: someone eligible remains)
    # keep every set (and key map) that evidence or a commit record can still refer to, plus anything
    # pending; one new entry per change, whatever the window (see "validator-set history" above)
    horizon = evidence_horizon(state, height, p)                 # V-104: blocks or time, the older
    if new != current:
        _hist_append(state, H_VSET, height + p.delay, new, horizon, p)
    keys = _set_keys(state, new)                                 # V-094: rotations apply here
    if keys != latest_keys(state):
        _hist_append(state, H_VKEYS, height + p.delay, keys, horizon, p)


CHAIN_ID_VERSION = "cairn-chain-v2"  # V-081: v1 hashed only an optional tag and the genesis root
NETWORK_NAME_RE = r"[a-z0-9][a-z0-9._-]{0,63}"
MAX_GENESIS_MESSAGE = 256           # characters (Bitcoin's coinbase field allows 100 bytes)


def check_genesis_label(network, message):
    """V-081: a network is identified by its name and its genesis message, as a Bitcoin network is by
    its genesis block (whose coinbase carries a headline). Both are required and enter the chain id,
    so a relaunch with the same allocations but a new name or message is a different chain."""
    if not isinstance(network, str) or not re.fullmatch(NETWORK_NAME_RE, network):
        raise ValueError("network name: 1-64 characters of a-z, 0-9, '.', '_' or '-', starting with a "
                         f"letter or digit (got {network!r})")
    if not isinstance(message, str) or not message.strip():
        raise ValueError("genesis message is required: a short free text unique to this launch "
                         "(for example the date and a news headline), like Bitcoin's genesis coinbase")
    # printable ASCII, one line: the same on every platform and Python version, no look-alike or
    # invisible characters, safe to print in a terminal
    if not all(" " <= c <= "~" for c in message):
        raise ValueError("genesis message must be one line of printable ASCII text (letters, digits, "
                         "spaces and punctuation)")
    if len(message) > MAX_GENESIS_MESSAGE:
        raise ValueError(f"genesis message is longer than {MAX_GENESIS_MESSAGE} characters")


def genesis_set(state, p: AdmissionParams, network: str, message: str) -> dict:
    """At genesis: every genesis stakeholder becomes a candidate; the initial set is the ranked
    selection (no entry cap: there are no incumbents) effective from height 1.

    The chain id (V-081) is sha256(["cairn-chain-v2", network, message, genesis state root]). The root
    commits to the allocations, locks, genesis time (proto.blocktime), parameters and first set, and the network name and genesis
    message are recorded in the state as well. A relaunch must use a new message (and, by convention,
    a new network name), so votes, proposals and transactions signed for the old chain do not count."""
    check_genesis_label(network, message)
    holders = sorted(_genesis_holders(state), key=lambda a: (-state._get_acct(a)["stake"], a))[:p.max_candidates]
    _set_cands(state, holders)
    s = select(state, {}, p)
    if not s: raise ValueError("admission genesis: no account has stake >= min_bond")
    _hist_append(state, H_VSET, 1, s, 0, p)
    keys = _set_keys(state, s)
    if keys: _hist_append(state, H_VKEYS, 1, keys, 0, p)        # V-094: genesis consensus keys
    state._w(K_PARAMS, codec.encode(p.to_dict()))
    state._w(K_GSUP, codec.encode(state.supply()))
    state._w(K_GINFO, codec.encode([CHAIN_ID_VERSION, network, message]))
    state._w(K_CHAIN, codec.encode(hashlib.sha256(
        codec.encode([CHAIN_ID_VERSION, network, message, state.root()])).hexdigest()))
    return s

def _genesis_holders(state):
    from .txmodel import ACCT
    for k, v in sorted(state.t.leaves().items()):
        if k.startswith(ACCT) and codec.decode(v)["stake"] > 0:
            yield k[len(ACCT):].decode()
