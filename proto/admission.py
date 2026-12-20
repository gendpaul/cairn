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
  - voting weight = stake at the boundary;
  - ENTRY CAP: stake entering in one transition must stay < 1/3 of the new total, so newcomers
    alone can never hold a blocking third in the epoch they arrive (deferred ones wait, in rank
    order, for later epochs). When the set is full, a newcomer takes the place of the lowest-ranked
    member only if it outranks it AND the cap still holds (V-085: newcomers that outbid every member
    can no longer replace the whole set in one step). If no incumbent remains, the cap cannot apply
    and the ranked set is taken as is;
  - EXIT LIMIT (V-085): UNBOND txs may lower the voting weight of the most recently scheduled set by
    less than 1/3 of its total within one epoch window; beyond that they are refused until the next
    window. Together with the entry cap, the set can never be swapped out at once, and its last stake
    can never leave (a sole validator can withdraw less than a third per epoch, never everything);
  - CANDIDATE LIST: at most max_candidates (> max_validators). When it is full, a bond takes the place
    of a tombstoned candidate, or of the smallest candidate outside the scheduled set if it outbids it.
    It never pushes a member of the set out of the list (that let newcomers bypass the entry cap and
    take the whole set at once);
  - an empty selection never replaces a set (the chain cannot select itself into a halt).

Supply: bond/unbond/release only move value between balance, stake and the unbonding queue.
Total supply is unchanged (checked by test_admission: supply == sum(bal + stake + unbonding)).

Accountability (V-030, all inside block execution, so every node applies it at the same height):
  - DOUBLE-SIGN: a block may carry evidence (two conflicting signed votes). The penalty is a fraction
    of the offender's VOTING WEIGHT AT THE INFRACTION, burned from its stake and then from its
    unbonding queue, so unbonding first does not escape it. The key is tombstoned: it never
    validates again and can be punished only once.
  - DOWNTIME: every `commit_every`-th block must carry the precommit certificate of the block
    `commit_lag` heights earlier. A validator absent from too many of these in its window is jailed:
    out of the set until it sends an UNJAIL tx after `jail_blocks`. No stake is burned by default.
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
K_UNB_SLOT = b"sys:adm:unb@"     # + str(release_h % unbond_delay) -> [[release_h, addr, amount], ...]
K_UNB_OF = b"sys:adm:unbof:"     # + addr -> [[release_h, amount], ...] ascending
K_UNB_TOT = b"sys:adm:unbtot"    # total amount waiting in the queue
K_VSET = b"sys:adm:vset"        # LEGACY (before the history rings): the whole set history in one value
H_VSET = b"sys:adm:vset"        # history ring of scheduled sets (see "validator-set history" below)
K_PARAMS = b"sys:adm:params"    # the parameters, so the state root commits to them
K_GSUP = b"sys:adm:gsup"        # genesis supply (the issuance schedule derives from it)
K_CHAIN = b"sys:adm:chain"      # chain id (hash of genesis), bound into every vote
K_GINFO = b"sys:adm:genesis"    # [chain id version, network name, genesis message] (V-081)
K_BIDS = b"sys:adm:bids"        # [[height, block id], ...] for the last commit_lag blocks
K_LIVE = b"sys:adm:live"        # {addr: [samples seen, samples missed]} for the current set
K_JAIL = b"sys:adm:jail:"       # + addr -> [jailed until height, tombstoned 0/1]
K_BURN = b"sys:adm:burned"      # total burned by slashing
K_LOCK = b"sys:adm:lock:"       # + addr -> [amount, cliff, end] (Unix seconds): genesis stake lock (written at genesis only)
K_EXIT = b"sys:adm:exit"        # [epoch window, voting weight unbonded from the scheduled set in it] (V-085)
K_CKEY = b"sys:adm:ckey:"       # + addr -> address of the consensus key it registered (V-094)
K_VKEYS = b"sys:adm:vkeys"      # LEGACY: the whole key-map history in one value (V-094)
H_VKEYS = b"sys:adm:vkeys"      # history ring of key maps {addr: consensus key address}, beside the sets

KIND_TRANSFER, KIND_BOND, KIND_UNBOND, KIND_UNJAIL = "transfer", "bond", "unbond", "unjail"
KIND_SETKEY = "setkey"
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
    min_signed_bps: int = 1000  # must appear in at least this fraction of the window
    downtime_bps: int = 0       # stake burned on jailing (default: none, only removal)
    jail_blocks: int = 600      # earliest unjail after this many blocks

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
        return self

    def to_dict(self): return asdict(self)
    @staticmethod
    def from_dict(d): return AdmissionParams(**d).validate()


# ---- trie helpers (work on State and on an overlay State alike) ----
def _get(state, key, default):
    raw = state.t.get(key)
    return codec.decode(raw) if raw is not None else default

def candidates(state) -> list:  return _get(state, K_CANDS, [])
def unbonding_of(state, addr) -> list: return _get(state, K_UNB_OF + addr.encode(), [])
def unbonding_total(state) -> int:     return _get(state, K_UNB_TOT, 0)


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
def _ring_size(p) -> int: return max(p.evidence_max_age, p.commit_lag) + p.delay + 1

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
def jail_info(state, addr):     return tuple(_get(state, K_JAIL + addr.encode(), [0, 0]))
def is_jailed(state, addr) -> bool:
    until, tomb = jail_info(state, addr)
    return bool(until or tomb)          # `until` stays set until an UNJAIL tx clears it
def _set_jail(state, addr, until, tomb): state._w(K_JAIL + addr.encode(), codec.encode([until, tomb]))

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

# The withdrawal queue (bounded work per block). Pending release heights lie in (h, h + unbond_delay],
# so they are distinct modulo unbond_delay: a ring of unbond_delay slots holds them, each block touches
# only the slot that matures, and no key is left behind (the trie cannot delete). Each account also has
# its own list, capped at max_unbonding, which slashing reads.
def _slot_key(rel, p): return K_UNB_SLOT + str(rel % p.unbond_delay).encode()

def _queue_add(state, addr, rel, amount, p):
    mine = unbonding_of(state, addr)
    if mine and mine[-1][0] == rel: mine[-1][1] += amount            # same block: one entry
    else: mine.append([rel, amount])
    state._w(K_UNB_OF + addr.encode(), codec.encode(mine))
    slot = _get(state, _slot_key(rel, p), [])
    for e in slot:
        if e[0] == rel and e[1] == addr: e[2] += amount; break
    else: slot.append([rel, addr, amount])
    state._w(_slot_key(rel, p), codec.encode(slot))
    state._w(K_UNB_TOT, codec.encode(unbonding_total(state) + amount))

def _queue_take(state, addr, rel, amount, p):
    """Remove `amount` of addr's entry maturing at `rel` (slashing)."""
    mine = [[r, a - (amount if r == rel else 0)] for r, a in unbonding_of(state, addr)]
    state._w(K_UNB_OF + addr.encode(), codec.encode([e for e in mine if e[1] > 0]))
    slot = [[r, v, a - (amount if (r, v) == (rel, addr) else 0)] for r, v, a in _get(state, _slot_key(rel, p), [])]
    state._w(_slot_key(rel, p), codec.encode([e for e in slot if e[2] > 0]))
    state._w(K_UNB_TOT, codec.encode(unbonding_total(state) - amount))

def _queue_release(state, height, p):
    key = _slot_key(height, p); slot = _get(state, key, [])
    due = [e for e in slot if e[0] == height]
    if not due: return
    for rel, addr, amt in due:
        a = state._get_acct(addr); a["bal"] += amt; state._put_acct(addr, a)
        state._w(K_UNB_OF + addr.encode(),
                 codec.encode([e for e in unbonding_of(state, addr) if e[0] != rel]))
    state._w(key, codec.encode([e for e in slot if e[0] != height]))
    state._w(K_UNB_TOT, codec.encode(unbonding_total(state) - sum(e[2] for e in due)))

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
    rel = height + p.unbond_delay
    mine = unbonding_of(state, frm)
    if len(mine) >= p.max_unbonding and mine[-1][0] != rel:
        raise AdmissionError(f"too many pending withdrawals ({p.max_unbonding}); "
                             f"wait for one to be released (next at height {mine[0][0]})")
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
    _queue_add(state, frm, rel, amount, p)
    if left == 0:
        _set_cands(state, [x for x in candidates(state) if x != frm])


def apply_unjail(state, frm, amount, nonce, fee, fee_to, height, p: AdmissionParams):
    if amount != 0 or fee < 0: raise AdmissionError("unjail carries no amount")
    a = _debit_fee_and_nonce(state, frm, nonce, 0, fee, fee_to)
    until, tomb = jail_info(state, frm)
    if tomb: raise AdmissionError("tombstoned for double-signing: cannot unjail")
    if not until: raise AdmissionError("not jailed")
    if height < until: raise AdmissionError(f"jailed until height {until}")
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
    for rel, amt in reversed(unbonding_of(state, addr)):
        if not left: break
        t = min(left, amt); _queue_take(state, addr, rel, t, p); left -= t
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
    if not isinstance(h, int) or not height - p.evidence_max_age <= h < height:
        raise AdmissionError("evidence outside the accepted age")
    vset = set_at(state, h)
    if not isinstance(v, str) or v not in vset: raise AdmissionError("evidence against a non-validator")
    if jail_info(state, v)[1]: raise AdmissionError("already tombstoned")
    evd.check_evidence(reg, ev, chain_id(state), keys_at(state, h))
    return v, vset[v]

def commit_target(height: int, p: AdmissionParams) -> int:
    """The height whose precommits the block at `height` must record, or 0 if it must carry none."""
    t = height - p.commit_lag
    return t if height % p.commit_every == 0 and t >= 1 else 0

def process_accountability(reg, state, blk, bid: str, p: AdmissionParams) -> set:
    """Apply a block's evidence and commit record. Raises if either is invalid, absent when required
    or present when not. Returns the validators that must now leave the set."""
    out = set(); h = blk.height
    if len(blk.evidence) > evd.MAX_EVIDENCE_PER_BLOCK: raise AdmissionError("too much evidence")
    for ev in blk.evidence:
        v, weight = _check_evidence(reg, state, ev, h, p)
        burn_bonded(state, v, weight * p.double_sign_bps // 10_000, p)
        _set_jail(state, v, h, 1); out.add(v)            # a repeat in this block now fails the check
    target = commit_target(h, p)
    if not target:
        if blk.commit: raise AdmissionError("unexpected commit record")
    else:
        want = next((b for x, b in _get(state, K_BIDS, []) if x == target), None)
        vset = set_at(state, target)
        signed = evd.check_commit(reg, blk.commit, target, want, vset, chain_id(state), keys_at(state, target))
        old = liveness(state); new = {}
        need = -(-p.live_window * p.min_signed_bps // 10_000)          # ceil
        for v in sorted(vset):
            if is_jailed(state, v): continue             # on its way out: nothing more to count
            seen, missed = old.get(v, [0, 0])
            seen += 1; missed += v not in signed
            if missed > p.live_window - need:            # can no longer reach the minimum
                burn_bonded(state, v, vset[v] * p.downtime_bps // 10_000, p)
                _set_jail(state, v, h + p.jail_blocks, 0); out.add(v)
            elif seen < p.live_window:
                new[v] = [seen, missed]                  # a full window starts afresh
        state._w(K_LIVE, codec.encode(new))
    state._w(K_BIDS, codec.encode((_get(state, K_BIDS, []) + [[h, bid]])[-p.commit_lag:]))
    return out


# ---- set selection ----
def select(state, current: dict, p: AdmissionParams) -> dict:
    """The deterministic set function. `current` is the set most recently scheduled."""
    ranked = []
    for addr in candidates(state):
        if is_jailed(state, addr): continue
        s = state._get_acct(addr)["stake"]
        if s >= p.min_bond: ranked.append((-s, addr))
    ranked.sort()
    ranked = [(addr, -ns) for ns, addr in ranked]
    stay = [(a, w) for a, w in ranked if a in current][:p.max_validators]
    if not stay:
        return dict(ranked[:p.max_validators])     # no incumbent left: the cap cannot apply (documented)
    out = dict(stay); entering = set()
    for a, w in ranked:              # rank order
        if a in current: continue
        came = sum(out[x] for x in entering)
        if len(out) < p.max_validators:
            if (came + w) * 3 < sum(out.values()) + w:
                out[a] = w; entering.add(a)
            continue
        # full: take the lowest-ranked member's place, if this newcomer outranks it and the cap holds
        low = max(out, key=lambda x: (-out[x], x))
        if (-w, a) > (-out[low], low): break        # nobody further down outranks it either
        came_after = came - (out[low] if low in entering else 0) + w
        if came_after * 3 < sum(out.values()) - out[low] + w:
            del out[low]; entering.discard(low); out[a] = w; entering.add(a)
    return out


def end_block(state, height: int, p: AdmissionParams, removed=()):
    """Run after a block's transactions and accountability: release matured unbonding, then schedule
    the next set at an epoch boundary, or at once if validators were `removed`. At most one entry per
    block, and the activation delay is constant, so effective heights are strictly increasing.
    Deterministic in (state, height, params)."""
    _queue_release(state, height, p)
    if height % p.epoch != 0 and not removed:
        return
    current = latest_set(state)
    if height % p.epoch == 0:
        new = select(state, current, p)
    else:
        new = {a: w for a, w in current.items() if a not in removed}
    if not new: return
    # keep every set (and key map) that evidence or a commit record can still refer to, plus anything
    # pending; one new entry per change, whatever the window (see "validator-set history" above)
    horizon = height - max(p.evidence_max_age, p.commit_lag)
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
