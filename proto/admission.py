"""
proto.admission — deterministic on-chain validator admission (V-031, Phase X item 1).

The validator set is a pure function of committed state. Nobody (no founder, no operator, no
harness) chooses it:

  1. BOND tx      moves the sender's balance into stake (the sender becomes a candidate).
  2. UNBOND tx    moves stake into an unbonding queue; it returns to the balance only after
                  UNBOND_DELAY blocks, so it stays slashable while its old voting power can matter.
  3. At every epoch boundary h (h % epoch == 0), after the block's transactions, every node computes
                  select(candidates) and schedules it effective at h + delay.
  4. The schedule lives in the state trie (covered by the state root, so nodes that disagree on it
     cannot finalize the same block) and is mirrored into the node's height-indexed history
     atomically with the block commit (historical certificate verification).

Selection (deterministic, no randomness):
  - candidates with stake >= min_bond, ranked by (-stake, address); top max_validators;
  - voting weight = stake at the boundary;
  - ENTRY CAP: stake entering in one transition must stay < 1/3 of the new total, so newcomers
    alone can never hold a blocking third in the epoch they arrive (deferred ones wait, in rank
    order, for later epochs). If no incumbent remains, the cap cannot apply and the ranked set is
    taken as is;
  - an empty selection never replaces a set (the chain cannot select itself into a halt).

Supply: bond/unbond/release only move value between balance, stake and the unbonding queue.
Total supply is unchanged (checked by test_admission: supply == sum(bal + stake + unbonding)).

PROVISIONAL: every parameter is a testnet value, not a mainnet decision.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from . import codec

K_CANDS = b"sys:adm:cands"      # sorted list of addresses with stake > 0
K_UNB = b"sys:adm:unb"          # [[release_h, addr, amount], ...] in release order
K_VSET = b"sys:adm:vset"        # [[effective_h, {addr: weight}], ...] (current + pending only)

KIND_TRANSFER, KIND_BOND, KIND_UNBOND = "transfer", "bond", "unbond"
KINDS = (KIND_TRANSFER, KIND_BOND, KIND_UNBOND)


class AdmissionError(Exception): pass


@dataclass(frozen=True)
class AdmissionParams:
    epoch: int = 100            # blocks between set computations
    delay: int = 2              # set computed at boundary h is effective from h + delay
    min_bond: int = 100         # pebbles; minimum stake of a candidate (bounds the candidate list)
    max_validators: int = 100   # cap on set size
    unbond_delay: int = 300     # blocks an unbonded amount stays slashable before release

    def validate(self):
        if self.epoch < 2: raise ValueError("epoch must be >= 2")
        if not 1 <= self.delay < self.epoch: raise ValueError("need 1 <= delay < epoch")
        if self.min_bond < 1: raise ValueError("min_bond must be >= 1")
        if self.max_validators < 1: raise ValueError("max_validators must be >= 1")
        if self.unbond_delay < self.epoch + self.delay:
            raise ValueError("unbond_delay must be >= epoch + delay (stake must stay slashable "
                             "for as long as its voting weight can be in force)")
        return self

    def to_dict(self): return asdict(self)
    @staticmethod
    def from_dict(d): return AdmissionParams(**d).validate()


# ---- trie helpers (work on State and on an overlay State alike) ----
def _get(state, key, default):
    raw = state.t.get(key)
    return codec.decode(raw) if raw is not None else default

def candidates(state) -> list:  return _get(state, K_CANDS, [])
def unbonding(state) -> list:   return _get(state, K_UNB, [])
def schedule(state) -> list:    return _get(state, K_VSET, [])

def unbonding_total(state) -> int:
    return sum(a for _h, _v, a in unbonding(state))

def _set_cands(state, cands): state._w(K_CANDS, codec.encode(sorted(set(cands))))


# ---- transactions ----
def _debit_fee_and_nonce(state, frm, nonce, need_bal, fee, fee_to):
    a = state._get_acct(frm)
    if nonce != a["nonce"] + 1: raise AdmissionError(f"bad nonce {nonce} != {a['nonce'] + 1}")
    if a["bal"] < need_bal + fee: raise AdmissionError("insufficient balance")
    return a

def apply_bond(state, frm, amount, nonce, fee, fee_to, p: AdmissionParams):
    if amount <= 0 or fee < 0: raise AdmissionError("bond amount must be positive")
    a = _debit_fee_and_nonce(state, frm, nonce, amount, fee, fee_to)
    if a["stake"] + amount < p.min_bond: raise AdmissionError("stake below min_bond")
    a["bal"] -= amount + fee; a["stake"] += amount; a["nonce"] = nonce
    state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    c = candidates(state)
    if frm not in c: _set_cands(state, c + [frm])

def apply_unbond(state, frm, amount, nonce, fee, fee_to, height, p: AdmissionParams):
    if amount <= 0 or fee < 0: raise AdmissionError("unbond amount must be positive")
    a = _debit_fee_and_nonce(state, frm, nonce, 0, fee, fee_to)
    if amount > a["stake"]: raise AdmissionError("unbond exceeds stake")
    left = a["stake"] - amount
    if 0 < left < p.min_bond: raise AdmissionError("remaining stake below min_bond (unbond all or less)")
    a["bal"] -= fee; a["stake"] = left; a["nonce"] = nonce
    state._put_acct(frm, a)
    if fee:
        f = state._get_acct(fee_to); f["bal"] += fee; state._put_acct(fee_to, f)
    state._w(K_UNB, codec.encode(unbonding(state) + [[height + p.unbond_delay, frm, amount]]))
    if left == 0:
        _set_cands(state, [x for x in candidates(state) if x != frm])


# ---- set selection ----
def select(state, current: dict, p: AdmissionParams) -> dict:
    """The deterministic set function. `current` is the set most recently scheduled."""
    ranked = []
    for addr in candidates(state):
        s = state._get_acct(addr)["stake"]
        if s >= p.min_bond: ranked.append((-s, addr))
    ranked.sort()
    chosen = [(addr, -ns) for ns, addr in ranked[:p.max_validators]]
    base = {a: w for a, w in chosen if a in current}
    if not base:
        return dict(chosen)          # no incumbent left: the cap cannot apply (documented)
    out = dict(base); entering = 0
    for a, w in chosen:              # rank order
        if a in base: continue
        if (entering + w) * 3 < sum(out.values()) + w:
            out[a] = w; entering += w
    return out


def end_block(state, height: int, p: AdmissionParams):
    """Run after a block's transactions: release matured unbonding, then (at an epoch boundary)
    schedule the next set. Deterministic in (state, height, params)."""
    q = unbonding(state)
    if q and q[0][0] <= height:
        keep = []
        for rel, addr, amt in q:
            if rel <= height:
                a = state._get_acct(addr); a["bal"] += amt; state._put_acct(addr, a)
            else:
                keep.append([rel, addr, amt])
        state._w(K_UNB, codec.encode(keep))
    if height % p.epoch == 0:
        sched = schedule(state)
        current = sched[-1][1] if sched else {}
        new = select(state, current, p)
        if new and new != current:
            eff = height + p.delay
            live = [e for e in sched if e[0] > height] or sched[-1:]   # keep the set in force + pending
            state._w(K_VSET, codec.encode(live[-1:] + [[eff, new]]))


def genesis_set(state, p: AdmissionParams) -> dict:
    """At genesis: every genesis stakeholder becomes a candidate; the initial set is the ranked
    selection (no entry cap: there are no incumbents) effective from height 1."""
    holders = [k for k in _genesis_holders(state)]
    _set_cands(state, holders)
    s = select(state, {}, p)
    if not s: raise ValueError("admission genesis: no account has stake >= min_bond")
    state._w(K_VSET, codec.encode([[1, s]]))
    return s

def _genesis_holders(state):
    from .txmodel import ACCT
    for k, v in sorted(state.t.leaves().items()):
        if k.startswith(ACCT) and codec.decode(v)["stake"] > 0:
            yield k[len(ACCT):].decode()
