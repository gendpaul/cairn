"""
proto.bft — Tendermint-style BFT consensus engine (M-bft), deterministic & message-driven.

ISOLATED PROTOTYPE. An established, independently-studied protocol (Tendermint/
tendermint-core lineage) — NOT a novel consensus invention (directive §4). Deterministic
proposer selection (round-robin); NO randomness beacon in the initial consensus.

Single-height engine with rounds; the chain repeats it per height. Pure state machine
driven by injected proposals/votes/timeouts, so safety & liveness are testable without
real time. Stake-weighted 2/3 quorums. Locking rules, quorum certificates (QCs), round
changes, equivocation detection, persistent vote state (serializable), restart safety.

Safety: no two correct validators commit different blocks at the same height, if < 1/3
stake is Byzantine. Liveness: commits proceed if > 2/3 stake is correct & communicating.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import hashlib

PROPOSE, PREVOTE, PRECOMMIT, COMMIT = "propose", "prevote", "precommit", "commit"
NIL = None


def vset_id(stakes: dict) -> str:
    """Validator-set context identifier: binds a QC to the exact set+stake it was formed under."""
    s = ";".join(f"{v}={stakes[v]}" for v in sorted(stakes))
    return hashlib.sha256(s.encode()).hexdigest()[:16]


_PHI64 = 0x9E3779B97F4A7C15                  # 2^64 / golden ratio

def weighted_proposer(stakes: dict, k: int) -> str:
    """Stake-weighted deterministic proposer for slot k = height + round (V-056).
    The golden-ratio sequence k*phi mod 1 is evenly spread, so over any run of N slots a validator
    gets its stake share of them to within a few slots. There is no randomness to grind, and it is
    stateless (nothing to sync). Consecutive slots are 0.382 of the stake apart, so a validator below
    that share is never the proposer of two consecutive rounds."""
    total = sum(stakes.values())
    if total <= 0: raise ValueError("empty validator set")
    x = (((k * _PHI64) & 0xFFFFFFFFFFFFFFFF) * total) >> 64
    for v in sorted(stakes):
        x -= stakes[v]
        if x < 0: return v
    raise AssertionError("unreachable")


@dataclass(frozen=True)
class QC:
    """Prevote quorum certificate: evidence that >2/3 stake prevoted `block_hash` at `round`.
    Binds height, round, block id and validator-set context (V-022). `voters` is the set of
    validators; at the network layer each carries a verified signature (see bft_net)."""
    height: int; round: int; block_hash: str; vset: str; voters: tuple

@dataclass(frozen=True)
class Proposal:
    height: int; round: int; block_hash: str; proposer: str; valid_round: int = -1
    qc: QC | None = None                     # REQUIRED evidence when valid_round >= 0 (V-022)

@dataclass(frozen=True)
class Vote:
    height: int; round: int; step: str; block_hash: str | None; validator: str


class Engine:
    """One validator's consensus state machine for a single height."""
    def __init__(self, me: str, height: int, stakes: dict[str, int], weighted: bool = False):
        self.me = me; self.height = height; self.stakes = dict(stakes)
        self.weighted = weighted             # stake-weighted proposer slots (chains with admission)
        self.total = sum(stakes.values()); self.vset = vset_id(self.stakes)
        self.round = 0; self.step = PROPOSE
        self.locked_value = NIL; self.locked_round = -1
        self.valid_value = NIL; self.valid_round = -1
        self.decision: str | None = None
        self.prevotes: dict[int, dict[str, str | None]] = {}      # round -> {validator: hash|NIL}
        self.precommits: dict[int, dict[str, str | None]] = {}
        self.proposals: dict[int, Proposal] = {}
        self._prop_sigok: dict = {}                                # round -> sig_ok for that proposal
        self._prop_valid: dict = {}                                # round -> valid(v) of that proposal (V-052)
        self.equivocations: list = []
        self.outbox: list = []                                     # messages to broadcast

    # ---- quorum helpers ----
    def _stake(self, voters): return sum(self.stakes.get(v, 0) for v in voters)
    def _two_thirds(self, s): return s * 3 > self.total * 2     # STRICTLY > 2/3 (safety: quorums must overlap in >1/3)

    def proposer(self, rnd: int) -> str:
        if self.weighted: return weighted_proposer(self.stakes, self.height + rnd)
        vs = sorted(self.stakes)
        return vs[(self.height + rnd) % len(vs)]

    def _record(self, store, v: Vote):
        d = store.setdefault(v.round, {})
        if v.validator in d and d[v.validator] != v.block_hash:
            self.equivocations.append((v.validator, v.height, v.round, v.step, d[v.validator], v.block_hash))
            return False                                          # equivocation: ignore 2nd
        d[v.validator] = v.block_hash
        return True

    # ---- round lifecycle ----
    def start_round(self, rnd: int):
        self.round = rnd; self.step = PROPOSE
        if self.proposer(rnd) == self.me:
            # propose locked value if any, else a fresh block (hash provided by caller via propose())
            return  # driver calls propose()
        # V-035 ROOT CAUSE FIX. Tendermint's upon-rules are evaluated over ALL messages received,
        # not only at the instant a message arrives. Round changes fire on each node's own timer,
        # so the round-r proposer (which proposes the moment it enters r) routinely reaches peers
        # still in round r-1. Those peers stored the proposal but, on entering r, ignored it,
        # waited out the propose timeout and prevoted NIL -> every round >= 1 failed. With one
        # proposer dead, each of its heights needs round >= 1, so liveness collapsed.
        p = self.proposals.get(rnd)
        if p is not None:
            self._enter_prevote_on_proposal(p, self._prop_sigok.get(rnd), self._prop_valid.get(rnd, True))
        else:
            self._check_quorums()      # votes already received for this round may now apply

    # ---- quorum certificates (V-022) ----
    def build_qc(self, rnd: int, bh: str) -> QC | None:
        """Assemble a prevote QC from recorded prevotes for `bh` at `rnd` (dedup by validator)."""
        voters = tuple(sorted(v for v, h in self.prevotes.get(rnd, {}).items() if h == bh))
        if not voters or not self._two_thirds(self._stake(voters)):
            return None
        return QC(self.height, rnd, bh, self.vset, voters)

    def verify_qc(self, qc, expect_bh: str, expect_round: int,
                  sig_ok=None) -> bool:
        """Independently verify a prevote QC (V-022). `sig_ok(validator)` optionally checks that
        this validator's signed prevote for (height, round, bh) was cryptographically valid
        (supplied by the network layer). Returns True only if the QC genuinely justifies unlock."""
        if qc is None: return False
        if qc.height != self.height: return False          # cross-height certificate
        if qc.round != expect_round: return False          # must match the claimed valid_round
        if qc.block_hash != expect_bh: return False        # must certify the proposed block
        if qc.vset != self.vset: return False              # correct validator-set context
        voters = set(qc.voters)                            # dedup: duplicates can't inflate weight
        if any(v not in self.stakes for v in voters): return False   # only real validators
        if sig_ok is not None and not all(sig_ok(v) for v in voters): return False
        return self._two_thirds(self._stake(voters))       # STRICTLY > 2/3

    def propose(self, block_hash: str, have=None):
        """`have(bh)`: the driver holds block `bh` and can send it (None: any). A valid value whose block
        the driver does not hold cannot be proposed again; `block_hash` is proposed instead."""
        if self.proposer(self.round) != self.me or self.step != PROPOSE:
            return
        # Tendermint: re-propose the valid_value (with its valid_round + QC evidence) if we have one.
        vr = -1; bh = block_hash; qc = None
        if self.valid_value is not NIL and self.valid_round >= 0 and (have is None or have(self.valid_value)):
            qc = self.build_qc(self.valid_round, self.valid_value)
            if qc is not None:                             # else: cannot back the claim -> propose fresh
                vr = self.valid_round; bh = self.valid_value
        p = Proposal(self.height, self.round, bh, self.me, vr, qc)
        self.proposals[self.round] = p
        self.outbox.append(p)
        self._enter_prevote_on_proposal(p)

    def on_proposal(self, p: Proposal, sig_ok=None, valid: bool = True):
        """`valid`: the block-validity predicate valid(v) evaluated by the caller (V-052). An
        invalid proposal is still recorded (equivocation detection) but is never prevoted."""
        if p.height != self.height: return
        if type(p.round) is not int or p.round < 0 or type(p.valid_round) is not int: return   # V-064
        if p.proposer != self.proposer(p.round): return          # wrong proposer -> ignore
        if p.round in self.proposals and self.proposals[p.round].block_hash != p.block_hash:
            self.equivocations.append(("proposer", p.proposer, p.round, self.proposals[p.round].block_hash, p.block_hash))
            return                                                # conflicting proposal -> ignore 2nd
        self.proposals[p.round] = p
        self._prop_sigok[p.round] = sig_ok   # keep QC-verification context for a deferred prevote
        self._prop_valid[p.round] = bool(valid)
        if self.round == p.round and self.step == PROPOSE:
            self._enter_prevote_on_proposal(p, sig_ok, valid)

    def _enter_prevote_on_proposal(self, p: Proposal, sig_ok=None, valid: bool = True):
        # Tendermint prevote rule (V-022-hardened): prevote the proposal iff
        #   (a) we are not locked, or locked on the same value; OR
        #   (b) the proposer claims valid_round vr >= our locked_round AND provides a VERIFIED
        #       prevote QC proving >2/3 prevoted this block at round vr.
        # An unsupported/forged/stale/cross-round valid_round claim does NOT unlock us.
        # V-052: Tendermint requires valid(v) for every prevote on a value. Without it a single
        # inexecutable block could be finalized and halt every node at that height forever.
        if not valid:
            vote_val = NIL
        elif self.locked_value is NIL or self.locked_value == p.block_hash:
            vote_val = p.block_hash
        elif (p.valid_round >= 0 and p.valid_round >= self.locked_round
              and self.verify_qc(p.qc, p.block_hash, p.valid_round, sig_ok)):
            vote_val = p.block_hash                              # QC-justified unlock
        else:
            vote_val = NIL                                       # no valid evidence -> prevote NIL
        self.step = PREVOTE
        self._broadcast_vote(PREVOTE, vote_val)
        self._check_quorums()          # a validator whose own vote meets quorum must notice

    def on_timeout(self, step: str):
        if step == PROPOSE and self.step == PROPOSE:
            self.step = PREVOTE; self._broadcast_vote(PREVOTE, NIL); self._check_quorums()   # no proposal -> prevote NIL
        elif step == PREVOTE and self.step == PREVOTE:
            self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, NIL); self._check_quorums()
        elif step == PRECOMMIT and self.step == PRECOMMIT:
            # round change. Guarded like the other steps: a STALE precommit timeout (the engine
            # already left this round via round-skip / NIL fast-advance) must not skip a round.
            self.start_round(self.round + 1)

    def _broadcast_vote(self, step, val):
        v = Vote(self.height, self.round, step, val, self.me)
        store = self.prevotes if step == PREVOTE else self.precommits
        self._record(store, v); self.outbox.append(v)

    def _round_voter_stake(self, rnd: int) -> int:
        """Stake of DISTINCT validators that have cast any vote (prevote or precommit) at `rnd`."""
        voters = set(self.prevotes.get(rnd, {})) | set(self.precommits.get(rnd, {}))
        return self._stake(voters)

    def _maybe_skip_round(self) -> bool:
        """Tendermint round-skip (liveness under partial synchrony): if > 1/3 stake has voted in
        some round r' > the current round, jump to the HIGHEST such r'. Without this, validators
        whose rounds drift apart (after any failed round, e.g. an absent proposer) never re-align
        and liveness is lost even with a correct > 2/3 majority (root cause of V-035). Jumping
        forward is safety-preserving: it only abandons the current round (committing nothing) and
        preserves locked_value/locked_round, so the locking rules still bind."""
        cand = [r for r in (set(self.prevotes) | set(self.precommits))
                if r > self.round and self._round_voter_stake(r) * 3 > self.total]
        if not cand:
            return False
        target = max(cand)
        if target > self.round:
            self.start_round(target)          # round/step reset; locked_* preserved
            return True
        return False

    def on_vote(self, v: Vote):
        if v.height != self.height: return
        if type(v.round) is not int or v.round < 0: return   # V-064: a non-integer round broke every tally
        store = self.prevotes if v.step == PREVOTE else self.precommits
        if not self._record(store, v): return
        if v.round > self.round:
            self._maybe_skip_round()          # re-synchronize to the round peers have reached
        self._check_quorums()

    def _check_quorums(self):
        # 2/3 prevotes for a value in current round -> lock + precommit
        pv = self.prevotes.get(self.round, {})
        by_val = {}
        for val, voters in self._group(pv).items(): by_val[val] = voters
        for val, voters in by_val.items():
            if val is NIL or not self._two_thirds(self._stake(voters)):
                continue
            # Tendermint sets the valid value on a prevote quorum in ANY step from prevote on (U-2): a
            # validator that timed into precommit before the quorum reached it still learns the value
            # (and its certificate) to propose next, which is what releases validators locked on it.
            if self.step in (PREVOTE, PRECOMMIT) and self.round > self.valid_round:
                self.valid_value = val; self.valid_round = self.round
            if self.step == PREVOTE:
                self.locked_value = val; self.locked_round = self.round
                self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, val)
        # 2/3 prevotes for NIL -> precommit NIL
        nil_voters = [v for v, h in pv.items() if h is NIL]
        if self._two_thirds(self._stake(nil_voters)) and self.step == PREVOTE:
            self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, NIL)
        # >2/3 precommits for a value in ANY round -> COMMIT (decision). Tendermint's decision rule
        # is not restricted to the current round: a node that timed into round r+1 just as the
        # others committed in round r must still decide. Safe: a >2/3 precommit quorum for v at
        # any round is exactly a decision under the locking rules.
        if self.decision is None:
            for rnd in sorted(self.precommits):
                for val, voters in self._group(self.precommits[rnd]).items():
                    if val is not NIL and self._two_thirds(self._stake(voters)):
                        self.decision = val; self.step = COMMIT
                        return
        # >2/3 precommits for NIL in the CURRENT round -> advance to the next round immediately
        # instead of idling until the precommit timeout. Safe: with >2/3 of stake precommitted NIL,
        # the remaining <1/3 cannot form a >2/3 precommit quorum for any value in this round, so
        # nothing can be decided here. Halves the cost of an absent proposer (V-035 benchmarks).
        if self.decision is None and self.step == PRECOMMIT:
            pc_nil = [v for v, h in self.precommits.get(self.round, {}).items() if h is NIL]
            if self._two_thirds(self._stake(pc_nil)):
                self.start_round(self.round + 1)

    @staticmethod
    def _group(votes: dict):
        g = {}
        for v, h in votes.items(): g.setdefault(h, []).append(v)
        return g

    # ---- persistence (restart safety): serialize vote state ----
    def snapshot(self):
        return {"round": self.round, "step": self.step, "locked": self.locked_value,
                "locked_round": self.locked_round, "valid": self.valid_value, "valid_round": self.valid_round,
                "decision": self.decision, "prevotes": self.prevotes, "precommits": self.precommits}
    def restore(self, s):
        self.round = s["round"]; self.step = s["step"]; self.locked_value = s["locked"]
        self.locked_round = s["locked_round"]; self.decision = s["decision"]
        self.valid_value = s.get("valid", NIL); self.valid_round = s.get("valid_round", -1)
        self.prevotes = s["prevotes"]; self.precommits = s["precommits"]
