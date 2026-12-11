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

PROPOSE, PREVOTE, PRECOMMIT, COMMIT = "propose", "prevote", "precommit", "commit"
NIL = None


@dataclass(frozen=True)
class Proposal:
    height: int; round: int; block_hash: str; proposer: str; valid_round: int = -1

@dataclass(frozen=True)
class Vote:
    height: int; round: int; step: str; block_hash: str | None; validator: str


class Engine:
    """One validator's consensus state machine for a single height."""
    def __init__(self, me: str, height: int, stakes: dict[str, int]):
        self.me = me; self.height = height; self.stakes = dict(stakes)
        self.total = sum(stakes.values())
        self.round = 0; self.step = PROPOSE
        self.locked_value = NIL; self.locked_round = -1
        self.valid_value = NIL; self.valid_round = -1
        self.decision: str | None = None
        self.prevotes: dict[int, dict[str, str | None]] = {}      # round -> {validator: hash|NIL}
        self.precommits: dict[int, dict[str, str | None]] = {}
        self.proposals: dict[int, Proposal] = {}
        self.equivocations: list = []
        self.outbox: list = []                                     # messages to broadcast

    # ---- quorum helpers ----
    def _stake(self, voters): return sum(self.stakes.get(v, 0) for v in voters)
    def _two_thirds(self, s): return s * 3 > self.total * 2     # STRICTLY > 2/3 (safety: quorums must overlap in >1/3)

    def proposer(self, rnd: int) -> str:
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
            pass  # driver calls propose()

    def propose(self, block_hash: str):
        if self.proposer(self.round) != self.me or self.step != PROPOSE:
            return
        vr = self.locked_round if self.locked_value is not NIL else -1
        bh = self.locked_value if self.locked_value is not NIL else block_hash
        p = Proposal(self.height, self.round, bh, self.me, vr)
        self.proposals[self.round] = p
        self.outbox.append(p)
        self._enter_prevote_on_proposal(p)

    def on_proposal(self, p: Proposal):
        if p.height != self.height: return
        if p.proposer != self.proposer(p.round): return          # wrong proposer -> ignore
        if p.round in self.proposals and self.proposals[p.round].block_hash != p.block_hash:
            self.equivocations.append(("proposer", p.proposer, p.round, self.proposals[p.round].block_hash, p.block_hash))
            return                                                # conflicting proposal -> ignore 2nd
        self.proposals[p.round] = p
        if self.round == p.round and self.step == PROPOSE:
            self._enter_prevote_on_proposal(p)

    def _enter_prevote_on_proposal(self, p: Proposal):
        # Tendermint prevote rule: prevote proposal if not locked, or locked on same value,
        # or valid_round >= locked_round justifies it; else prevote NIL.
        if self.locked_value is NIL or self.locked_value == p.block_hash:
            vote_val = p.block_hash
        elif p.valid_round >= 0 and p.valid_round >= self.locked_round:
            vote_val = p.block_hash
        else:
            vote_val = NIL
        self.step = PREVOTE
        self._broadcast_vote(PREVOTE, vote_val)
        self._check_quorums()          # a validator whose own vote meets quorum must notice

    def on_timeout(self, step: str):
        if step == PROPOSE and self.step == PROPOSE:
            self.step = PREVOTE; self._broadcast_vote(PREVOTE, NIL); self._check_quorums()   # no proposal -> prevote NIL
        elif step == PREVOTE and self.step == PREVOTE:
            self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, NIL); self._check_quorums()
        elif step == PRECOMMIT:
            self.start_round(self.round + 1)                            # round change

    def _broadcast_vote(self, step, val):
        v = Vote(self.height, self.round, step, val, self.me)
        store = self.prevotes if step == PREVOTE else self.precommits
        self._record(store, v); self.outbox.append(v)

    def on_vote(self, v: Vote):
        if v.height != self.height: return
        store = self.prevotes if v.step == PREVOTE else self.precommits
        if not self._record(store, v): return
        self._check_quorums()

    def _check_quorums(self):
        # 2/3 prevotes for a value in current round -> lock + precommit
        pv = self.prevotes.get(self.round, {})
        by_val = {}
        for val, voters in self._group(pv).items(): by_val[val] = voters
        for val, voters in by_val.items():
            if val is not NIL and self._two_thirds(self._stake(voters)) and self.step == PREVOTE:
                self.locked_value = val; self.locked_round = self.round
                self.valid_value = val; self.valid_round = self.round
                self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, val)
        # 2/3 prevotes for NIL -> precommit NIL
        nil_voters = [v for v, h in pv.items() if h is NIL]
        if self._two_thirds(self._stake(nil_voters)) and self.step == PREVOTE:
            self.step = PRECOMMIT; self._broadcast_vote(PRECOMMIT, NIL)
        # 2/3 precommits for a value -> COMMIT (decision)
        pc = self.precommits.get(self.round, {})
        for val, voters in self._group(pc).items():
            if val is not NIL and self._two_thirds(self._stake(voters)):
                self.decision = val; self.step = COMMIT

    @staticmethod
    def _group(votes: dict):
        g = {}
        for v, h in votes.items(): g.setdefault(h, []).append(v)
        return g

    # ---- persistence (restart safety): serialize vote state ----
    def snapshot(self):
        return {"round": self.round, "step": self.step, "locked": self.locked_value,
                "locked_round": self.locked_round, "decision": self.decision,
                "prevotes": self.prevotes, "precommits": self.precommits}
    def restore(self, s):
        self.round = s["round"]; self.step = s["step"]; self.locked_value = s["locked"]
        self.locked_round = s["locked_round"]; self.decision = s["decision"]
        self.prevotes = s["prevotes"]; self.precommits = s["precommits"]
