"""
proto.adversary — Byzantine validator behaviors for adversarial endurance testing (Phase IX §8).

An AdversaryValidator is a ConsensusValidator that deliberately violates the protocol, to prove the
HONEST majority preserves safety (no two correct nodes finalize different blocks at a height) and,
with < n/3 Byzantine stake, liveness (commits continue). Supported modes:

  * "equivocate" — signs CONFLICTING votes at the same (height,round,step) and sends them to
                   disjoint halves of the peer set (bypassing its own double-sign guard). Honest
                   nodes must detect the equivocation and record slashable evidence.
  * "silent"     — never votes or proposes (models a crashed / withholding validator; liveness).
  * "lag"        — delays every vote by `lag_s` (models a very slow validator; round changes).
  * "badreward"  — when it is proposer, proposes a block with an ILLEGAL reward (honest nodes must
                   reject it at execution and never finalize it).

These are for the 7-validator endurance RC prep (run_endurance.py). Byzantine stake must stay
STRICTLY below 1/3 for safety to be guaranteed; the harness enforces/annotates this.
"""
from __future__ import annotations
import asyncio
from .bft_net import ConsensusValidator, block_id, PREVOTE, PRECOMMIT, SUITE, vote_bytes
from .bft import Vote
from .consensus_min import Block


class AdversaryValidator(ConsensusValidator):
    def __init__(self, *a, mode="silent", lag_s=1.5, **kw):
        super().__init__(*a, **kw)
        self.mode = mode; self.lag_s = lag_s

    async def _bcast_subset(self, obj, parity):
        peers = sorted(self.peers.items())
        for i, (addr, (w, q)) in enumerate(peers):
            if i % 2 == parity:
                try: q.put_nowait(obj)
                except asyncio.QueueFull: pass

    async def _emit_vote(self, v: Vote):
        if self.mode == "silent":
            return                                      # withhold all votes
        if self.mode == "lag":
            await asyncio.sleep(self.lag_s)
            return await super()._emit_vote(v)
        if self.mode == "equivocate" and v.block_hash and self.me in self.stakes:
            # craft TWO conflicting signed votes for the SAME (h,r,s); send to disjoint peer halves.
            h = self.engine.height
            real = v.block_hash
            fake = "dead" * 16                   # a different, bogus block id
            self.stats["prevotes" if v.step == PREVOTE else "precommits"] += 1
            for bh, parity in ((real, 0), (fake, 1)):
                sig = self.reg.sign(SUITE, "vote", self.sk, vote_bytes(h, v.round, v.step, bh, self.chain))
                vm = {"t": "vote", "h": h, "r": v.round, "s": v.step, "b": bh,
                      "v": self.me, "pk": self.pk.hex(), "sig": sig.hex()}
                await self._bcast_subset(vm, parity)
            return
        return await super()._emit_vote(v)

    def _propose_if_proposer(self):
        # HARNESS FIX (found during the V-035 root-cause investigation): "silent" previously only
        # withheld VOTES and still PROPOSED, so no adversarial run ever modelled an absent
        # proposer -- which is exactly the condition that triggers V-035. Withhold proposals too.
        if self.mode == "silent":
            return
        return super()._propose_if_proposer()

    def _select_txs(self, limit=200):
        return super()._select_txs(limit)

    def _bad_block(self, h):
        # illegal reward (permitted + 1): honest execute_block must reject this block
        return Block(h, self.node.stored_root(), self.me,
                     reward=self.node.policy.permitted_reward(h) + 1, txs=[], time=self.node.next_block_time())

    def _start_height(self):
        if self.mode != "badreward":
            return super()._start_height()
        # replicate the base lifecycle but propose an ILLEGAL block when we are proposer
        h = self.node.height() + 1
        from .bft import Engine
        import time as _t
        self.engine = Engine(self.me, h, self.stakes, weighted=self.node.admission is not None)
        self.signed_pv = {}; self.signed_pc = {}
        self.engine.start_round(0)
        self._t_round_start[h] = _t.perf_counter()
        import time
        self.round_deadline = time.monotonic() + self.round_timeout
        if self.engine.proposer(0) == self.me:
            blk = self._bad_block(h); bid = block_id(blk)
            self.blocks[bid] = blk; self.engine.propose(bid)
