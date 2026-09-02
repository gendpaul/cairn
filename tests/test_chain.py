"""Unit tests for the chain: block production, audit, slashing, governance.

Run from the repo root:  python -m unittest discover -s tests
"""

import unittest

from cairn import PEBBLES_PER_CRN, crypto, governance
from cairn import transaction as txmod
from cairn.block import Block
from cairn.blockchain import Blockchain, GenesisAllocation


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def fresh_chain(n_stewards=3, stake=3000, balance=1000):
    ws = [wallet() for _ in range(n_stewards)]
    allocs = [GenesisAllocation(w["addr"], balance=C(balance), stake=C(stake), pub=w["pub"]) for w in ws]
    chain = Blockchain(allocs)
    keys = {w["addr"]: w["priv"] for w in ws}
    return chain, ws, keys


def mine(chain, keys, n=1):
    for _ in range(n):
        chain.produce_block(keys[chain.next_leader()])


class TestBlockProduction(unittest.TestCase):
    def test_genesis_deterministic(self):
        _, ws, _ = fresh_chain()
        allocs = [GenesisAllocation(w["addr"], balance=C(1000), stake=C(3000), pub=w["pub"]) for w in ws]
        a, b = Blockchain(allocs), Blockchain(allocs)
        self.assertEqual(a.tip.hash, b.tip.hash)

    def test_produce_and_audit(self):
        chain, ws, keys = fresh_chain()
        mine(chain, keys, 10)
        self.assertEqual(chain.height, 10)
        ok, _ = chain.audit()
        self.assertTrue(ok)

    def test_only_elected_leader_may_produce(self):
        chain, ws, keys = fresh_chain()
        leader = chain.next_leader()
        not_leader = next(w for w in ws if w["addr"] != leader)
        with self.assertRaises(PermissionError):
            chain.produce_block(not_leader["priv"])

    def test_supply_invariant(self):
        chain, ws, keys = fresh_chain()
        genesis_supply = chain.state.total_supply()
        mine(chain, keys, 8)
        self.assertEqual(chain.state.total_supply(),
                         genesis_supply + chain.state.issued - chain.state.burned)

    def test_emission_respects_total_cap(self):
        from cairn import consensus
        # Emission may never issue more than MAX_SUPPLY minus what genesis allocated.
        chain, ws, keys = fresh_chain()
        gs = chain.state.genesis_supply
        self.assertGreater(gs, 0)
        # block_subsidy caps at emission_cap = MAX_SUPPLY - genesis_supply.
        cap = consensus.MAX_SUPPLY - gs
        # Simulate being near the cap: nothing more should be issued.
        self.assertEqual(consensus.block_subsidy(0, cap, cap), 0)
        self.assertLessEqual(consensus.block_subsidy(0, cap - 1, cap), 1)

    def test_tampered_block_fails_audit(self):
        chain, ws, keys = fresh_chain()
        mine(chain, keys, 3)
        # Corrupt a committed field (state root). reward_summary is informational
        # and NOT part of the header, so only committed data must break the audit.
        chain.blocks[2].state_root = "0" * 64
        ok, _ = chain.audit()
        self.assertFalse(ok)


class TestChainId(unittest.TestCase):
    def _enforcing_chain(self, user):
        s = wallet()
        allocs = [GenesisAllocation(s["addr"], balance=C(500), stake=C(3000), pub=s["pub"]),
                  GenesisAllocation(user["addr"], balance=C(5000))]
        return Blockchain(allocs, require_chain_id=True), s

    def test_missing_chain_id_rejected_when_enforced(self):
        user = wallet()
        chain, _ = self._enforcing_chain(user)
        tx = txmod.new_transfer(user["pub"], user["addr"], C(1), C(1), 0).sign(user["priv"])
        ok, why = chain.state.can_apply(tx)         # no chain_id set
        self.assertFalse(ok)
        self.assertIn("chain_id", why)

    def test_correct_chain_id_accepted(self):
        user = wallet()
        chain, _ = self._enforcing_chain(user)
        tx = txmod.new_transfer(user["pub"], user["addr"], C(1), C(1), 0)
        tx.on_chain(chain.network_id).sign(user["priv"])
        ok, _ = chain.state.can_apply(tx)
        self.assertTrue(ok)

    def test_cross_network_replay_blocked(self):
        user = wallet()
        chain_a, _ = self._enforcing_chain(user)
        chain_b, _ = self._enforcing_chain(user)          # different genesis -> different id
        self.assertNotEqual(chain_a.network_id, chain_b.network_id)
        # Sign a tx for network A, then try to replay it on network B.
        tx = txmod.new_transfer(user["pub"], user["addr"], C(1), C(1), 0)
        tx.on_chain(chain_a.network_id).sign(user["priv"])
        self.assertTrue(chain_a.state.can_apply(tx)[0])   # valid on A
        ok, why = chain_b.state.can_apply(tx)             # replay on B
        self.assertFalse(ok)
        self.assertIn("chain_id", why)


class TestRoundBinding(unittest.TestCase):
    def test_high_round_needs_later_timestamp(self):
        from cairn import consensus
        chain, ws, keys = fresh_chain(n_stewards=3)
        parent = chain.tip
        # Find a round > 0 whose leader we control, then claim it with an early
        # timestamp — the round-time binding must reject it.
        r, leader = next(((c, chain.next_leader(c)) for c in range(1, 30)
                          if chain.next_leader(c) in keys), (None, None))
        self.assertIsNotNone(r)
        priv = keys[leader]
        blk = Block(height=1, prev_hash=parent.hash, producer=leader,
                    producer_pub=crypto.public_key_hex(priv), prev_beacon=parent.beacon,
                    round_no=r, timestamp=parent.timestamp)   # too early for round r
        blk.make_reveal(priv); blk.state_root = "x"; blk.sign(priv)
        ok, msg = chain.accept_block(blk)
        self.assertFalse(ok)
        self.assertIn("timestamp", msg)


class TestSlashing(unittest.TestCase):
    def _variant(self, chain, offender, opriv, tag):
        opub = crypto.public_key_hex(opriv)
        b = Block(height=1, prev_hash=chain.tip.hash, producer=offender,
                  producer_pub=opub, prev_beacon=chain.tip.beacon, timestamp=float(len(tag)))
        b.make_reveal(opriv)
        b.state_root = tag
        b.sign(opriv)
        return b

    def test_equivocation_is_slashed_on_chain(self):
        chain, ws, keys = fresh_chain(stake=4000)
        offender = chain.next_leader()
        stake_before = chain.state.stake_of(offender)
        v1 = self._variant(chain, offender, keys[offender], "A")
        v2 = self._variant(chain, offender, keys[offender], "B")
        # Report via an on-chain EVIDENCE tx; slash applies when a block includes it.
        ok, _ = chain.report_equivocation(v1, v2, keys[ws[1]["addr"]], 0)
        self.assertTrue(ok)
        mine(chain, keys, 1)
        self.assertEqual(chain.state.stake_of(offender), stake_before // 2)
        self.assertTrue(chain.state.is_jailed(offender))
        self.assertGreater(chain.state.burned, 0)
        self.assertTrue(chain.audit()[0])          # slash committed deterministically

    def test_identical_blocks_are_not_evidence(self):
        chain, ws, keys = fresh_chain()
        leader = chain.next_leader()
        b = self._variant(chain, leader, keys[leader], "same")
        offender, why = chain.state.evidence_offender({"block_a": b.to_dict(), "block_b": b.to_dict()})
        self.assertIsNone(offender)


class TestUnbonding(unittest.TestCase):
    def test_unstake_goes_through_unbonding(self):
        from cairn import consensus
        chain, ws, keys = fresh_chain(n_stewards=3, stake=4000, balance=200)
        w = ws[0]
        # w unstakes 1000; it should NOT be immediately spendable.
        tx = txmod.new_unstake(w["pub"], C(1000), C(1), 0).sign(w["priv"])
        chain.submit(tx)
        mine(chain, keys, 1)
        acct = chain.state.account(w["addr"])
        self.assertEqual(acct.stake, C(3000))               # stake reduced
        self.assertEqual(len(acct.unbonding), 1)            # queued, not in balance
        # After the unbonding period it matures into balance.
        mine(chain, keys, consensus.UNBONDING_PERIOD + 1)
        self.assertEqual(len(chain.state.account(w["addr"]).unbonding), 0)
        self.assertGreaterEqual(chain.state.account(w["addr"]).balance, C(1000))

    def test_unbonding_stake_is_still_slashable(self):
        chain, ws, keys = fresh_chain(n_stewards=3, stake=4000, balance=200)
        offender = ws[0]
        # Offender unstakes everything, trying to dodge a future slash.
        tx = txmod.new_unstake(offender["pub"], C(4000), C(1), 0).sign(offender["priv"])
        chain.submit(tx)
        mine(chain, keys, 1)
        self.assertEqual(chain.state.stake_of(offender["addr"]), 0)
        unbonding_before = sum(a for a, _ in chain.state.account(offender["addr"]).unbonding)
        self.assertGreater(unbonding_before, 0)
        # Slash still burns from the unbonding funds.
        burned = chain.state.slash(offender["addr"])
        self.assertGreater(burned, 0)
        unbonding_after = sum(a for a, _ in chain.state.account(offender["addr"]).unbonding)
        self.assertLess(unbonding_after, unbonding_before)


class TestGovernance(unittest.TestCase):
    def test_proposal_passes_and_enacts(self):
        chain, ws, keys = fresh_chain()
        nonces = {w["addr"]: 0 for w in ws}
        new_att = wallet()
        prop = txmod.new_proposal(ws[0]["pub"], governance.ADD_ATTESTER,
                                  {"attester_pub": new_att["pub"]}, C(1), nonces[ws[0]["addr"]])
        prop.sign(ws[0]["priv"]); chain.submit(prop); nonces[ws[0]["addr"]] += 1
        mine(chain, keys, 1)
        pid = prop.txid
        for i in (0, 1):
            v = txmod.new_vote(ws[i]["pub"], pid, True, C(1), nonces[ws[i]["addr"]])
            v.sign(ws[i]["priv"]); chain.submit(v); nonces[ws[i]["addr"]] += 1
        mine(chain, keys, governance.VOTING_PERIOD + 2)
        self.assertEqual(chain.state.gov.proposals[pid].status, "enacted")
        self.assertIn(new_att["pub"], chain.state.registry.trusted_attesters)

    def test_non_steward_cannot_propose(self):
        chain, ws, keys = fresh_chain()
        outsider = wallet()
        # fund the outsider so the fee check isn't what rejects it
        chain.state.account(outsider["addr"]).balance = C(100)
        tx = txmod.new_proposal(outsider["pub"], governance.ADD_ATTESTER,
                                {"attester_pub": "x"}, C(1), 0).sign(outsider["priv"])
        ok, why = chain.state.can_apply(tx)
        self.assertFalse(ok)

    def test_out_of_range_param_rejected(self):
        chain, ws, keys = fresh_chain()
        # value 0 would halt the chain (cap everyone to 0 weight) -> must be rejected.
        tx = txmod.new_proposal(ws[0]["pub"], governance.SET_MAX_WEIGHT_SHARE,
                                {"value": 0}, C(1), 0).sign(ws[0]["priv"])
        ok, why = chain.state.can_apply(tx)
        self.assertFalse(ok)
        self.assertIn("payload", why)

    def test_no_quorum_fails(self):
        chain, ws, keys = fresh_chain()
        nonces = {w["addr"]: 0 for w in ws}
        prop = txmod.new_proposal(ws[0]["pub"], governance.SET_MAX_WEIGHT_SHARE,
                                  {"value": 200}, C(1), 0).sign(ws[0]["priv"])
        chain.submit(prop)
        mine(chain, keys, governance.VOTING_PERIOD + 2)   # nobody votes
        self.assertEqual(chain.state.gov.proposals[prop.txid].status, "failed")
        self.assertEqual(chain.state.gov.params.max_weight_share_milli, 300)


class TestVesting(unittest.TestCase):
    def _founder_chain(self, vest_blocks=10):
        founder = wallet()
        others = [wallet() for _ in range(2)]
        allocs = [GenesisAllocation(founder["addr"], balance=C(1000), stake=C(3000),
                                    pub=founder["pub"], vest_blocks=vest_blocks)]
        allocs += [GenesisAllocation(o["addr"], balance=C(500), stake=C(3000), pub=o["pub"]) for o in others]
        chain = Blockchain(allocs)
        keys = {w["addr"]: w["priv"] for w in [founder] + others}
        return chain, founder, others, keys

    def test_grant_locked_at_genesis(self):
        chain, founder, _, _ = self._founder_chain()
        self.assertEqual(chain.state.locked_of(founder["addr"], 0), C(1000))
        self.assertEqual(chain.state.spendable_of(founder["addr"], 0), 0)

    def test_grant_vests_linearly(self):
        chain, founder, _, _ = self._founder_chain(vest_blocks=10)
        self.assertEqual(chain.state.locked_of(founder["addr"], 5), C(500))
        self.assertEqual(chain.state.locked_of(founder["addr"], 10), 0)
        self.assertEqual(chain.state.locked_of(founder["addr"], 99), 0)

    def test_cannot_spend_locked_grant(self):
        chain, founder, others, keys = self._founder_chain(vest_blocks=100)
        # At height ~1 almost everything is locked; a big transfer must be rejected.
        chain.state.current_height = 1
        tx = txmod.new_transfer(founder["pub"], others[0]["addr"], C(900), C(1), 0).sign(founder["priv"])
        ok, why = chain.state.can_apply(tx)
        self.assertFalse(ok)
        self.assertIn("spendable", why)

    def test_steward_rewards_are_spendable(self):
        chain, founder, others, keys = self._founder_chain(vest_blocks=100)
        for _ in range(15):
            chain.produce_block(keys[chain.next_leader()])
        acct = chain.state.account(founder["addr"])
        # Founder earned block rewards on top of the (still mostly locked) grant.
        self.assertGreater(acct.balance, C(1000))
        self.assertGreater(chain.state.spendable_of(founder["addr"], chain.height), 0)
        self.assertTrue(chain.audit()[0])


class TestFinality(unittest.TestCase):
    """Two-phase epoch finality (justify at >2/3, finalize when child also justified)."""

    def _vote_ckpt(self, chain, ws, keys, nonces, ckpt):
        for w in ws:
            v = txmod.new_finality_vote(w["pub"], ckpt, chain.blocks[ckpt].hash, 0, nonces[w["addr"]])
            v.sign(w["priv"]); chain.submit(v); nonces[w["addr"]] += 1
        mine(chain, keys, 1)                       # include the votes

    def test_two_phase_justify_then_finalize(self):
        from cairn import consensus
        ep = consensus.EPOCH_LENGTH
        chain, ws, keys = fresh_chain(n_stewards=4)
        nonces = {w["addr"]: 0 for w in ws}
        mine(chain, keys, 2 * ep + 1)             # past the 2nd checkpoint

        self._vote_ckpt(chain, ws, keys, nonces, ep)       # justify checkpoint 1
        self.assertEqual(chain.justified_height, ep)
        self.assertEqual(chain.finalized_height, 0)        # no child yet -> not final

        self._vote_ckpt(chain, ws, keys, nonces, 2 * ep)   # justify checkpoint 2
        self.assertEqual(chain.finalized_height, ep)       # now checkpoint 1 is final
        self.assertEqual(chain.finalized_hash, chain.blocks[ep].hash)

    def test_cannot_vote_non_checkpoint(self):
        chain, ws, keys = fresh_chain(n_stewards=4)
        mine(chain, keys, 7)
        # height 3 is not an epoch checkpoint -> rejected
        v = txmod.new_finality_vote(ws[0]["pub"], 3, chain.blocks[3].hash, 0, 0).sign(ws[0]["priv"])
        ok, why = chain.state.can_apply(v)
        self.assertFalse(ok)
        self.assertIn("checkpoint", why)

    def test_finalized_checkpoint_cannot_be_reverted(self):
        from cairn import consensus
        ep = consensus.EPOCH_LENGTH
        chain, ws, keys = fresh_chain(n_stewards=4)
        nonces = {w["addr"]: 0 for w in ws}
        mine(chain, keys, 2 * ep + 1)
        self._vote_ckpt(chain, ws, keys, nonces, ep)
        self._vote_ckpt(chain, ws, keys, nonces, 2 * ep)
        fh = chain.finalized_height
        self.assertGreater(fh, 0)
        candidate = list(chain.blocks)
        forged = Block.from_dict(candidate[fh].to_dict())
        forged.timestamp += 1
        candidate[fh] = forged
        ok, msg = chain.try_adopt(candidate)
        self.assertFalse(ok)
        self.assertIn("revert", msg)


if __name__ == "__main__":
    unittest.main()
