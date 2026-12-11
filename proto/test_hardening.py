"""
proto.test_hardening — §5 incremental QC sync (V-015), slashing (V-024), validator transitions (V-023).
Run: python -m proto.test_hardening
"""
import os, tempfile, unittest
from .crypto_core import SuiteRegistry, address
from .node import Node
from .consensus_min import Block, proposer_for
from .monetary import FixedPolicy
from .bft import PRECOMMIT
from .bft_net import vote_bytes, SUITE, block_id
from .finality import verify_finality_cert, incremental_sync
from .slashing import slash_amount, SLASH_FRACTION_BPS

reg = SuiteRegistry()


def mk_validators(n):
    vs = {}
    for i in range(n):
        pk, sk = reg.get(SUITE).keygen(); a = address(SUITE, pk)
        vs[a] = {"pk": pk, "sk": sk, "stake": 100}
    return vs


def signed_precommit(v, info, height, rnd, bid):
    sig = reg.sign(SUITE, "vote", info["sk"], vote_bytes(height, rnd, PRECOMMIT, bid))
    return {"h": height, "r": rnd, "s": PRECOMMIT, "b": bid, "v": v,
            "pk": info["pk"].hex(), "sig": sig.hex()}


class TestIncrementalSync(unittest.TestCase):
    def _chain(self, vs, nblocks):
        """Build a finalized chain + real precommit finality certs under validator set vs."""
        stakes = {a: info["stake"] for a, info in vs.items()}
        d = tempfile.mkdtemp()
        src = Node(os.path.join(d, "src.db"), stakes, reg, policy=FixedPolicy(0))
        src.genesis([(a, 0, info["stake"]) for a, info in vs.items()])
        blocks = []
        for h in range(1, nblocks + 1):
            blk = Block(h, src.stored_root(), proposer_for(h, sorted(stakes)), 0, [])
            src.apply_block(blk)
            bid = block_id(blk)
            cert = [signed_precommit(a, info, h, 0, bid) for a, info in vs.items()]  # all precommit
            blocks.append((blk, cert))
        src.close()
        return stakes, blocks

    def test_verified_incremental_sync(self):
        vs = mk_validators(4); stakes, blocks = self._chain(vs, 5)
        d = tempfile.mkdtemp()
        dst = Node(os.path.join(d, "dst.db"), stakes, reg, policy=FixedPolicy(0))
        dst.genesis([(a, 0, s) for a, s in stakes.items()])
        applied = incremental_sync(dst, blocks, lambda h: dst.validator_set_at(h), reg)
        self.assertEqual(applied, 5)
        self.assertEqual(dst.height(), 5)
        self.assertEqual(dst.finalized_height(), 5)
        dst.close()

    def test_sync_rejects_forged_certificate(self):
        vs = mk_validators(4); stakes, blocks = self._chain(vs, 3)
        # tamper: drop certs below 2/3 (only 2 of 4 precommits)
        blk1, cert1 = blocks[0]; blocks[0] = (blk1, cert1[:2])
        d = tempfile.mkdtemp()
        dst = Node(os.path.join(d, "dst.db"), stakes, reg, policy=FixedPolicy(0))
        dst.genesis([(a, 0, s) for a, s in stakes.items()])
        applied = incremental_sync(dst, blocks, lambda h: dst.validator_set_at(h), reg)
        self.assertEqual(applied, 0)             # refused at the first (under-quorum) cert
        dst.close()

    def test_cert_rejects_wrong_block_and_bad_sig(self):
        vs = mk_validators(4); stakes, blocks = self._chain(vs, 1)
        blk, cert = blocks[0]; bid = block_id(blk)
        self.assertTrue(verify_finality_cert(1, bid, cert, stakes, reg))
        self.assertFalse(verify_finality_cert(1, "WRONGBLOCK", cert, stakes, reg))
        # one bad signature among 4 leaves 3 valid = 3/4 > 2/3 -> still a valid quorum
        bad = [dict(m) for m in cert]; bad[0]["sig"] = ("00" * (len(bad[0]["sig"]) // 2))
        self.assertTrue(verify_finality_cert(1, bid, bad, stakes, reg))
        # two bad signatures leaves only 2 valid = 2/4 -> NOT > 2/3 -> rejected
        bad2 = [dict(m) for m in cert]
        bad2[0]["sig"] = "00" * (len(bad2[0]["sig"]) // 2)
        bad2[1]["sig"] = "00" * (len(bad2[1]["sig"]) // 2)
        self.assertFalse(verify_finality_cert(1, bid, bad2, stakes, reg))
        # dropping to 2 precommits also fails
        self.assertFalse(verify_finality_cert(1, bid, cert[:2], stakes, reg))


class TestSlashing(unittest.TestCase):
    def test_deterministic_bounded_burn_conserves(self):
        d = tempfile.mkdtemp()
        n = Node(os.path.join(d, "s.db"), {"v": 100}, reg, policy=FixedPolicy(0))
        n.genesis([("v", 1000, 500)])            # bal 1000, stake 500 -> supply 1500
        s0 = n.state.supply(); st0 = n.state.stake("v")
        amt = slash_amount(st0)                  # 5% of 500 = 25
        self.assertEqual(amt, 25)
        burnt = n.slash("v", amt)
        self.assertEqual(burnt, 25)
        self.assertEqual(n.state.stake("v"), 475)
        self.assertEqual(n.state.supply(), s0 - 25)   # supply decreased by exactly the burn
        # bounded: cannot slash more than staked
        burnt2 = n.slash("v", 10**9)
        self.assertEqual(burnt2, 475)
        self.assertEqual(n.state.stake("v"), 0)
        self.assertGreaterEqual(n.state.supply(), 0)
        n.close()

    def test_slash_never_mints(self):
        d = tempfile.mkdtemp()
        n = Node(os.path.join(d, "s2.db"), {"v": 100}, reg, policy=FixedPolicy(0))
        n.genesis([("v", 0, 100)])
        before = n.state.supply()
        n.slash("v", 50)
        self.assertLess(n.state.supply(), before)     # strictly decreases, never increases
        n.close()


class TestValidatorTransitions(unittest.TestCase):
    def test_historical_validator_set(self):
        d = tempfile.mkdtemp()
        n = Node(os.path.join(d, "vt.db"), {"a": 100, "b": 100}, reg, policy=FixedPolicy(0))
        n.genesis([("a", 0, 100), ("b", 0, 100)])
        # transition to a 3-validator set effective at height 10
        n.set_validator_set(10, {"a": 100, "b": 100, "c": 100})
        self.assertEqual(set(n.validator_set_at(5)), {"a", "b"})     # before transition
        self.assertEqual(set(n.validator_set_at(10)), {"a", "b", "c"})  # at/after transition
        self.assertEqual(set(n.validator_set_at(99)), {"a", "b", "c"})
        n.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
