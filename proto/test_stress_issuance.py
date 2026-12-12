"""
proto.test_stress_issuance — issuance under accelerated stress vs production (Phase IX §6, V-010).
Run: python -m proto.test_stress_issuance

Verifies that monetary issuance during accelerated stress testing (thousands of blocks/minute in
the soak) CANNOT be confused with the intended production issuance schedule:

  1. Issuance is HEIGHT-indexed, never wall-clock: supply at height H is identical no matter how
     fast H was reached. Accelerated block production does not inflate supply.
  2. The 100M hard cap and the scheduled ceiling hold regardless of production speed.
  3. The stress/experimental regime is machine-classified distinct from production; and because
     mainnet economics are unfinalized, NO run can be classified 'production'.
"""
import os, tempfile, time, unittest
from .crypto_core import SuiteRegistry, address
from .consensus_min import Block, proposer_for
from .node import Node
from . import monetary
from .monetary import ScheduleGPolicy, FixedPolicy, PEB, CAP_PEB, run_class, is_production_genesis

reg = SuiteRegistry()


def _chain_to(d, name, policy, genesis, height):
    stakes = {a: s for a, _b, s in genesis}
    n = Node(os.path.join(d, name), stakes, reg, policy=policy)
    n.genesis(genesis)
    names = sorted(stakes)
    for h in range(1, height + 1):
        n.apply_block(Block(h, n.stored_root(), proposer_for(h, names), policy.permitted_reward(h), []))
    return n


class TestHeightIndexedIssuance(unittest.TestCase):
    def test_supply_is_height_not_time_indexed(self):
        # Two identical chains to the same height, built back-to-back at full speed: supply must
        # match the schedule's cumulative EXACTLY — wall-clock elapsed is irrelevant.
        d = tempfile.mkdtemp()
        gsupply = 1_000_000 * PEB
        genesis = [("v0", gsupply, 100)]
        pol = ScheduleGPolicy(gsupply + 100)
        H = 5000
        t0 = time.perf_counter()
        n = _chain_to(d, "fast.db", pol, genesis, H)
        fast_elapsed = time.perf_counter() - t0
        expected = (gsupply + 100) + pol.cumulative(H)
        self.assertEqual(n.state.supply(), expected,
                         "supply must equal genesis + scheduled cumulative(H), independent of speed")
        # the same height always yields the same supply (determinism over height)
        n2 = _chain_to(d, "fast2.db", pol, genesis, H)
        self.assertEqual(n2.state.supply(), n.state.supply())
        n.close(); n2.close()
        self.assertGreater(H / max(fast_elapsed, 1e-6), 100)   # sanity: this really was accelerated

    def test_per_block_reward_constant_within_year(self):
        pol = ScheduleGPolicy(1_000_000 * PEB)
        r1 = pol.permitted_reward(1)
        r100 = pol.permitted_reward(100)
        self.assertEqual(r1, r100, "reward depends on height's year bucket, not arrival time")


class TestCapHoldsUnderStress(unittest.TestCase):
    def test_scheduled_ceiling_enforced_every_block(self):
        d = tempfile.mkdtemp()
        gsupply = 1_000_000 * PEB
        genesis = [("v0", gsupply, 100)]
        pol = ScheduleGPolicy(gsupply + 100)
        n = _chain_to(d, "c.db", pol, genesis, 3000)
        # independent invariant never raised; supply within [0, cap] and <= scheduled ceiling
        self.assertLessEqual(n.state.supply(), CAP_PEB)
        self.assertLessEqual(n.state.supply(), (gsupply + 100) + pol.cumulative(3000))
        monetary.check_supply_invariant(n.state.supply(), 3000, pol, gsupply + 100)  # no raise
        n.close()

    def test_supply_never_exceeds_cap_bound(self):
        pol = ScheduleGPolicy(1_000_000 * PEB)
        # cumulative over the entire schedule horizon stays within the issuable budget
        horizon = pol.bpy * pol.L
        self.assertLessEqual(1_000_000 * PEB + pol.cumulative(horizon), CAP_PEB)


class TestStressVsProductionDistinction(unittest.TestCase):
    def test_soak_regime_is_experimental_not_production(self):
        # the 72h soak's genesis (~1,000,000 CRN across 4 validators) + ScheduleGPolicy
        soak_gsupply = sum(1_000_000 * PEB // 4 + 100 for _ in range(4))
        pol = ScheduleGPolicy(soak_gsupply)
        self.assertEqual(run_class(soak_gsupply, pol), "experimental-stress")
        self.assertFalse(is_production_genesis(soak_gsupply))

    def test_no_run_can_be_production_while_economics_unfinalized(self):
        self.assertIsNone(monetary.PRODUCTION_GENESIS_PEB)
        for gs in (0, 1_000_000 * PEB, CAP_PEB, 42):
            self.assertFalse(is_production_genesis(gs))
            self.assertNotEqual(run_class(gs, ScheduleGPolicy(gs)), "production")

    def test_fixed_policy_is_test_only(self):
        self.assertIn("TEST-ONLY", FixedPolicy(50).describe())
        self.assertEqual(run_class(1_000_000 * PEB, FixedPolicy(50)), "test-only")


if __name__ == "__main__":
    unittest.main(verbosity=2)
