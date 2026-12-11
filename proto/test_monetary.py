"""
proto.test_monetary — adversarial tests for monetary enforcement (Phase VII §3, V-010).
Every validating node must independently reject illegal issuance. Run: python -m proto.test_monetary
"""
import os, tempfile, unittest
from .crypto_core import SuiteRegistry, address
from .consensus_min import Block, proposer_for, Tx, sign_tx
from .node import Node
from .txmodel import State, StateError
from . import monetary

reg = SuiteRegistry()
def acct():
    pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk


class TestMonetary(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.V, self.Vpk, self.Vsk = acct()
        self.validators = {self.V: 100}

    def _node(self, genesis_peb=10_000_000 * monetary.PEB, policy=None):
        n = Node(os.path.join(self.dir, "m.db"), self.validators, reg, policy=policy)
        if n.height() == 0:
            n.genesis([(self.V, genesis_peb, 100)])
        return n

    # ---- correct schedule reward accepted ----
    def test_correct_reward_accepted(self):
        n = self._node()
        exp = n.policy.permitted_reward(1)
        self.assertGreater(exp, 0)
        n.apply_block(Block(1, n.stored_root(), self.V, exp, []))
        self.assertEqual(n.state.supply(), (10_000_000 * monetary.PEB) + 100 + exp)

    # ---- malformed / malicious rewards rejected ----
    def test_wrong_reward_rejected(self):
        n = self._node()
        exp = n.policy.permitted_reward(1)
        for bad in (exp + 1, exp - 1, 0, exp * 2, -5):
            with self.assertRaises(ValueError):           # illegal block reward
                n.apply_block(Block(1, n.stored_root(), self.V, bad, []))
        # the node state did not advance
        self.assertEqual(n.height(), 0)

    # ---- unauthorized mint attempt via a huge reward is capped independently ----
    def test_cap_enforced_independently(self):
        # policy that tries to mint the entire cap in one block
        class EvilPolicy(monetary.Policy):
            def permitted_reward(self, h): return monetary.CAP_PEB * 2 if h >= 1 else 0
        n = self._node(genesis_peb=0, policy=EvilPolicy())
        with self.assertRaises(StateError):               # hard cap ceiling in mint_issuance
            n.apply_block(Block(1, n.stored_root(), self.V, monetary.CAP_PEB * 2, []))

    # ---- cap boundary: minting to exactly cap ok, one over rejected ----
    def test_cap_boundary(self):
        s = State()
        s.credit_genesis("a", 0, 0); s.drain_dirty()
        s.mint_issuance("a", monetary.CAP_PEB)            # exactly the cap: allowed
        self.assertEqual(s.supply(), monetary.CAP_PEB)
        with self.assertRaises(StateError):
            s.mint_issuance("a", 1)                        # one pebble over: rejected

    # ---- genesis exceeding cap rejected ----
    def test_genesis_over_cap_rejected(self):
        n = Node(os.path.join(self.dir, "g.db"), self.validators, reg)
        with self.assertRaises(ValueError):
            n.genesis([(self.V, monetary.CAP_PEB + 1, 0)])

    # ---- zero-genesis is valid; issuable == full cap ----
    def test_zero_genesis(self):
        p = monetary.ScheduleGPolicy(0)
        self.assertEqual(p.issuable, monetary.CAP_PEB)
        self.assertLessEqual(p.cumulative(p.L * p.bpy), p.issuable)

    # ---- supply invariant catches a tampered (over-ceiling) state on recovery ----
    def test_supply_invariant_on_recovery(self):
        n = self._node()
        exp = n.policy.permitted_reward(1)
        n.apply_block(Block(1, n.stored_root(), self.V, exp, []))
        self.assertTrue(n.recover_and_verify())
        # tamper: inflate supply far beyond the scheduled ceiling, re-commit, expect invariant to fire
        n.state._set_supply(monetary.CAP_PEB - 1)
        n._commit_block(n.height(), n.state.root())
        with self.assertRaises(ValueError):
            monetary.check_supply_invariant(n.state.supply(), n.height(), n.policy, n.genesis_supply())
        n.close()

    # ---- integer-only: non-integer / negative issuance rejected ----
    def test_integer_and_negative(self):
        s = State(); s.credit_genesis("a", 0, 0); s.drain_dirty()
        with self.assertRaises(StateError): s.mint_issuance("a", -1)
        with self.assertRaises(StateError): s.mint_issuance("a", 1.5)

    # ---- modules cannot mint native CRN (prefix-scoped view) ----
    def test_module_cannot_mint(self):
        from .txmodel import ModuleRegistry
        n = self._node(); s0 = n.state.supply()
        mods = ModuleRegistry(); mods.register("opt", 1)
        v = mods.view(n.state, "opt"); v.put(b"bal", b"999999")
        self.assertEqual(n.state.supply(), s0)            # supply untouched by module writes


if __name__ == "__main__":
    unittest.main(verbosity=2)
