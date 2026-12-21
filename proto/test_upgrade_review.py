"""
proto.test_upgrade_review — RC7 review, workstream 5 (upgrades and emergencies), findings U-1 .. U-8.
Run: python -m unittest proto.test_upgrade_review

What docs/UPGRADES.md promises about chain-rule upgrades, checked against the consensus engine
(proto.bft.Engine, the real code) and the node (proto.node, proto.bft_net):

- TestPartialAdoption: validators running two rule sets, simulated with the real Engine and a
  different validity predicate valid(v) per group. Agreement (no two decisions) holds in every case.
  Whether the chain stops depends on the KIND of rule change, not only on the share upgraded:
    * a rule under which no block is valid for both groups: stops below > 2/3, as documented;
    * a tightening rule (the new software refuses some blocks the old accepts): the chain does NOT
      stop with 1/3 .. 2/3 upgraded, and the new rule is in force as soon as > 1/3 upgraded;
    * a loosening rule (the new software accepts more): the chain does NOT stop below 2/3; only
      blocks that need the new rule fail.
- TestStateOnlyRule: a rule that changes only how a block executes (rewards, penalties) lets the
  first such block be finalized by everyone; the two groups part at the NEXT block (parent root).
- TestOldNodeStalls: a node that refuses a finalized block stalls without a ban, a fork, a log line
  or a status field saying why (U-4).
- TestRestartLockLiveness: V-065 restores a validator's lock after a restart but not the evidence
  that would let the lock be released (valid value, its prevote certificate, the block). If
  validators holding more than 1/3 of the stake are locked on a block that was not finalized and
  they restart (the emergency procedure: stop, upgrade, restart), no block can be finalized at that
  height again (U-2). Marked expectedFailure: the test states the intended property.
- TestRuleSwitchAtRestart: the same lock, when the restarted software considers the locked block
  invalid (an emergency fix applied "from the next block after the restart", or a rollback after a
  failed upgrade), also halts the height for good (U-3).
- TestNoActivationMechanism: there is no height/time switch between two rule sets in the code (U-1).
"""
import asyncio, contextlib, copy, io, os, tempfile, unittest
from unittest import mock
from . import bft_net, codec
from . import node as node_mod
from . import transport as T
from .bft import Engine, Vote, Proposal, PREVOTE, PRECOMMIT, PROPOSE
from .bft_net import ConsensusValidator, SOFTWARE_VERSION
from .evidence import block_id
from .test_slashing import reg, K, W, _node, Chain

NIL = None


# ---------------------------------------------------------------- a small driver for real Engines
class Sim:
    """Drives real proto.bft.Engine instances with synchronous, complete delivery (the best case for
    liveness: no message is ever lost). `valid[v](block_hash)` is validator v's valid(v) predicate,
    `fresh[v](round)` the block v proposes when it has no valid value. `guard[v]`, if given, is a
    DoubleSignGuard-like object (can_sign/reserve) that filters v's votes, as bft_net._emit_vote does."""

    def __init__(self, engines, valid, fresh, guard=None):
        self.e = engines; self.valid = valid; self.fresh = fresh; self.guard = guard or {}
        self.proposed = set()

    def _drain(self):
        moved = True
        while moved:
            moved = False
            for v, e in self.e.items():
                out = list(e.outbox); e.outbox.clear()
                for m in out:
                    moved = True
                    if isinstance(m, Vote):
                        g = self.guard.get(v)
                        if g is not None:
                            if not g.can_sign(m.height, m.round, m.step, m.block_hash or ""): continue
                            g.reserve(m.height, m.round, m.step, m.block_hash or "")
                        for w, f in self.e.items():
                            if w != v: f.on_vote(m)
                    else:
                        for w, f in self.e.items():
                            if w != v: f.on_proposal(m, valid=self.valid[w](m.block_hash))

    def _propose(self):
        for v, e in self.e.items():
            if e.step == PROPOSE and e.proposer(e.round) == v and (e.height, e.round, v) not in self.proposed:
                self.proposed.add((e.height, e.round, v))
                e.propose(self.fresh[v](e.round))

    def decisions(self):
        return {v: e.decision for v, e in self.e.items() if e.decision is not None}

    def run(self, rounds=12):
        for _ in range(rounds * 4):
            self._propose(); self._drain()
            if self.decisions(): break
            for step in (PROPOSE, PREVOTE, PRECOMMIT):
                for e in self.e.values():
                    if e.step == step and e.decision is None: e.on_timeout(step)
                self._drain(); self._propose(); self._drain()
            if self.decisions(): break
        return self.decisions()


def _engines(stakes, h=1):
    return {v: Engine(v, h, stakes) for v in stakes}


def _start(engines):
    for e in engines.values(): e.start_round(0)


class TestPartialAdoption(unittest.TestCase):
    """U-5: what partial adoption does depends on the kind of rule change."""

    def _run(self, stakes, new, kind, rounds=12):
        # Blocks are named "<kind>:<proposer>:<round>". kind "both" is valid under both rule sets.
        def is_new(v): return v in new
        def valid_for(v):
            def ok(bh):
                k = bh.split(":")[0]
                if kind == "disjoint":                  # e.g. a changed block format or a new state rule
                    return k == ("N" if is_new(v) else "O")
                if kind == "tighten":                   # new software refuses "X" blocks; old accepts all
                    return k in ("both", "X") if not is_new(v) else k == "both"
                if kind == "loosen":                    # new software also accepts "Y" blocks
                    return k == "both" or (k == "Y" and is_new(v))
                raise AssertionError(kind)
            return ok
        def fresh_for(v):
            def mk(r):
                if kind == "disjoint": return f"{'N' if is_new(v) else 'O'}:{v}:{r}"
                if kind == "tighten": return f"{'both' if is_new(v) else 'X'}:{v}:{r}"
                if kind == "loosen": return f"{'Y' if is_new(v) else 'both'}:{v}:{r}"
            return mk
        es = _engines(stakes); _start(es)
        sim = Sim(es, {v: valid_for(v) for v in stakes}, {v: fresh_for(v) for v in stakes})
        d = sim.run(rounds)
        self.assertLessEqual(len(set(d.values())), 1, f"agreement broken: {d}")
        return next(iter(d.values()), None)

    # stakes: equal weights; "new" = the validators that upgraded
    S3 = {"a": 1, "b": 1, "c": 1}
    S4 = {"a": 1, "b": 1, "c": 1, "d": 1}

    def test_disjoint_rules_stop_below_two_thirds(self):
        self.assertIsNone(self._run(self.S4, {"a", "b"}, "disjoint"), "1/2 upgraded: stops")
        self.assertIsNone(self._run(self.S3, {"a", "b"}, "disjoint"), "exactly 2/3: stops (quorum is > 2/3)")
        self.assertIsNone(self._run(self.S3, {"a"}, "disjoint"), "exactly 1/3: stops too")

    def test_disjoint_rules_majority_side_continues(self):
        d = self._run(self.S4, {"a", "b", "c"}, "disjoint")
        self.assertTrue(d and d.startswith("N:"), "3/4 upgraded: the new rules finalize")
        # and with only 1/4 upgraded, the OLD rules finalize: the upgraded validator is the one left behind
        d = self._run(self.S4, {"a"}, "disjoint", rounds=20)
        self.assertTrue(d is not None and d.startswith("O:"), "1/4 upgraded: the old rules finalize")

    def test_tightening_rule_does_not_stop_between_one_third_and_two_thirds(self):
        d = self._run(self.S4, {"a", "b"}, "tighten", rounds=20)
        self.assertIsNotNone(d, "a tightening rule with half upgraded does NOT stop the chain")
        self.assertTrue(d.startswith("both:"), "and the new rule is already in force (no X block finalized)")

    def test_tightening_rule_below_one_third_finalizes_blocks_the_upgraded_refuse(self):
        stakes = {"a": 1, "b": 3}                        # a (upgraded) holds 1/4
        d = self._run(stakes, {"a"}, "tighten", rounds=20)
        self.assertTrue(d is not None and d.startswith("X:"),
                        "old validators holding > 2/3 finalize a block the upgraded refuse; the upgraded stall")

    def test_loosening_rule_does_not_stop_below_two_thirds(self):
        d = self._run(self.S4, {"a", "b"}, "loosen", rounds=20)
        self.assertIsNotNone(d, "a loosening rule with half upgraded does NOT stop the chain")
        self.assertTrue(d.startswith("both:"), "only blocks that need the new rule fail")


class TestStateOnlyRule(unittest.TestCase):
    """U-5: a rule that changes only a block's effect (rewards, penalties, the correlated settlement)
    accepts the same blocks. The first block it touches is finalized by all; the groups part at the next
    block, whose parent root only one group can match."""

    def test_groups_part_at_the_next_block(self):
        orig = node_mod.execute_block
        def new_rule(reg_, state, blk, *a, **k):
            orig(reg_, state, blk, *a, **k)
            if blk.height >= 3:                          # "activation" at height 3: one extra state entry
                state.t.update(b"sys:review:newrule", codec.encode(blk.height))
        with tempfile.TemporaryDirectory() as d:
            old = _node(d, "old.db"); new = _node(d, "new.db")
            c = Chain(old)
            for _ in range(3):
                b = c.block(); c.ids[b.height] = block_id(b)
                b2 = copy.deepcopy(b)                    # as sent: before apply_block fills new_root
                old.apply_block(b)
                with mock.patch.object(node_mod, "execute_block", new_rule):
                    self.assertIsNone(new.block_error(b2), f"block {b.height} is valid under both rules")
                    new.apply_block(b2)
            self.assertNotEqual(old.stored_root(), new.stored_root(), "same blocks, different states from h=3")
            b4 = c.block()                               # proposed by an old validator: parent = old root
            with mock.patch.object(node_mod, "execute_block", new_rule):
                self.assertIn("parent root mismatch", new.block_error(b4))


class _GuardCopy:
    """The restarted node's own DoubleSignGuard (bft_net.DoubleSignGuard), used by Sim to filter votes."""
    def __init__(self, g): self.g = g
    def can_sign(self, h, r, s, b): return self.g.can_sign(h, r, s, b)
    def reserve(self, h, r, s, b): self.g.signed[(h, r, s)] = b; self.g.high_water = max(self.g.high_water, h)


def _restarted_validators(d, locked, journal):
    """Four validators (K, equal stake). `journal[i]`: the votes validator i signed at height 1 before
    the restart, [(round, step, block id), ...]. Returns their ConsensusValidators after a restart,
    each with its engine built by the real _start_height (V-065 lock restore)."""
    cvs = {}
    for i, k in enumerate(K):
        n = _node(d, f"v{i}.db")
        g = bft_net.DoubleSignGuard(n.path + ".votes")
        for r, s, b in journal[i]: g.record(1, r, s, b)
        cv = ConsensusValidator(n, *k, n.validator_set_at(1), "127.0.0.1", 0, [], reg)
        cv._propose_if_proposer = lambda: None           # the Sim proposes (block ids are names here)
        cv._start_height()
        cvs[k[0]] = cv
    return cvs


class TestRestartLockLiveness(unittest.TestCase):
    """U-2. Round 0 of height 1: every validator prevoted B; validators 0 and 1 (half the stake, > 1/3)
    saw the prevote quorum, locked on B and precommitted it; validators 2 and 3 timed out and
    precommitted nil. B was not finalized (1/2 < 2/3). Then the validators restart (the emergency
    procedure: stop, upgrade, restart)."""

    def _journal(self):
        return {0: [(0, PREVOTE, "B"), (0, PRECOMMIT, "B")], 1: [(0, PREVOTE, "B"), (0, PRECOMMIT, "B")],
                2: [(0, PREVOTE, "B"), (0, PRECOMMIT, "")], 3: [(0, PREVOTE, "B"), (0, PRECOMMIT, "")]}

    def _sim(self, cvs, wal=False):
        es = {v: cv.engine for v, cv in cvs.items()}
        if wal:
            # what Tendermint's write-ahead log would give back: the valid value, its round, and the
            # prevotes that justify it (the block itself would be kept too)
            for i, (v, e) in enumerate(es.items()):
                if i < 2:
                    e.valid_value, e.valid_round = "B", 0
                    e.prevotes[0] = {w: "B" for w in es}
        valid = {v: (lambda bh: True) for v in es}
        fresh = {v: (lambda r, v=v: f"F:{v[:6]}:{r}") for v in es}
        return Sim(es, valid, fresh, {v: _GuardCopy(cv.guard) for v, cv in cvs.items()})

    def test_lock_is_restored(self):
        with tempfile.TemporaryDirectory() as d:
            cvs = _restarted_validators(d, None, self._journal())
            locked = [cv.engine.locked_value for cv in cvs.values()]
            self.assertEqual(locked, ["B", "B", NIL, NIL])
            self.assertEqual([cv.engine.valid_value for cv in cvs.values()], [NIL] * 4,
                             "the valid value (and its prevote certificate) are not restored")

    @unittest.expectedFailure                                  # U-2: demonstrates the bug
    def test_height_can_still_be_finalized_after_restart(self):
        with tempfile.TemporaryDirectory() as d:
            cvs = _restarted_validators(d, None, self._journal())
            dec = self._sim(cvs).run(rounds=16)
            self.assertTrue(dec, "after the restart no block can be finalized at height 1: the locked half "
                                 "prevotes nil on every fresh block and nobody can re-propose B with its proof")

    def test_halt_confirmed_and_remedy(self):
        """The same, stated as what happens today, and with the remedy (restore the valid value and its
        prevote certificate, as a write-ahead log would): B is re-proposed with its proof and finalized."""
        with tempfile.TemporaryDirectory() as d:
            cvs = _restarted_validators(d, None, self._journal())
            self.assertEqual(self._sim(cvs).run(rounds=16), {}, "today: no decision in 16 rounds")
        with tempfile.TemporaryDirectory() as d:
            cvs = _restarted_validators(d, None, self._journal())
            dec = self._sim(cvs, wal=True).run(rounds=16)
            self.assertEqual(set(dec.values()), {"B"}, "with the valid value and its certificate: B is finalized")


class TestRuleSwitchAtRestart(unittest.TestCase):
    """U-3. As above, but the restarted software (an emergency fix applied from the next block, or a
    rollback to the old release after a failed upgrade) holds B invalid. Even a write-ahead log does not
    help: the locked validators prevote nil on everything but B, and nobody prevotes B."""

    @unittest.expectedFailure                                  # U-3: demonstrates the hazard
    def test_height_can_be_finalized_when_locked_block_becomes_invalid(self):
        with tempfile.TemporaryDirectory() as d:
            cvs = _restarted_validators(d, None, TestRestartLockLiveness()._journal())
            sim = TestRestartLockLiveness()._sim(cvs, wal=True)
            sim.valid = {v: (lambda bh: bh != "B") for v in sim.e}
            self.assertTrue(sim.run(rounds=16), "the height can never be finalized")


class TestOldNodeStalls(unittest.TestCase):
    """U-4: a node that refuses a finalized block (it runs other rules) stalls silently."""

    def test_commit_refused_silently(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d)
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
                cv._propose_if_proposer = lambda: None
                cv._start_height()
                b = Chain(n).block(); bid = block_id(b); cv.blocks[bid] = b
                cv.engine.decision = bid
                out, err = io.StringIO(), io.StringIO()
                env = {k: v for k, v in os.environ.items() if k != "CAIRN_DEBUG"}
                with mock.patch.dict(os.environ, env, clear=True), \
                        mock.patch.object(n, "check_block", side_effect=ValueError("rule of another version")), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    await cv._commit(bid, pump=False)
                self.assertEqual(n.height(), 0, "not applied: the node stays at its height (no local fork)")
                self.assertEqual(cv.stats.get("apply_fail"), 1)
                self.assertIsNone(cv.halted, "not a halt: the node keeps running")
                self.assertEqual(out.getvalue() + err.getvalue(), "", "nothing in the log says why")
        asyncio.run(go())

    def test_sync_refused_without_ban(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d)
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
                q = type("Q", (), {"ident": "peer", "score": 0})()
                req = {"rid": 1, "q": q, "addr": ("203.0.113.5", 7200), "t": 0.0, "frm": 1, "to": 1}
                with mock.patch.object(cv, "_apply_sync_items", side_effect=ValueError("rule of another version")):
                    ok = await cv._apply_items([{"height": 1, "blk": {}}], req)
                self.assertFalse(ok)
                self.assertEqual(cv.stats.get("sync_apply_fail"), 1)
                self.assertNotIn("peer", cv._banned, "the peer is not banned")
                self.assertIn(("203.0.113.5", 7200), cv._peer_busy, "only skipped for 30 s, then asked again")
        asyncio.run(go())

    def test_status_does_not_report_refused_blocks(self):
        from .cairn_node import _status
        with tempfile.TemporaryDirectory() as d:
            n = _node(d)
            cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
            cv.stats["apply_fail"] = 3; cv.stats["sync_apply_fail"] = 7; cv.stats["hs_wrong_version"] = 2
            st = _status(cv, n, K[0][0], {"network": "x"}, 0.0)
            for k in ("apply_fail", "sync_apply_fail", "hs_wrong_version", "prop_invalid", "peer_versions"):
                self.assertNotIn(k, st, f"{k} is counted but not shown to the operator")


class TestVersionsAndTransport(unittest.TestCase):
    """U-6: the transport version is all-or-nothing; the announced software version decides nothing."""

    def test_greeting_version_has_no_range(self):
        h = {"t": "hello", "v": T.AUTH_VERSION, "net": "n", "cid": "", "pk": "00", "n": "0" * 32, "kex": T.KEX}
        T.check_hello(h, dialer=False)
        for v in (T.AUTH_VERSION - 1, T.AUTH_VERSION + 1):
            with self.assertRaises(ValueError):
                T.check_hello({**h, "v": v}, dialer=False)

    def test_software_version_is_informational(self):
        import re
        with open(bft_net.__file__) as f: src = f.read()
        uses = [m.start() for m in re.finditer(r"\bsw\b|SOFTWARE_VERSION|_cairn_sw|peer_versions", src)]
        self.assertTrue(uses)
        self.assertEqual(SOFTWARE_VERSION, "cairn-rc7")
        with open(os.path.join(os.path.dirname(bft_net.__file__), "cairn_node.py")) as f:
            self.assertNotIn("peer_versions", f.read(), "status does not show peers' versions (docs/UPGRADES.md says so)")


class TestNoActivationMechanism(unittest.TestCase):
    """U-1: no rule in proto/ is selected by height or median time past; every rule applies to every
    height. A release for a live chain would have to add that switch (docs/UPGRADES.md step 3)."""

    def test_no_activation_switch_in_consensus_code(self):
        import re
        here = os.path.dirname(node_mod.__file__)
        hits = []
        for f in ("consensus_min.py", "admission.py", "node.py", "blocktime.py", "txmodel.py", "monetary.py",
                  "evidence.py", "bft.py", "bft_net.py", "crypto_core.py"):
            with open(os.path.join(here, f)) as fh: lines = fh.readlines()
            for i, line in enumerate(lines, 1):
                code = line.split("#", 1)[0]
                if re.search(r"activation_(time|height|mtp)|ACTIVATION|fork_(height|time)|flag_day", code):
                    hits.append(f"{f}:{i}")
        self.assertEqual(hits, [], "an activation switch exists: re-check finding U-1")


if __name__ == "__main__":
    unittest.main()
