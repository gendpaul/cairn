"""
proto.test_soak_features — node features added for the Phase IX soak rerun.
Run: python -m proto.test_soak_features

1. Scheduled validator-set adoption: a transition scheduled on the Node (set_validator_set) is
   adopted by the CONSENSUS engine at exactly the effective height, not before. Previously the
   engine kept the genesis stakes forever.
2. Block pacing (block_interval): round-0 proposals are delayed until block_interval after the
   height started; with block_interval=0 behaviour is unchanged.
3. Live 4-node network with block_interval=0.5 s: commits proceed at roughly that pace, no fork.
"""
import asyncio, os, tempfile, time, unittest
from .crypto_core import SuiteRegistry, address
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .bft_net import ConsensusValidator, SUITE

reg = SuiteRegistry()


def _vals(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk, sk))
    return out


def _node(d, vals, name="n"):
    stakes = {v[0]: 100 for v in vals}
    genesis = [(v[0], 1_000_000 * PEB // len(vals), 100) for v in vals]
    nd = Node(os.path.join(d, name + ".db"), stakes, reg,
              policy=ScheduleGPolicy(sum(b + s for _, b, s in genesis)))
    nd.genesis(genesis)
    return nd, stakes


class TestScheduledSetAdoption(unittest.TestCase):
    def test_engine_adopts_at_effective_height_only(self):
        vals = _vals(4); extra = _vals(3)
        with tempfile.TemporaryDirectory() as d:
            nd, stakes = _node(d, vals)
            me = vals[0]
            cv = ConsensusValidator(nd, me[0], me[1], me[2], stakes, "127.0.0.1", 0, [], reg)
            new = {v[0]: 100 for v in vals + extra}
            nd.set_validator_set(5, new)
            cv._adopt_scheduled_set(4)
            self.assertEqual(set(cv.stakes), set(stakes), "must not adopt before the effective height")
            cv._adopt_scheduled_set(5)
            self.assertEqual(set(cv.stakes), set(new))
            self.assertEqual(set(nd.validators), set(new), "node's execution-time set follows too")
            self.assertEqual(cv.stats.get("vset_changes"), 1)

    def test_no_transitions_no_change(self):
        vals = _vals(4)
        with tempfile.TemporaryDirectory() as d:
            nd, stakes = _node(d, vals)
            cv = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes, "127.0.0.1", 0, [], reg)
            cv._adopt_scheduled_set(10)
            self.assertEqual(cv.stakes, stakes)
            self.assertNotIn("vset_changes", cv.stats)


class TestBlockPacing(unittest.TestCase):
    def _proposer_cv(self, d, interval):
        vals = _vals(4)
        nd, stakes = _node(d, vals)
        # pick the validator that proposes height 1 round 0
        from .bft import Engine
        prop = Engine(vals[0][0], 1, stakes).proposer(0)
        me = next(v for v in vals if v[0] == prop)
        return ConsensusValidator(nd, me[0], me[1], me[2], stakes, "127.0.0.1", 0, [], reg,
                                  block_interval=interval)

    def test_paced_proposal_waits(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._proposer_cv(d, 0.4)
                cv._start_height()
                self.assertEqual(cv.stats["proposals"], 0)
                self.assertEqual(len(cv.blocks), 0, "no proposal before the interval")
                await asyncio.sleep(0.6)
                self.assertEqual(len(cv.blocks), 1, "proposal made once the interval elapsed")
        asyncio.run(go())

    def test_unpaced_proposes_immediately(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._proposer_cv(d, 0.0)
                cv._start_height()
                self.assertEqual(len(cv.blocks), 1)
        asyncio.run(go())


class TestPacedNetwork(unittest.TestCase):
    def test_four_nodes_paced(self):
        """4 live validators over TCP with block_interval=0.5: steady commits, all agree."""
        vals = _vals(4)
        ports = [7710 + i for i in range(4)]
        boot = [("127.0.0.1", p) for p in ports]

        async def go(d):
            cvs = []
            for i, v in enumerate(vals):
                nd, stakes = _node(d, vals, f"v{i}")
                cvs.append(ConsensusValidator(nd, v[0], v[1], v[2], stakes, "127.0.0.1", ports[i], boot, reg,
                                              block_interval=0.5))
            await asyncio.gather(*(cv.serve(9.0) for cv in cvs))
            return cvs

        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d))
            hs = [cv.node.height() for cv in cvs]
            # ~7.8 s of consensus after warmup at ~0.5-0.6 s/block => roughly 10-16 blocks; unpaced would be >100
            self.assertGreaterEqual(min(hs), 6, hs)
            self.assertLessEqual(max(hs), 20, hs)
            common = min(hs)
            ids = {cv.finalized[common][0] for cv in cvs if common in cv.finalized}
            self.assertEqual(len(ids), 1, "same block at the common height")
            # V-045: a healthy network must not re-send blocks on ordinary late/relayed votes
            # (before the fix: ~1.5 re-sends per second per node)
            serves = sum(cv.stats.get("lag_serves", 0) for cv in cvs)
            self.assertLessEqual(serves, 2, {"lag_serves": serves, "heights": hs})


class TestLagServeGate(unittest.TestCase):
    """V-045: _serve_lagging serves only a peer that has not reported the height, after a grace."""

    def _ahead(self, d):
        from .test_live_sync import _mk_vals, _build_chain
        from .certstore import CertStore
        from . import finality
        vals = _mk_vals(4)
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        cs_path, _root, genesis, _gs, _a, _b = _build_chain(d, vals, 5, policy)
        stakes = {v[0]: 100 for v in vals}
        nd = Node(os.path.join(d, "a.db"), stakes, reg, policy=policy); nd.genesis(genesis)
        cs = CertStore(cs_path); finality.sync_from_dicts(nd, cs.get_range(1, 5), reg)
        cv = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes, "127.0.0.1", 0, [], reg,
                                serve_sync=False)
        cv.certstore = cs
        return cv

    def _q(self, status_h):
        q = asyncio.Queue(); q.status_h = status_h; return q

    def test_peer_that_has_the_height_is_not_served(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._ahead(d)
            q = self._q(5)                                   # peer already reported height 5
            cv._serve_lagging(q, 5)
            self.assertEqual(q.qsize(), 0)
            self.assertEqual(cv.stats.get("lag_skip_has"), 1)
            cv.certstore.close(); cv.node.close()

    def test_grace_then_served(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._ahead(d)
            q = self._q(4)                                   # peer stuck at 4, voting at 5
            cv._commit_t[5] = time.monotonic()               # we committed 5 just now
            cv._serve_lagging(q, 5)
            self.assertEqual(q.qsize(), 0, "late vote right after our commit: not stuck yet")
            self.assertEqual(cv.stats.get("lag_skip_grace"), 1)
            cv._commit_t[5] = time.monotonic() - cv.LAG_GRACE - 0.1   # its next-round vote, later
            cv._serve_lagging(q, 5)
            self.assertEqual(q.qsize(), 1, "a peer still voting at 5 after the grace is served")
            self.assertEqual([it["height"] for it in q.get_nowait()["items"]], [5])
            cv.certstore.close(); cv.node.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
