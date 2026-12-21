"""
proto.test_durable — V-050: durable writes no longer stall the consensus event loop.
Run: python -m proto.test_durable

The safety rule does not change: a vote leaves the node only after its record is durable. What
changes is that the event loop keeps working while the disk is busy, and that a finalized block now
costs one ledger commit instead of two.
"""
import asyncio, errno, json, os, sqlite3, tempfile, threading, time, unittest
from .bft import Engine, Vote, PREVOTE, PRECOMMIT
from .bft_net import ConsensusValidator, DoubleSignGuard
from .consensus_min import Block
from .crypto_core import SuiteRegistry, address
from .durable import VoteLogWriter
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node

reg = SuiteRegistry()
K = sorted((address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(4)))
ST = {k[0]: 100 for k in K}
GEN = [(k[0], 1000 * PEB, 100) for k in K]


class Gate:
    """An fsync that waits until released (a slow disk under our control)."""
    def __init__(self): self.go = threading.Event(); self.calls = 0; self.fail = None
    def __call__(self, fd):
        self.calls += 1
        if not self.go.wait(10): raise TimeoutError("gate never opened")
        if self.fail: raise self.fail
        os.fsync(fd)


class TestVoteLogWriter(unittest.TestCase):
    def test_order_group_commit_and_durability(self):
        with tempfile.TemporaryDirectory() as d:
            g = Gate(); w = VoteLogWriter(os.path.join(d, "v"), fsync=g)
            fs = [w.submit(f"{i}\n") for i in range(1)]
            time.sleep(0.1)                                   # first batch is waiting in fsync
            fs += [w.submit(f"{i}\n") for i in range(1, 6)]  # these queue up behind it
            self.assertFalse(any(f.done() for f in fs), "nothing reported durable before its fsync")
            g.go.set()
            for f in fs: self.assertTrue(f.result(5))
            w.close()
            self.assertEqual(open(os.path.join(d, "v")).read().split(), [str(i) for i in range(6)])
            self.assertEqual((w.batches, w.records), (2, 6), "the five queued records shared one fsync")

    def test_fail_stop(self):
        with tempfile.TemporaryDirectory() as d:
            g = Gate(); g.fail = OSError(errno.EIO, "I/O error"); g.go.set()
            w = VoteLogWriter(os.path.join(d, "v"), fsync=g)
            with self.assertRaises(OSError): w.submit("a\n").result(5)
            g.fail = None                                      # the disk "recovers"
            with self.assertRaises(OSError): w.submit("b\n").result(5)   # still nothing is durable
            w.close()
            with self.assertRaises(RuntimeError): w.submit("c\n").result(5)


def _cv(d, me_idx=None):
    n = Node(os.path.join(d, "n.db"), dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))
    n.genesis(GEN)
    prop = Engine(K[0][0], 1, ST).proposer(0)
    me = next(k for k in K if k[0] != prop) if me_idx is None else K[me_idx]
    return ConsensusValidator(n, *me, dict(ST), "127.0.0.1", 0, [], reg)


class TestValidatorVoteRelease(unittest.TestCase):
    def test_vote_leaves_only_after_fsync_and_loop_stays_free(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = _cv(d); q = asyncio.Queue(); cv.peers["p"] = (None, q); cv._start_height()
                g = Gate(); cv._votelog = VoteLogWriter(cv.guard.path, fsync=g)
                ticks = 0
                async def ticker():
                    nonlocal ticks
                    while True: await asyncio.sleep(0.005); ticks += 1
                t = asyncio.create_task(ticker())
                e = asyncio.create_task(cv._emit_vote(Vote(1, 0, PREVOTE, "ab", cv.me)))
                await asyncio.sleep(0.3)
                self.assertEqual(q.qsize(), 0, "no vote before its record is durable")
                self.assertGreater(ticks, 20, "the event loop kept running during the fsync")
                self.assertFalse(cv.guard.can_sign(1, 0, PREVOTE, "cd"), "already reserved: no conflicting vote")
                self.assertEqual(g.calls, 1, "its fsync has started and not finished")
                g.go.set(); await e; t.cancel()
                m = q.get_nowait(); self.assertEqual((m["h"], m["s"], m["b"]), (1, PREVOTE, "ab"))
                self.assertIn('[1, 0, "prevote", "ab"]', open(cv.guard.path).read())
                cv._votelog.close()
        asyncio.run(go())

    def test_storage_failure_never_signs(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = _cv(d); q = asyncio.Queue(); cv.peers["p"] = (None, q); cv._start_height()
                g = Gate(); g.fail = OSError(errno.ENOSPC, "No space left on device"); g.go.set()
                cv._votelog = VoteLogWriter(cv.guard.path, fsync=g)
                await cv._emit_vote(Vote(1, 0, PREVOTE, "ab", cv.me))
                await cv._emit_vote(Vote(1, 0, PRECOMMIT, "ab", cv.me))
                self.assertEqual(q.qsize(), 0); self.assertEqual(cv.halted, "vote_log_write_failed")
                self.assertEqual(cv.stats["prevotes"] + cv.stats["precommits"], 0)
                cv._votelog.close()
        asyncio.run(go())

    def test_votes_leave_in_order(self):
        """A prevote waiting on a slow fsync is not overtaken by the precommit that follows it."""
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = _cv(d); q = asyncio.Queue(); cv.peers["p"] = (None, q); cv._start_height()
                g = Gate(); cv._votelog = VoteLogWriter(cv.guard.path, fsync=g)
                cv.engine.outbox.append(Vote(1, 0, PREVOTE, "ab", cv.me))
                p1 = asyncio.create_task(cv._pump_engine()); await asyncio.sleep(0.05)
                cv.engine.outbox.append(Vote(1, 0, PRECOMMIT, "ab", cv.me))
                p2 = asyncio.create_task(cv._pump_engine()); await asyncio.sleep(0.1)
                g.go.set(); await asyncio.gather(p1, p2)
                got = [q.get_nowait()["s"] for _ in range(q.qsize())]
                self.assertEqual(got, [PREVOTE, PRECOMMIT])
                cv._votelog.close()
        asyncio.run(go())

    def test_crash_before_fsync_sent_nothing(self):
        """A crash while a record waits for its fsync: the vote never left. After restart the record
        may or may not be in the log (it was written but not yet forced to disk). Both are safe: if
        present the guard refuses a conflicting vote; if absent, there is nothing to contradict."""
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = _cv(d); q = asyncio.Queue(); cv.peers["p"] = (None, q); cv._start_height()
                g = Gate(); cv._votelog = VoteLogWriter(cv.guard.path, fsync=g)
                e = asyncio.create_task(cv._emit_vote(Vote(1, 0, PREVOTE, "ab", cv.me)))
                await asyncio.sleep(0.1); e.cancel()           # the process "dies" here
                self.assertEqual(q.qsize(), 0)
                self.assertEqual(cv.stats["prevotes"], 0, "it was never signed")
                g2 = DoubleSignGuard(cv.guard.path)            # restart reads the log
                self.assertIn(g2.signed.get((1, 0, PREVOTE)), (None, "ab"))
                g.fail = RuntimeError("dead"); g.go.set(); cv._votelog.close()
        asyncio.run(go())


class TestFinalityInBlockTransaction(unittest.TestCase):
    def test_one_commit_per_finalized_block(self):
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "n.db"), dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))
            n.genesis(GEN)
            commits = []
            n.db.set_trace_callback(lambda sql: commits.append(sql) if sql.strip().upper().startswith("COMMIT") else None)
            for h in range(1, 6):
                n.apply_block(Block(h, n.stored_root(), sorted(ST)[h % 4], n.policy.permitted_reward(h)), final=True)
            self.assertEqual(len(commits), 5, commits)
            raw = n.db.execute("SELECT v FROM meta WHERE k='final_root'").fetchone()[0]
            self.assertEqual((n.finalized_height(), bytes(raw)), (5, n.stored_root()))
            n.close(); r = Node(os.path.join(d, "n.db"), dict(ST), reg)
            self.assertEqual(r.finalized_height(), 5); self.assertTrue(r.recover_and_verify())

    def test_live_network_with_io_thread(self):
        """4 validators over the real stack: votes go through the I/O thread and records group."""
        ports = [8010 + i for i in range(4)]
        async def go(d):
            cvs = []
            for i, k in enumerate(K):
                n = Node(os.path.join(d, f"{i}.db"), dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))
                n.genesis(GEN)
                cvs.append(ConsensusValidator(n, *k, dict(ST), "127.0.0.1", ports[i],
                                              [("127.0.0.1", ports[j]) for j in range(i)], reg))
            await asyncio.gather(*(cv.serve(10.0) for cv in cvs)); return cvs
        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d)); hs = [cv.node.height() for cv in cvs]
            self.assertGreater(min(hs), 15, hs)
            self.assertEqual(len({cv.finalized[min(hs) - 1][0] for cv in cvs}), 1)
            for cv in cvs:
                self.assertEqual(cv.node.finalized_height(), cv.node.height())
                # every vote sent went through the durable log (a record may be durable and then not
                # sent, if shutdown came during its fsync; never the other way round). RC8 (U-11): so
                # does every proposal
                signed = cv.stats["prevotes"] + cv.stats["precommits"] + cv.stats["proposals"]
                self.assertGreaterEqual(cv.stats["votelog_records"], signed)
                self.assertLessEqual(cv.stats["votelog_records"], signed + 1)
                self.assertNotIn("storage_halt", cv.stats)
                g = DoubleSignGuard(cv.guard.path)            # every sent vote is in the durable log
                self.assertGreaterEqual(len(g.signed), cv.stats["prevotes"] + cv.stats["precommits"])
            print(f"    heights {hs}, records/batches {[(cv.stats['votelog_records'], cv.stats['votelog_batches']) for cv in cvs]}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
