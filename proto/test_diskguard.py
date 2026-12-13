"""
proto.test_diskguard — V-044 node-level storage protection.
Run: python -m proto.test_diskguard

1. DiskGuard levels: OK / WARN / CRITICAL from free space on EVERY watched volume (checked
   independently), WARN from projected growth, and a RESUME threshold with hysteresis.
2. Storage-error classification (disk full / read-only / I/O vs ordinary invalid input).
3. A vote-log write failure stops the validator WITHOUT signing (record-before-sign), instead of
   escaping into the connection handler.
4. A ledger write failure halts the validator; the durable ledger is unchanged; the halt marker
   blocks restart until space returns; restart re-verifies the ledger and archives the marker.
5. A CRITICAL disk level shuts a live validator down gracefully, ahead of its scheduled end.
The real-kernel version (an actual full tmpfs, 4 live validators) is proto/diskfull_live.py.
"""
import asyncio, errno, os, sqlite3, tempfile, time, unittest
from .crypto_core import SuiteRegistry, address
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .bft import Engine, Vote, PREVOTE
from .bft_net import ConsensusValidator, SUITE
from . import diskguard as DG

reg = SuiteRegistry()
MB = 1_000_000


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


class FakeFree:
    def __init__(self, **free): self.v = dict(free)
    def __call__(self, path): return self.v[path]


class TestDiskGuardLevels(unittest.TestCase):
    def test_levels_use_the_lowest_volume(self):
        f = FakeFree(guest=50 * MB, host=50 * MB)
        g = DG.DiskGuard({"guest": "guest", "host": "host"}, warn_free=20 * MB,
                         critical_free=5 * MB, usage_fn=f)
        self.assertEqual(g.sample()["level"], "ok")
        f.v["host"] = 10 * MB                            # only the HOST volume is low
        s = g.sample()
        self.assertEqual(s["level"], "warn")
        self.assertEqual(s["min_free"], 10 * MB)
        f.v["guest"] = 4 * MB
        self.assertEqual(g.sample()["level"], "critical")

    def test_growth_projection_warns_early(self):
        f = FakeFree(d=100 * MB)
        with tempfile.TemporaryDirectory() as d:
            fp = os.path.join(d, "db")
            g = DG.DiskGuard({"d": "d"}, footprint=[fp], warn_free=20 * MB, critical_free=5 * MB,
                             warn_eta_s=3600, usage_fn=f)
            for i in range(5):                           # 1 MB per simulated second of growth
                with open(fp, "wb") as fh: fh.write(b"x" * (i * MB))
                s = g.sample(now=1000.0 + i)
            self.assertGreater(s["growth_bps"], 0.9 * MB)
            self.assertEqual(s["level"], "warn", "95 MB headroom at ~1 MB/s is < 1 h away")
            self.assertLess(s["eta_critical_s"], 200)

    def test_resume_hysteresis_and_threshold_validation(self):
        f = FakeFree(d=7 * MB)
        g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB, resume_free=10 * MB,
                         usage_fn=f)
        self.assertFalse(g.may_resume()[0], "above critical but below resume -> stay halted")
        f.v["d"] = 11 * MB
        self.assertTrue(g.may_resume()[0])
        with self.assertRaises(ValueError):
            DG.DiskGuard({"d": "d"}, warn_free=5 * MB, critical_free=10 * MB, usage_fn=f)

    def test_unreachable_volume_counts_as_full(self):
        def boom(p): raise OSError(errno.ENOENT, "gone")
        g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB, usage_fn=boom)
        self.assertEqual(g.sample()["level"], "critical")


class TestClassification(unittest.TestCase):
    def test_storage_errors(self):
        self.assertTrue(DG.is_storage_error(OSError(errno.ENOSPC, "No space left on device")))
        self.assertTrue(DG.is_storage_error(OSError(errno.EROFS, "Read-only file system")))
        self.assertTrue(DG.is_storage_error(sqlite3.OperationalError("database or disk is full")))
        self.assertTrue(DG.is_storage_error(sqlite3.OperationalError("disk I/O error")))
        self.assertFalse(DG.is_storage_error(sqlite3.OperationalError("no such table: x")))
        self.assertFalse(DG.is_storage_error(ValueError("state root mismatch")))
        self.assertFalse(DG.is_storage_error(OSError(errno.ECONNRESET, "reset")))


class TestValidatorStorageHalt(unittest.TestCase):
    def _cv(self, d, proposer=False, **kw):
        vals = _vals(4)
        nd, stakes = _node(d, vals)
        prop = Engine(vals[0][0], 1, stakes).proposer(0)
        me = next(v for v in vals if (v[0] == prop) == proposer)
        return ConsensusValidator(nd, me[0], me[1], me[2], stakes, "127.0.0.1", 0, [], reg, **kw)

    def test_vote_log_failure_never_signs(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._cv(d)
                q = asyncio.Queue(); cv.peers["p"] = (None, q)
                cv._start_height()
                def full(*a): raise OSError(errno.ENOSPC, "No space left on device")
                cv.guard.record = full
                await cv._emit_vote(Vote(1, 0, PREVOTE, None, cv.me))
                self.assertEqual(q.qsize(), 0, "no vote may leave a node whose vote log failed")
                self.assertEqual(cv.stats["prevotes"], 0)
                self.assertEqual(cv.halted, "vote_log_write_failed")
                self.assertTrue(cv._stop_evt.is_set())
                self.assertEqual(DG.read_halt_marker(cv.node.path)["reason"], "vote_log_write_failed")
                # and it stays silent afterwards even if storage recovers
                del cv.guard.record
                await cv._emit_vote(Vote(1, 0, PREVOTE, None, cv.me))
                self.assertEqual(q.qsize(), 0)
        asyncio.run(go())

    def test_ledger_write_failure_halts_and_restart_is_gated(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._cv(d, proposer=True)
                cv._start_height()                       # proposer builds block 1
                bid = next(iter(cv.blocks))
                real = cv.node._commit_block
                def full(*a):
                    raise sqlite3.OperationalError("database or disk is full")
                cv.node._commit_block = full
                await cv._commit(bid)
                self.assertEqual(cv.halted, "ledger_write_failed")
                self.assertNotIn("apply_fail", cv.stats, "storage failure is not an invalid block")
                self.assertEqual(cv.node.height(), 0, "nothing half-written to the durable ledger")
                cv.node._commit_block = real
                # a second commit attempt after the halt is refused outright
                await cv._commit(bid)
                self.assertEqual(cv.node.height(), 0)
                path = cv.node.path; vals_set = dict(cv.node.validators); cv.node.close()

                # restart: low space -> refused; space back -> ledger re-verified, marker archived
                f = FakeFree(d=7 * MB)
                g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB,
                                 resume_free=10 * MB, usage_fn=f)
                nd2 = Node(path, vals_set, reg)
                with self.assertRaises(DG.StorageHalted):
                    DG.preflight(nd2, g, path + ".certs")
                f.v["d"] = 50 * MB
                rep = DG.preflight(nd2, g, path + ".certs")
                self.assertTrue(rep["resumed"])
                self.assertEqual(rep["ledger_verified_height"], 0)
                self.assertIsNone(DG.read_halt_marker(path))
                self.assertTrue(any(n.startswith(os.path.basename(path) + ".halt.resolved")
                                    for n in os.listdir(d)), "marker archived, not deleted")
                nd2.close()
        asyncio.run(go())

    def test_preflight_refuses_critical_without_marker(self):
        with tempfile.TemporaryDirectory() as d:
            vals = _vals(4); nd, _ = _node(d, vals)
            g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB,
                             usage_fn=FakeFree(d=1 * MB))
            with self.assertRaises(DG.StorageHalted):
                DG.preflight(nd, g)
            nd.close()

    def test_space_is_checked_before_the_database_is_opened(self):
        """Live tmpfs finding: on a full volume SQLite fails while OPENING (journal mode), so the disk
        check must come first and an open-time storage error must become a clean refusal."""
        with tempfile.TemporaryDirectory() as d:
            g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB,
                             usage_fn=FakeFree(d=1 * MB))
            opened = []
            with self.assertRaises(DG.StorageHalted):
                DG.open_node_checked(lambda: opened.append(1), os.path.join(d, "n.db"), g)
            self.assertEqual(opened, [], "must refuse before touching the database")
            g_ok = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB,
                                usage_fn=FakeFree(d=100 * MB))
            def boom(): raise sqlite3.OperationalError("disk I/O error")
            with self.assertRaises(DG.StorageHalted):
                DG.open_node_checked(boom, os.path.join(d, "n.db"), g_ok)

    def test_critical_level_stops_serve_early(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                g = DG.DiskGuard({"d": "d"}, warn_free=20 * MB, critical_free=5 * MB, interval=0.2,
                                 usage_fn=FakeFree(d=1 * MB))
                cv = self._cv(d, disk_guard=g)
                cv.port = 7790
                t = time.monotonic()
                await cv.serve(60.0)
                return cv, time.monotonic() - t
        cv, dt = asyncio.run(go())
        self.assertEqual(cv.halted, "disk_critical")
        self.assertLess(dt, 10.0, "graceful shutdown well before the 60 s scheduled end")
        self.assertEqual(cv.stats["disk_level"], "critical")


if __name__ == "__main__":
    unittest.main(verbosity=2)
