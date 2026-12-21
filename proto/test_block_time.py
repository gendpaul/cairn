"""
proto.test_block_time: block timestamps with Bitcoin's rules (proto.blocktime).
Run: python -m proto.test_block_time

- the median-time-past rule: accept/reject, the boundary (time == MTP refused, MTP + 1 accepted), the
  11-block window (median as Bitcoin computes it, an outlier does not move it, times need not increase);
- the future limit (node policy): a block more than MAX_FUTURE (600 s since RC8; 7200 s before) ahead
  of the node's clock is deferred
  (BlockFromFuture, not invalid) and applies once the clock advances; proposals from the future are
  prevoted nil without caching the verdict; a proposer's time is max(clock, MTP + 1);
- genesis_time: required in the network file, Unix seconds or a UTC date, enters the chain id; block 1
  must be after it; a database from before block times is refused;
- stake locks release by the median time past, not by height: hundreds of fast blocks release
  nothing, a proposer cannot push the MTP more than MAX_FUTURE past honest clocks, and blocks whose
  times pass the cliff release it;
- catch-up: QC-verified sync (finality.sync_from_dicts) and the node's sync path (_apply_items) defer
  a certified future block without blaming the sender, keep what applied before it, hold further
  requests, and finish once the clock gets there; a finalized decision (_commit) is retried the same
  way and never wedges the node;
- wire format: "time" is required and type-checked, and the block id covers it.
No network: everything runs in one process without opening a port.
"""
import asyncio, json, os, tempfile, time, unittest
from dataclasses import replace
from . import admission as adm
from . import blocktime as bt
from . import cairn_node as CN
from .blocktime import BlockFromFuture, iso, MAX_FUTURE
from .bft_net import ConsensusValidator
from .consensus_min import Block
from .evidence import block_id
from .finality import sync_from_dicts
from .monetary import PEB
from .node import Node, DEV_GENESIS_TIME
from .p2p import block_to_dict, block_from_dict
from .test_checkpoints import Peer, _certify
from .test_slashing import K, GEN, P, Chain, _node, reg
from . import test_locks as TL

C0 = DEV_GENESIS_TIME + 10_000          # a fixed "now" for injected clocks (after the dev genesis time)


def clocked(n, t):
    n.clock = lambda: t
    return n


def blk_at(c, t, txs=()):
    """The next block of Chain `c` (commit record included), timed `t`."""
    return replace(c.block(txs), time=t)


def apply_at(c, t):
    b = blk_at(c, t); c.ids[b.height] = block_id(b); c.items.append(block_to_dict(b)); c.n.apply_block(b)


class TestMedianTimePast(unittest.TestCase):
    def test_accept_reject_and_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); c = Chain(n)
            self.assertEqual((n.block_time(), n.median_time_past()), (DEV_GENESIS_TIME,) * 2, "genesis time")
            for t in (DEV_GENESIS_TIME - 1, DEV_GENESIS_TIME):
                self.assertIn("not after the median time past", n.block_error(blk_at(c, t)))
            self.assertIsNone(n.block_error(blk_at(c, DEV_GENESIS_TIME + 1)), "MTP + 1 is the earliest time")
            c.to(12)
            mtp = n.median_time_past()
            self.assertIn("not after the median time past", n.block_error(blk_at(c, mtp)), "time == MTP refused")
            self.assertIn("not after the median time past", n.block_error(blk_at(c, mtp - 100)))
            self.assertIsNone(n.block_error(blk_at(c, mtp + 1)), "MTP + 1 accepted")
            with self.assertRaises(ValueError): n.apply_block(blk_at(c, mtp))
            self.assertEqual(n.height(), 12, "nothing applied")
            for bad in (-1, 1.5, "1", True, bt.MAX_TIME + 1):
                self.assertIsNotNone(n.block_error(blk_at(c, bad)), bad)

    def test_eleven_block_window(self):
        times = [C0 - 5000 + x for x in (10, 30, 20, 50, 40, 70, 60, 90, 80, 100, 95, 85, 120, 110, 5000, 130)]
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); c = Chain(n); seen = [DEV_GENESIS_TIME]
            for t in times:
                self.assertGreater(t, n.median_time_past())
                apply_at(c, t); seen.append(t)
                w = seen[-11:]
                self.assertEqual(bt.recent_times(n.state), w, "the state keeps the last 11 times")
                self.assertEqual(n.median_time_past(), sorted(w)[len(w) // 2], "Bitcoin's median")
                self.assertEqual(n.block_time(), t)
            # times need not increase: below the newest block but above the MTP is fine
            self.assertLess(n.median_time_past() + 1, max(seen[-11:]))
            apply_at(c, n.median_time_past() + 1)
            # one outlier (C0 - 5000 + 5000 = C0) did not move the median past the others
            self.assertLess(n.median_time_past(), C0 - 4800)
            self.assertTrue(n.recover_and_verify(), "the window is in the state root")

    def test_proposer_time(self):
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); c = Chain(n)
            self.assertEqual(n.next_block_time(), C0, "the clock, when it is after the MTP")
            self.assertEqual(n.build_block().time, C0)
            apply_at(c, C0 + MAX_FUTURE // 2)              # RC8: was C0 + 3000, beyond the 600 s limit now
            clocked(n, C0 - 50)                            # a clock behind the chain
            self.assertEqual(n.next_block_time(), n.median_time_past() + 1)
            self.assertIsNone(n.block_error(blk_at(c, n.next_block_time())))
            n2 = Node(os.path.join(d, "plain.db"), {"x": 1}, reg)
            n2.genesis([("x", 1, 1)])
            self.assertEqual(n2.next_block_time(), 0, "no admission: no block time")


class TestFuture(unittest.TestCase):
    def test_deferred_then_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); c = Chain(n); c.to(3)
            ok, late = blk_at(c, C0 + MAX_FUTURE), blk_at(c, C0 + MAX_FUTURE + 1)
            self.assertIsNone(n.block_error(ok), "exactly MAX_FUTURE ahead is fine")
            err = n.block_error(late)
            self.assertTrue(err.startswith("BlockFromFuture"), err)
            with self.assertRaises(BlockFromFuture) as cm: n.apply_block(late, final=True)
            self.assertEqual((cm.exception.height, cm.exception.wait), (4, 1))
            self.assertEqual(n.height(), 3, "deferred: nothing applied")
            clocked(n, C0 + 1)                             # the clock reaches time - MAX_FUTURE
            n.apply_block(late, final=True)
            self.assertEqual((n.height(), n.block_time()), (4, C0 + MAX_FUTURE + 1))

    def test_future_proposal_prevoted_nil_without_caching(self):
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); c = Chain(n)
            cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, serve_sync=False)
            b = blk_at(c, C0 + MAX_FUTURE + 60); bid = block_id(b)
            self.assertFalse(cv._proposal_valid(bid, b))
            self.assertEqual(cv.stats["prop_future"], 1)
            self.assertNotIn(bid, cv.__dict__.get("_validity", {}), "not remembered as invalid")
            clocked(n, C0 + 60)
            self.assertTrue(cv._proposal_valid(bid, b), "valid once the clock gets there")
            bad = blk_at(c, DEV_GENESIS_TIME)
            self.assertFalse(cv._proposal_valid(block_id(bad), bad))
            self.assertIs(cv._validity[block_id(bad)], False, "a truly invalid block is remembered")


class TestGenesisTime(unittest.TestCase):
    def test_node_genesis(self):
        with tempfile.TemporaryDirectory() as d:
            a = _node(d, "a.db")
            b = Node(os.path.join(d, "b.db"), {}, reg, policy=a.policy)
            b.genesis(GEN, admission=P, genesis_time=DEV_GENESIS_TIME + 1)
            self.assertNotEqual(a.chain_id, b.chain_id, "the chain id covers the genesis time")
            self.assertEqual(bt.genesis_time(b.state), DEV_GENESIS_TIME + 1)
            c = Node(os.path.join(d, "c.db"), {}, reg, policy=a.policy)
            c.genesis(GEN, admission=P, genesis_time=iso(DEV_GENESIS_TIME))
            self.assertEqual(c.chain_id, a.chain_id, "a date and its Unix seconds are the same genesis")
            for gt, why in ((0, "out of range"), ("soon", "YYYY-MM-DD"), (1.5, "Unix seconds")):
                e = Node(os.path.join(d, f"e{why[:3]}.db"), {}, reg, policy=a.policy)
                with self.assertRaises(ValueError) as cm: e.genesis(GEN, admission=P, genesis_time=gt)
                self.assertIn(why, str(cm.exception)); e.close()
            f = Node(os.path.join(d, "f.db"), {k[0]: 1 for k in K}, reg)
            with self.assertRaises(ValueError) as cm: f.genesis(GEN, genesis_time=DEV_GENESIS_TIME)
            self.assertIn("needs on-chain admission", str(cm.exception))

    def test_network_file_requires_it(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"network": "time-test", "genesis_message": "block time test", "admission": P.to_dict(),
                    "alloc": [[a, b, s] for a, b, s in GEN]}
            def load(**kw):
                net = {**base, **kw}; net = {k: v for k, v in net.items() if v is not None}
                p = os.path.join(d, "net.json")
                with open(p, "w") as f: json.dump(net, f)
                return CN.load_network(p)
            with self.assertRaises(CN.NodeError) as cm: load()
            self.assertIn("lacks 'genesis_time'", str(cm.exception))
            a = load(genesis_time=1_767_225_600); b = load(genesis_time="2026-01-01T00:00:00Z")
            self.assertEqual((a["genesis_time"], b["genesis_time"]), (1_767_225_600, 1_767_225_600))
            self.assertEqual(CN.chain_id_of(a), CN.chain_id_of(b))
            self.assertNotEqual(CN.chain_id_of(a), CN.chain_id_of(load(genesis_time=1_767_225_601)))
            for bad in ("2026-01-01", "2026-01-01T00:00:00+01:00", 1.5, True, -5, "2026-02-29T00:00:00Z"):
                with self.assertRaises(CN.NodeError, msg=repr(bad)): load(genesis_time=bad)

    def test_database_without_block_times_is_refused(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); p = n.path; n.close()
            db = sqlite3.connect(p)
            db.execute("DELETE FROM leaves WHERE key IN (?, ?)", (bt.K_TIME, bt.K_GTIME)); db.commit(); db.close()
            with self.assertRaises(ValueError) as cm: Node(p, {}, reg)
            self.assertIn("before block timestamps", str(cm.exception))


class TestLocksByTime(unittest.TestCase):
    """The reason for block times: a lock measured in heights could be released early by validators
    with most of the stake producing blocks fast. Measured by the median time past, it cannot."""
    def test_fast_blocks_do_not_release_a_lock(self):
        with tempfile.TemporaryDirectory() as d:
            cliff, end = TL.GT + 10_000, TL.GT + 20_000
            n = TL.node(d, locks=[(TL.F[0], 10_000, cliff, end)])
            now = cliff - MAX_FUTURE - 100                          # an honest clock MAX_FUTURE + 100 s before the cliff
            clocked(n, now)
            for _ in range(600):                                    # 600 blocks as fast as the rules allow
                n.apply_block(TL.block(n))
            self.assertEqual(n.height(), 600)
            self.assertLess(n.median_time_past() - TL.GT, 130, "600 blocks moved the MTP by ~1 s per 5 blocks")
            self.assertIn("at most 0 can be unbonded now", TL.try_tx(n, TL.tx(n, TL.F, "unbond", 100)))
            # proposers that stamp every block as late as honest nodes accept still stop MAX_FUTURE out
            k = 0
            while n.median_time_past() < now + MAX_FUTURE:
                n.apply_block(TL.block(n, t=now + MAX_FUTURE)); k += 1
            self.assertEqual((k, n.median_time_past()), (6, cliff - 100), "six blocks set the median")
            self.assertIn("not after the median time past", n.block_error(TL.block(n, t=now + MAX_FUTURE)))
            self.assertTrue(n.block_error(TL.block(n, t=now + MAX_FUTURE + 1)).startswith("BlockFromFuture"),
                            "no further until the honest clocks move")
            clocked(n, now + 1)                                     # one second later
            self.assertIn("at most 0 can be unbonded now", TL.try_tx(n, TL.tx(n, TL.F, "unbond", 100)))
            # one block far ahead (as if from a validator whose clock is wrong) does not move the median
            clocked(n, end + 10**6)
            n.apply_block(TL.block(n, t=end + 10**6))
            self.assertEqual(n.median_time_past(), cliff - 100)
            self.assertIn("at most 0 can be unbonded now", TL.try_tx(n, TL.tx(n, TL.F, "unbond", 100)))

    def test_times_past_the_cliff_release_it(self):
        with tempfile.TemporaryDirectory() as d:
            n = TL.node(d)
            TL.advance_mtp(n, TL.CLIFF)
            h = n.height()
            self.assertLess(h, 10, "few blocks: time, not height, is what counts")
            self.assertIn("at most 0 can be unbonded now", TL.try_tx(n, TL.tx(n, TL.F, "unbond", 100)))
            TL.advance_mtp(n, TL.GT + 4_000)
            self.assertIsNone(TL.try_tx(n, TL.tx(n, TL.F, "unbond", 5_000)), "half released at half time")
            self.assertLess(n.height(), 25)
            st = __import__("proto.wallet", fromlist=["stake_status"]).stake_status(n, TL.F[0])
            self.assertEqual(st["median_time_past"], TL.GT + 4_000)
            self.assertEqual((st["lock"]["cliff_utc"], st["lock"]["end_utc"]), (iso(TL.CLIFF), iso(TL.END)))
            self.assertEqual(st["lock"]["locked_now"], 5_000)

    def test_lock_judged_at_the_parent_mtp(self):
        """BIP113: a block's own time does not count for its transactions, only the parent's MTP."""
        with tempfile.TemporaryDirectory() as d:
            n = TL.node(d)
            TL.advance_mtp(n, TL.END - 1)
            t = TL.tx(n, TL.F, "unbond", 10_000)
            self.assertIn("stake is locked", n.block_error(TL.block(n, [t], t=TL.END + 5000)),
                          "a late time on the block itself releases nothing")
            TL.advance_mtp(n, TL.END)
            self.assertIsNone(TL.try_tx(n, t))


class TestCatchUp(unittest.TestCase):
    """A full node whose clock is behind receives certified blocks from the future."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        src = clocked(_node(cls.tmp.name, "src.db"), C0); ch = Chain(src)
        ch.to(5)
        clocked(src, C0 + 20_000); ch.to(10)               # blocks 6..10 are 20,000 s later
        cls.items = _certify(src, ch.items)
        cls.times = [block_from_dict(x["blk"]).time for x in cls.items]
        src.close()

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def test_qc_sync_defers_and_resumes(self):
        n = clocked(_node(self.tmp.name, "a.db"), C0 + 100)
        ids = []
        with self.assertRaises(BlockFromFuture) as cm: sync_from_dicts(n, self.items, reg, ids)
        self.assertEqual(cm.exception.height, 6)
        self.assertEqual((n.height(), len(ids)), (5, 5), "the blocks before it applied and stay applied")
        n.close(); n = clocked(Node(n.path, {}, reg), C0 + 100)
        self.assertEqual(n.height(), 5, "and are durable")
        clocked(n, self.times[5] - MAX_FUTURE)
        self.assertEqual(sync_from_dicts(n, self.items[5:], reg), 5)
        self.assertEqual(n.height(), 10)
        n.close()

    def test_node_sync_path_defers_without_blame(self):
        n = clocked(_node(self.tmp.name, "b.db"), C0 + 100)
        cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
        peer = Peer("crn1server", h=10)
        req = {"rid": 1, "q": peer, "addr": peer.addr, "t": 0, "frm": 1, "to": 10}
        self.assertFalse(asyncio.run(cv._apply_items(self.items, req)))
        self.assertEqual(n.height(), 5)
        self.assertEqual(cv.certstore.max_height(), 5, "what applied is stored and can be served")
        self.assertEqual(cv.stats["future_deferred"], 1)
        self.assertNotIn("crn1server", cv._banned); self.assertFalse(getattr(peer, "kick", False))
        self.assertNotIn(peer.addr, cv._peer_busy, "the server did nothing wrong")
        self.assertEqual(cv._todo, [[6, 10]], "the rest is fetched again later")
        self.assertTrue(cv._future_held(6, time.monotonic()))
        cv.peers = {peer.addr: (None, peer)}; cv._enqueue = lambda q, m, sync=False: q.sent.append(m)
        cv._request_next()
        self.assertEqual(peer.sent, [], "no request while the next block waits for the clock")
        self.assertGreaterEqual(cv.stats["future_held"], 1)
        # the clock catches up; the hold runs out (FUTURE_RETRY_MAX at most) and sync resumes
        clocked(n, self.times[5] - MAX_FUTURE); cv._future_hold = (6, 0.0)
        cv._request_next()
        self.assertEqual([(m["t"], m["frm"]) for m in peer.sent], [("get_blocks", 6)])
        req2 = {"rid": 2, "q": peer, "addr": peer.addr, "t": 0, "frm": 6, "to": 10}
        self.assertTrue(asyncio.run(cv._apply_items(self.items[5:], req2)))
        self.assertEqual((n.height(), cv.certstore.max_height()), (10, 10))
        n.close(); cv.certstore.close()

    def test_finalized_future_decision_does_not_wedge(self):
        """The validator set finalized a block more than MAX_FUTURE ahead of this node's clock (its clock
        is wrong): the commit is retried, not dropped, and applies when the clock gets there."""
        n = clocked(_node(self.tmp.name, "c.db"), C0 + 100)
        sync_from_dicts(n, self.items[:5], reg)
        cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, serve_sync=False)
        b = block_from_dict(self.items[5]["blk"]); bid = block_id(b)

        async def go(clock):
            clocked(n, clock)
            cv._start_height(); cv.blocks[bid] = b; cv.engine.decision = bid
            await cv._pump_engine()
            return cv._future_timer
        timer = asyncio.run(go(C0 + 100))
        self.assertEqual(n.height(), 5, "deferred")
        self.assertIsNone(cv.halted)
        self.assertEqual(cv.stats.get("apply_fail", 0), 0, "not counted as a failed (invalid) block")
        self.assertEqual(cv.stats["future_deferred"], 1)
        self.assertIsNotNone(timer, "a retry was scheduled")
        self.assertLessEqual(cv._future_hold[1] - time.monotonic(), cv.FUTURE_RETRY_MAX)
        asyncio.run(go(self.times[5] - MAX_FUTURE))
        self.assertEqual(n.height(), 6, "applied once the clock reached time - MAX_FUTURE")
        n.close()

    def test_retry_timer_fires(self):
        """The scheduled retry itself commits the block (nothing else arrives meanwhile)."""
        n = clocked(_node(self.tmp.name, "d.db"), C0 + 100)
        sync_from_dicts(n, self.items[:5], reg)
        cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, serve_sync=False)
        b = block_from_dict(self.items[5]["blk"]); bid = block_id(b)
        wait_until = self.times[5] - MAX_FUTURE

        async def go():
            # the clock is 0.6 s short of the block: the retry comes about 1.1 s later
            t0 = time.time()
            n.clock = lambda: wait_until - 0.6 + (time.time() - t0)
            cv._start_height(); cv.blocks[bid] = b; cv.engine.decision = bid
            await cv._pump_engine()
            self.assertEqual(n.height(), 5)
            for _ in range(40):
                await asyncio.sleep(0.1)
                if n.height() == 6: break
        asyncio.run(go())
        self.assertEqual(n.height(), 6, "the timer retried the commit")
        n.close()


class TestWire(unittest.TestCase):
    def test_time_is_required_and_covered_by_the_id(self):
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0)
            b = n.build_block(); dct = block_to_dict(b)
            self.assertEqual(dct["time"], C0)
            self.assertEqual(block_from_dict(dct).time, C0)
            for bad in (None, "1", 1.5, True, -1, 1 << 64):
                x = dict(dct)
                if bad is None: del x["time"]
                else: x["time"] = bad
                with self.assertRaises(ValueError, msg=repr(bad)): block_from_dict(x)
            b2 = Block(b.height, b.parent_root, b.proposer, b.reward, b.txs, time=C0 + 1)
            self.assertNotEqual(block_id(b), block_id(b2), "proposals and votes cover the time")

    def test_status_and_explorer_show_it(self):
        from . import explorer
        with tempfile.TemporaryDirectory() as d:
            n = clocked(_node(d), C0); Chain(n).to(3); p = n.path
            mtp, last = n.median_time_past(), n.block_time(); n.close()
            snap = explorer.snapshot(p)
            self.assertEqual((snap["block_time"], snap["median_time_past"]), (last, mtp))


if __name__ == "__main__":
    unittest.main(verbosity=2)
