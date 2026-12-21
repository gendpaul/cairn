"""
proto.test_checkpoints: V-080, long-range attack. Trusted checkpoints and the weak-subjectivity window.
Run: python -m proto.test_checkpoints

The attack: keys that held stake at some past height sign a second history from there on. Their
certificates are valid for the validator set of those heights, so a node that trusts only genesis
cannot tell the false history from the real one. A checkpoint [height, block id] from a source the
operator trusts pins the real history:
- sync refuses a block at a checkpoint height with another id, and bans the peer that served it
  (checked before the certificate, so whatever certificate comes with it);
- if a false history was synced below the checkpoint, the checkpoint's real block does not follow
  from the stored state: the node stops and refuses to start on that database;
- a node whose stored chain disagrees with a configured checkpoint refuses to start;
- the weak-subjectivity guard holds sync at the window's edge (refuse) or flags it (warn);
- V-106: the guard also judges the newest trusted block by the node's own clock, so peers that report a
  low tip cannot hide that the node is stale; T-1 (RC8): it judges the trusted block's median time past
  against a trusting period shorter than the unbonding period, so it errs on the safe (early) side;
- network file, config and --checkpoint parsing; adding checkpoints does not change the chain id.
No network: everything here runs in one process without opening a port.
"""
import asyncio, json, os, tempfile, types, unittest
from . import cairn_node as CN
from . import checkpoints as CP
from .bft import PRECOMMIT
from .bft_net import ConsensusValidator
from .certstore import CertStore
from .checkpoints import CheckpointConflict
from .evidence import block_id
from .finality import sync_from_dicts
from .monetary import PEB
from .p2p import block_from_dict
from .test_slashing import K, BY, Chain, _node, _tx, _vote, reg

N = 30          # honest history length
FORK = 4        # first height of the false history
FORGED_TO = 12


def _certify(src, dicts):
    """Wire items {"blk", "cert"}: every block certified by ALL validators of its height (the
    certificate a long-range attacker can make with the keys of that former set)."""
    out = []
    for x in json.loads(json.dumps(dicts)):
        b = block_from_dict(x)
        out.append({"height": b.height, "blk": x, "cert": [_vote(BY[a], b.height, 0, PRECOMMIT, block_id(b), src.chain_id)
                                       for a in sorted(src.validator_set_at(b.height))]})
    return out


def _histories(d):
    """(honest items 1..N, honest ids, forged items FORK..FORGED_TO, forged ids). The forged history
    shares blocks 1..FORK-1 and differs from FORK on (one more bond transaction), signed by the same
    keys: the validator set of those heights."""
    a = _node(d, "honest"); ca = Chain(a); ca.to(N)
    honest = _certify(a, ca.items)
    b = _node(d, "forged")
    for x in honest[:FORK - 1]: b.apply_block(block_from_dict(x["blk"]))
    cb = Chain(b); cb.ids = {h: ca.ids[h] for h in range(1, FORK)}
    cb.step([_tx(K[2], "bond", 5000, 1)]); cb.to(FORGED_TO)
    forged = _certify(b, cb.items)
    a.close(); b.close()
    assert ca.ids[FORK] != cb.ids[FORK] and ca.ids[FORK - 1] == cb.ids[FORK - 1]
    return honest, ca.ids, forged, cb.ids


class Peer:
    """Stands in for a connected peer: records what is sent to it."""
    def __init__(self, ident, h=0, addr="192.0.2.1:7200"):
        self.ident = ident; self.status_h = h; self.srv = True; self.lo = 1; self.addr = addr
        self.inbound = False; self.ip = addr.split(":")[0]; self.sent = []
    def put_nowait(self, m): self.sent.append(m)


class TestSync(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.honest, cls.hid, cls.forged, cls.fid = _histories(cls.tmp.name)
        cls.prefix = cls.honest[:FORK - 1]

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def _dst(self, name, cps):
        n = _node(self.tmp.name, name); n.set_checkpoints(cps); return n

    def test_without_a_checkpoint_the_false_history_is_accepted(self):
        # the attack this finding is about: valid certificates, wrong history
        n = self._dst("plain", {})
        self.assertEqual(sync_from_dicts(n, self.prefix + self.forged, reg), FORGED_TO)
        n.close()

    def test_conflicting_block_at_the_checkpoint_is_refused(self):
        n = self._dst("at_fork", {FORK: self.hid[FORK]})
        with self.assertRaises(CheckpointConflict) as cm:
            sync_from_dicts(n, self.prefix + self.forged, reg)
        e = cm.exception
        self.assertEqual((e.height, e.want, e.got, e.own), (FORK, self.hid[FORK], self.fid[FORK], False))
        self.assertEqual(n.height(), FORK - 1, "nothing at or past the checkpoint applied")
        # the real history then applies, through and past the checkpoint
        self.assertEqual(sync_from_dicts(n, self.honest[FORK - 1:], reg), N - FORK + 1)
        self.assertEqual(n.height(), N)
        n.close()

    def test_refused_whatever_certificate_comes_with_it(self):
        n = self._dst("nocert", {FORK: self.hid[FORK]})
        bad = [dict(self.forged[0], cert=[])]
        with self.assertRaises(CheckpointConflict):
            sync_from_dicts(n, self.prefix + bad, reg)
        n.close()

    def test_matching_chain_passes(self):
        n = self._dst("match", {FORK: self.hid[FORK], 8: self.hid[8], N: self.hid[N]})
        ids = []
        self.assertEqual(sync_from_dicts(n, self.honest, reg, ids), N)
        self.assertEqual(dict(ids)[8], self.hid[8])
        n.close()

    def test_false_history_below_the_checkpoint_stops_at_it(self):
        # the checkpoint is above the fork: the false blocks below it are only recognised when the
        # checkpoint's real block does not follow from them (block ids chain through state roots)
        n = self._dst("below", {8: self.hid[8]})
        with self.assertRaises(CheckpointConflict) as cm:
            sync_from_dicts(n, self.prefix + self.forged, reg)
        self.assertEqual((cm.exception.height, cm.exception.own), (8, False))
        self.assertEqual(n.height(), 7)
        with self.assertRaises(CheckpointConflict) as cm:
            sync_from_dicts(n, self.honest[7:], reg)
        self.assertTrue(cm.exception.own, "the stored chain is the one that is wrong")
        self.assertEqual(n.height(), 7)
        n.close()

    def test_proposal_and_commit_checks(self):
        n = self._dst("live", {FORK: self.hid[FORK]})
        sync_from_dicts(n, self.prefix, reg)
        self.assertIn("CheckpointConflict", n.block_error(block_from_dict(self.forged[0]["blk"])))
        self.assertIsNone(n.block_error(block_from_dict(self.honest[FORK - 1]["blk"])))
        with self.assertRaises(CheckpointConflict):
            n.apply_block(block_from_dict(self.forged[0]["blk"]), final=True)
        n.close()


class TestNode(unittest.TestCase):
    """The ConsensusValidator side: ban the serving peer, stop on an own-chain conflict, startup check."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.honest, cls.hid, cls.forged, cls.fid = _histories(cls.tmp.name)
        cls.prefix = cls.honest[:FORK - 1]

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def _cv(self, name, cps, **kw):
        n = _node(self.tmp.name, name)
        return ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, checkpoints=cps, **kw)

    def _close(self, cv):
        cv.node.close(); cv.certstore.close()

    def test_serving_peer_is_banned_and_sync_continues(self):
        cv = self._cv("ban", {8: self.hid[8]}); bad = Peer("crn1attacker"); good = Peer("crn1honest")
        req = {"rid": 1, "q": bad, "addr": bad.addr, "t": 0, "frm": 1, "to": FORGED_TO}
        ok = asyncio.run(cv._apply_items(self.prefix + self.forged, req))
        self.assertFalse(ok)
        self.assertIn("crn1attacker", cv._banned); self.assertTrue(getattr(bad, "kick", False))
        self.assertEqual(cv.stats["checkpoint_conflict"], 1)
        self.assertEqual(cv.node.height(), 7)
        self.assertEqual(cv.certstore.max_height(), 7, "the applied prefix is stored, the conflict is not")
        self.assertIsNone(cv.halted)
        # the real block 8 does not follow from the false 1..7: the node stops and marks its database
        ok = asyncio.run(cv._apply_items(self.honest[7:], None, good))
        self.assertFalse(ok)
        self.assertEqual(cv.halted, "checkpoint_conflict"); self.assertTrue(cv._stop_evt.is_set())
        self.assertNotIn("crn1honest", cv._banned)
        self.assertEqual(cv.node.checkpoint_conflict_mark(), [8, self.hid[8]])
        path = cv.node.path; self._close(cv)
        # startup refuses that database while the checkpoint is configured
        from .node import Node
        n = Node(path, {}, reg)
        with self.assertRaises(CN.NodeError) as cm:
            CN.checkpoint_startup_check(n, {8: self.hid[8]}, path + ".certs")
        self.assertIn("Delete chain.db", str(cm.exception))
        self.assertEqual(CN.checkpoint_startup_check(n, {}, path + ".certs"), [])   # checkpoint removed
        n.close()

    def test_startup_conflict_check(self):
        cv = self._cv("stored", {})
        self.assertTrue(asyncio.run(cv._apply_items(self.prefix + self.forged, None, Peer("x"))))
        path = cv.node.path; n = cv.node; cv.certstore.close()
        certs = path + ".certs"
        with self.assertRaises(CN.NodeError) as cm:      # a later-configured checkpoint our chain contradicts
            CN.checkpoint_startup_check(n, {FORK: self.hid[FORK]}, certs)
        self.assertIn(f"block {FORK}", str(cm.exception))
        self.assertEqual(CN.checkpoint_startup_check(n, {FORK: self.fid[FORK], 99: self.hid[1]}, certs), [])
        cs = CertStore(certs); cs.prune_below(6); cs.close()                 # no record left of block 4
        self.assertEqual(CN.checkpoint_startup_check(n, {FORK: self.hid[FORK]}, certs), [FORK])
        n.close()

    def test_live_commit_of_a_conflicting_block_stops_the_node(self):
        cv = self._cv("commit", {FORK: self.hid[FORK]})
        asyncio.run(cv._apply_items(self.prefix, None, Peer("x")))
        cv._start_height()
        blk = block_from_dict(self.forged[0]["blk"]); bid = block_id(blk); cv.blocks[bid] = blk
        asyncio.run(cv._commit(bid, pump=False))
        self.assertEqual(cv.node.height(), FORK - 1)
        self.assertEqual(cv.halted, "checkpoint_conflict")
        self.assertIsNone(cv.certstore.get(FORK), "no certificate stored for it")
        self._close(cv)


class TestWeakSubjectivity(unittest.TestCase):
    """Window 20 blocks (test_slashing.P.unbond_delay)."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.honest, cls.hid, _f, _fi = _histories(cls.tmp.name)

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def _cv(self, name, mode, cps=None):
        n = _node(self.tmp.name, name)
        return ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, checkpoints=cps,
                                  ws_window=n.admission.unbond_delay, ws_mode=mode)

    def _judge(self, cv, tip):
        cv._max_peer_h = tip; cv._ws_tick(1000.0)
        self.assertIsNone(cv.ws, "not judged before the settle period")
        cv._max_peer_h = tip; cv._ws_tick(1000.0 + cv.WS_SETTLE)

    def test_refuse_stops_sync(self):
        cv = self._cv("refuse", "refuse")
        self.assertEqual(cv._ws_ceiling(), 20, "before judging: at most the window past the anchor")
        self.assertFalse(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), 20)
        self._judge(cv, 100)
        self.assertEqual((cv.ws, cv._ws_ceiling()), ("stale", 20), "stale: sync stops where it is")
        self.assertFalse(asyncio.run(cv._apply_items(self.honest[20:], None, Peer("x"))))
        self.assertEqual(cv.node.height(), 20)
        p = Peer("crn1p", h=100); cv.peers[p.addr] = (None, p)
        cv._request_next()
        self.assertEqual(p.sent, [], "and no requests go out")
        st = cv.ws_status()["weak_subjectivity"]
        self.assertEqual((st["state"], st["held_at"], st["anchor"]), ("stale", 20, 0))
        cv.node.close(); cv.certstore.close()

    def test_refuse_judged_at_once(self):
        cv = self._cv("refuse0", "refuse")
        self._judge(cv, 100)
        self.assertEqual(cv._ws_ceiling(), 0)
        self.assertFalse(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), 0)
        cv.node.close(); cv.certstore.close()

    def test_requests_stop_at_the_ceiling(self):
        cv = self._cv("req", "refuse")
        p = Peer("crn1p", h=100); cv.peers[p.addr] = (None, p)
        cv._request_next()
        self.assertTrue(p.sent)
        self.assertLessEqual(max(m["to"] for m in p.sent), 20)
        cv.node.close(); cv.certstore.close()

    def test_recent_checkpoint_passes(self):
        cv = self._cv("fresh", "refuse", {25: self.hid[25]})
        self._judge(cv, 40)                              # 40 - 25 <= 20
        self.assertEqual((cv.ws, cv._ws_ceiling()), ("ok", None))
        self.assertTrue(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), N)
        self.assertEqual(cv.ws_status()["checkpoint_passed"], f"25:{self.hid[25]}")
        cv.node.close(); cv.certstore.close()

    def test_genesis_launch_is_inside_the_window(self):
        cv = self._cv("launch", "refuse")
        self._judge(cv, 15)
        self.assertEqual(cv.ws, "ok")
        cv.node.close(); cv.certstore.close()

    def test_warn_syncs_and_flags(self):
        cv = self._cv("warn", "warn")
        self._judge(cv, 100)
        self.assertEqual((cv.ws, cv._ws_ceiling()), ("stale", None))
        self.assertTrue(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), N)
        cv.node.close(); cv.certstore.close()

    def test_off_by_default(self):
        n = _node(self.tmp.name, "off")
        cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
        self.assertIsNone(cv._ws_ceiling()); self.assertIsNone(cv.ws_status()["weak_subjectivity"])
        n.close(); cv.certstore.close()


BID = "ab" * 32


class TestWeakSubjectivityClock(unittest.TestCase):
    """V-106: window 20 blocks, and W seconds by the clock check (test_slashing.P.unbond_delay)."""
    W = 20 * 600                                         # as if 20 blocks of ten minutes

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.honest, cls.hid, _f, _fi = _histories(cls.tmp.name)
        cls.times = {x["height"]: block_from_dict(x["blk"]).time for x in cls.honest}

    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()

    def _cv(self, name, mode, clock, cps=None, window_s=W):
        n = _node(self.tmp.name, name); n.clock = lambda: clock
        return ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, checkpoints=cps,
                                  ws_window=n.admission.unbond_delay, ws_mode=mode, ws_window_s=window_s)

    def _close(self, cv): cv.node.close(); cv.certstore.close()

    def _mtp(self, h):
        """The median time past recorded by the state after block h (T-1: what the anchor is judged by)."""
        from .blocktime import median, MTP_WINDOW
        if "_g" not in type(self).__dict__:
            n = _node(self.tmp.name, "mtp-probe"); type(self)._g = n.block_time(); n.close()
        times = [type(self)._g] + [self.times[x] for x in range(1, h + 1)]
        return median(times[-MTP_WINDOW:])

    def test_stale_by_clock_although_peers_report_a_low_tip(self):
        from .blocktime import MAX_FUTURE
        n = _node(self.tmp.name, "probe"); g = n.block_time(); n.close()
        cv = self._cv("old", "refuse", g + self.W + MAX_FUTURE + 1)
        cv._max_peer_h = 3; cv._ws_tick(1000.0)          # every peer says the chain is only 3 blocks long
        self.assertEqual((cv.ws, cv._ws_ceiling()), ("stale", 0), "judged at once, without waiting for peers")
        st = cv.ws_status()["weak_subjectivity"]
        self.assertEqual((st["stale_by"], st["clock"], st["anchor_time"], st["window_seconds"]),
                         ("clock", "stale", g, self.W))
        self.assertFalse(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), 0, "refuse: nothing synced")
        self._close(cv)
        cv = self._cv("oldwarn", "warn", g + self.W + MAX_FUTURE + 1)
        cv._ws_tick(1000.0)
        self.assertEqual((cv.ws, cv._ws_ceiling(), cv.stats.get("ws_stale_clock")), ("stale", None, 1))
        self._close(cv)

    def test_fresh_node_is_not_stale(self):
        n = _node(self.tmp.name, "probe2"); g = n.block_time(); n.close()
        cv = self._cv("fresh", "refuse", g + 60)
        cv._max_peer_h = 15; cv._ws_tick(1000.0)
        self.assertIsNone(cv.ws, "the clock is fine; the tip is still being collected")
        self.assertEqual(cv._ws_clock, "ok")
        cv._ws_tick(1000.0 + cv.WS_SETTLE)
        self.assertEqual((cv.ws, cv._ws_ceiling()), ("ok", None))
        self._close(cv)

    def test_peer_tip_check_still_applies(self):
        n = _node(self.tmp.name, "probe3"); g = n.block_time(); n.close()
        cv = self._cv("tip", "refuse", g + 60)
        cv._max_peer_h = 100; cv._ws_tick(1000.0); cv._ws_tick(1000.0 + cv.WS_SETTLE)
        self.assertEqual((cv.ws, cv.ws_status()["weak_subjectivity"]["stale_by"]), ("stale", "tip"))
        self._close(cv)

    def test_clock_judged_on_the_safe_side(self):
        """T-1 (RC8): the window passed in (ws_window_s) is already the trusting period, the unbonding
        period less a margin for clock differences (CP.ws_window_seconds), so the judge adds no
        tolerance of its own: stale as soon as the anchor's median time is more than the window old.
        (RC7 added MAX_FUTURE on top, on the unsafe side; this test replaces
        test_clock_differences_within_two_hours.) A time ahead of our clock is fresh."""
        from .blocktime import MAX_FUTURE
        n = _node(self.tmp.name, "probe4"); g = n.block_time(); n.close()
        for i, (clock, want) in enumerate(((g + self.W - 1, "ok"), (g + self.W, "ok"),
                                           (g + self.W + 1, "stale"),       # RC7: ok (inside its 2-hour margin)
                                           (g + self.W + MAX_FUTURE - 1, "stale"),
                                           (g - MAX_FUTURE, "ok"))):        # the anchor ahead of our clock
            cv = self._cv(f"skew{i}", "refuse", clock)
            cv._max_peer_h = 5; cv._ws_tick(1000.0); cv._ws_tick(1000.0 + cv.WS_SETTLE)
            self.assertEqual(cv.ws, want, clock - g)
            self._close(cv)

    def test_checkpoint_judged_when_its_block_arrives(self):
        from .blocktime import MAX_FUTURE
        t25 = self.times[25]
        # stale: the checkpoint's block is older than the window by our clock
        cv = self._cv("cpold", "refuse", t25 + self.W + MAX_FUTURE + 1, {25: self.hid[25]})
        cv._ws_tick(1000.0)
        self.assertEqual((cv._ws_clock, cv._ws_ceiling()), ("pending", 25), "no further than the checkpoint")
        self.assertFalse(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        self.assertEqual(cv.node.height(), 25)
        self.assertEqual(cv._ws_anchor_time, self._mtp(25),
                         "the median time past of the block whose id is the checkpoint's (T-1)")
        cv._ws_tick(1001.0)
        self.assertEqual((cv.ws, cv._ws_ceiling(), cv._ws_why), ("stale", 25, "clock"))
        self._close(cv)
        # recent: judged ok, and with the peers' tip ok too, sync continues
        cv = self._cv("cpnew", "refuse", t25 + 60, {25: self.hid[25]})
        cv._max_peer_h = 40; cv._ws_tick(1000.0)
        self.assertTrue(asyncio.run(cv._apply_items(self.honest[:25], None, Peer("x"))))
        self.assertEqual(cv.node.height(), 25)
        cv._ws_tick(1000.0 + cv.WS_SETTLE)
        self.assertEqual((cv._ws_clock, cv.ws, cv._ws_ceiling()), ("ok", "ok", None))
        self.assertTrue(asyncio.run(cv._apply_items(self.honest[25:], None, Peer("x"))))
        self.assertEqual(cv.node.height(), N)
        self._close(cv)
        # warn mode passes the checkpoint within one batch: its time is still taken from that block
        cv = self._cv("cpwarn", "warn", t25 + self.W + MAX_FUTURE + 1, {25: self.hid[25]})
        self.assertTrue(asyncio.run(cv._apply_items(self.honest, None, Peer("x"))))
        cv._ws_tick(1000.0)
        self.assertEqual((cv._ws_anchor_time, cv.ws, cv._ws_why), (self._mtp(25), "stale", "clock"))
        self._close(cv)

    def test_off_without_seconds(self):
        n = _node(self.tmp.name, "nosec")
        cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg,
                                ws_window=n.admission.unbond_delay, ws_mode="refuse")
        self.assertIsNone(cv._ws_clock); self.assertEqual(cv._ws_ceiling(), 20)
        self._close(cv)

    def test_window_seconds_helper(self):
        """T-1 (RC8): the trusting period is the unbonding period less 3 x MAX_FUTURE (release MTP
        ahead of the clocks, this node's clock error, an anchor block's time ahead of its MTP) and
        MTP_WINDOW block intervals (the MTP's lag); None when nothing positive is left."""
        from .blocktime import MAX_FUTURE
        self.assertEqual(MAX_FUTURE, 600)
        p = types.SimpleNamespace(unbond_delay=300)
        self.assertIsNone(CP.ws_window_seconds(p, 1.0), "300 s: too short for the clock check")
        self.assertEqual(CP.ws_window_seconds(p, 600), 180_000 - 1_800 - 6_600)
        self.assertIsNone(CP.ws_window_seconds(p, 0))
        self.assertIsNone(CP.ws_window_seconds(None, 1.0))
        # V-104: a network's unbonding time wins over blocks x interval
        q = types.SimpleNamespace(unbond_delay=300, unbond_time=1_814_400)
        self.assertEqual(CP.ws_window_seconds(q, 1.0), 1_814_400 - 1_800 - 11)
        self.assertEqual(CP.ws_window_seconds(q, 5.0), 1_814_400 - 1_800 - 55, "mainnet: 21 days less 31 min")

    def test_window_blocks_helper(self):
        """T-1 (RC8): the tip check's window lies inside the unbonding delay: stake unbonded up to
        epoch + delay blocks before the anchor still voted at it."""
        self.assertEqual(CP.ws_window_blocks(types.SimpleNamespace(unbond_delay=362_880, epoch=720, delay=2)),
                         362_880 - 722)
        self.assertEqual(CP.ws_window_blocks(types.SimpleNamespace(unbond_delay=20, epoch=10, delay=2)), 8)
        self.assertEqual(CP.ws_window_blocks(types.SimpleNamespace(unbond_delay=3, epoch=10, delay=2)), 1)
        self.assertIsNone(CP.ws_window_blocks(None))


class TestParsing(unittest.TestCase):
    def test_parse_checkpoint(self):
        self.assertEqual(CP.parse_checkpoint(f"12:{BID}"), (12, BID))
        self.assertEqual(CP.parse_checkpoint(f"12:{BID.upper()}"), (12, BID))
        for bad in ("12", f"0:{BID}", f"-1:{BID}", f"x:{BID}", "12:abcd", f"12:{BID}:1", f"12:{'g' * 64}"):
            with self.subTest(bad), self.assertRaises(ValueError): CP.parse_checkpoint(bad)

    def test_lists_and_merge(self):
        self.assertEqual(CP.from_list([[5, BID], [5, BID]]), {5: BID})
        for bad in ([[5, BID], [5, "cd" * 32]], [[True, BID]], [[5]], [["5", BID]], {"5": BID}, [[5, BID.upper()]]):
            with self.subTest(bad), self.assertRaises(ValueError): CP.from_list(bad)
        self.assertEqual(CP.merge(("a", {1: BID}), ("b", {1: BID, 2: BID})), {1: BID, 2: BID})
        with self.assertRaises(ValueError) as cm: CP.merge(("a", {1: BID}), ("b", {1: "cd" * 32}))
        self.assertIn("a says", str(cm.exception))
        self.assertEqual(CP.passed(10, {5: BID, 9: "cd" * 32, 11: BID}), (9, "cd" * 32))
        self.assertIsNone(CP.passed(4, {5: BID}))

    def _net(self, d, **extra):
        a = [k[0] for k in K]
        net = {"network": "ckpt-test", "genesis_message": "checkpoint test 1", "genesis_time": 1_767_225_600, "block_interval": 1.0,
               "admission": {"epoch": 20, "delay": 2, "min_bond": 100, "unbond_delay": 60, "evidence_max_age": 30},
               "alloc": [[x, 1000 * PEB, 1_000_000] for x in a]}
        net.update(extra)
        p = os.path.join(d, f"net{len(os.listdir(d))}.json")
        with open(p, "w") as f: json.dump(net, f)
        return p

    def test_network_file(self):
        with tempfile.TemporaryDirectory() as d:
            plain = CN.load_network(self._net(d))
            self.assertEqual(plain["checkpoints"], {})
            withc = CN.load_network(self._net(d, checkpoints=[[7, BID]]))
            self.assertEqual(withc["checkpoints"], {7: BID})
            self.assertEqual(CN.chain_id_of(plain), CN.chain_id_of(withc), "checkpoints are not in the chain id")
            for bad in ([[0, BID]], [[7, "xyz"]], [[7, BID], [7, "cd" * 32]], "7:" + BID):
                with self.subTest(bad), self.assertRaises(CN.NodeError) as cm:
                    CN.load_network(self._net(d, checkpoints=bad))
                self.assertIn("checkpoints", str(cm.exception))

    def test_cli_and_config(self):
        rest, o = CN._opts(["run", "dir", "--checkpoint", f"5:{BID}", f"--checkpoint=9:{BID}"], ("--checkpoint",))
        self.assertEqual((rest, o["checkpoint"]), (["run", "dir"], [f"5:{BID}", f"9:{BID}"]))
        self.assertEqual(CN.parse_checkpoints(o["checkpoint"]), {5: BID, 9: BID})
        with self.assertRaises(CN.NodeError): CN.parse_checkpoints(["5:nope"])
        with self.assertRaises(CN.NodeError): CN.parse_checkpoints([f"5:{BID}", f"5:{'cd' * 32}"])
        with self.assertRaises(CN.NodeError): CN.config_checkpoints({"checkpoints": [[5, "nope"]]})
        with self.assertRaises(CN.NodeError) as cm:
            CN.merged_checkpoints({"checkpoints": {5: BID}}, {}, {5: "cd" * 32})
        self.assertIn("the network file says", str(cm.exception))

    def test_init_and_run_keep_checkpoints(self):
        with tempfile.TemporaryDirectory() as d:
            p = self._net(d, checkpoints=[[3, BID]])
            net = CN.load_network(p)
            net_p = self._net(d, checkpoints=[[3, BID]], chain_id=CN.chain_id_of(net))
            dd = os.path.join(d, "node")
            with self.assertRaises(CN.NodeError):           # contradicts the network file: nothing created
                CN.cmd_init(dd, net_p, checkpoints=[f"3:{'cd' * 32}"])
            self.assertFalse(os.path.exists(dd))
            self.assertEqual(CN.main(["init", dd, net_p, "--checkpoint", "8:nothex"]), 1)
            self.assertFalse(os.path.exists(dd))
            CN.cmd_init(dd, net_p, checkpoints=[f"8:{'cd' * 32}"])
            cfg_p = os.path.join(dd, "config.json")
            with open(cfg_p) as f: self.assertEqual(json.load(f)["checkpoints"], [[8, "cd" * 32]])
            # run: a database marked as conflicting with a configured checkpoint does not start, and a
            # refused --checkpoint is not kept
            n = CN.open_chain(os.path.join(dd, CN.DB), CN.load_network(os.path.join(dd, "network.json")))
            n.mark_checkpoint_conflict(8, "cd" * 32); n.close()
            with self.assertRaises(CN.NodeError) as cm:
                CN.cmd_run(dd, [f"9:{'ef' * 32}"])
            self.assertIn("conflicts with checkpoint 8", str(cm.exception))
            with open(cfg_p) as f: self.assertEqual(json.load(f)["checkpoints"], [[8, "cd" * 32]])
            with self.assertRaises(CN.NodeError):          # contradicts config.json
                CN.cmd_run(dd, [f"8:{'ef' * 32}"])

    def test_ws_mode_setting(self):
        self.assertEqual(CN.ws_mode_setting({}, {"block_interval": 1.0}, 300), "warn")        # 5 minutes
        self.assertEqual(CN.ws_mode_setting({}, {"block_interval": 1.0}, 1_209_600), "refuse")  # 14 days
        self.assertEqual(CN.ws_mode_setting({}, {"block_interval": 0}, 10 ** 9), "warn")
        self.assertEqual(CN.ws_mode_setting({"weak_subjectivity": "refuse"}, {"block_interval": 1.0}, 300), "refuse")
        with self.assertRaises(CN.NodeError): CN.ws_mode_setting({"weak_subjectivity": "off"}, {}, 300)


if __name__ == "__main__":
    unittest.main(verbosity=2)
