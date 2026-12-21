"""
proto.test_discovery — V-014: peer discovery and eclipse resistance.
Run: python -m proto.test_discovery

Before: a node dialed only its configured bootstrap list, kept no address table, and admitted inbound
connections first-come first-served (per-IP and total caps). Whoever held the bootstrap addresses or
the inbound slots decided whom a newcomer could reach, and a restart started from scratch.
Now:
1. peers announce signed records (identity, address, time); forged, replayed-old, future-dated,
   name-based or (by default) local addresses are refused, and a forger is penalized;
2. the address table is bounded and bucketed by a secret keyed hash, so one source subnet reaches at
   most NEW_PER_SOURCE x BUCKET_SIZE entries and cannot displace working entries;
3. outbound connections are chosen by the node, at most one per /16;
4. the longest-lived outbound peers are anchors: saved at shutdown, dialed first at restart;
5. full inbound slots are freed only from the most crowded subnet, for a newcomer from another;
6. a node whose chain has stopped advancing raises a stale-tip alarm and dials one extra peer.
"""
import asyncio, json, os, tempfile, time, unittest
from unittest import mock
from . import peerbook as PB
from . import transport as T
from .bft_net import ConsensusValidator
from .crypto_core import address
from .evidence import SUITE
from .node import Node
from .monetary import ScheduleGPolicy
from .test_durable import K, ST, GEN, reg

NET = "cairn-discovery-test"
KEY = bytes(range(32))       # table placement key for unit tests (nodes use a random secret one)
IDS = [(address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(10))]


def _rec(i, host, port, ts=None, net=NET):
    _a, pk, sk = IDS[i]
    return PB.make_record(reg, SUITE, sk, pk, net, host, port, ts)


def _fake_rec(n, host, port, ts=None):
    """Unsigned stand-in for bulk table tests (signature checking is patched out there)."""
    return {"pk": "%064x" % n, "host": host, "port": port, "ts": int(time.time() if ts is None else ts), "sig": ""}


def _fake_check(reg_, suite, rec, net, now, allow_local=False, cid=""):
    if not PB.addr_ok(rec["host"], rec["port"], allow_local): return None, "address"
    return "crn1" + rec["pk"][-40:], None


class TestRecords(unittest.TestCase):
    def test_valid_and_invalid_records(self):
        now = time.time()
        r = _rec(0, "93.184.216.7", 7000)
        self.assertEqual(PB.check_record(reg, SUITE, r, NET, now), (IDS[0][0], None))
        bad = dict(r, port=7001)
        self.assertEqual(PB.check_record(reg, SUITE, bad, NET, now)[1], "bad_sig", "address changed after signing")
        self.assertEqual(PB.check_record(reg, SUITE, r, "other-net", now)[1], "bad_sig", "other network")
        swap = dict(r, pk=IDS[1][1].hex())
        self.assertEqual(PB.check_record(reg, SUITE, swap, NET, now)[1], "bad_sig", "claimed for another identity")
        old = _rec(0, "93.184.216.7", 7000, ts=now - PB.RECORD_TTL - 5)
        self.assertEqual(PB.check_record(reg, SUITE, old, NET, now)[1], "old")
        fut = _rec(0, "93.184.216.7", 7000, ts=now + PB.RECORD_SKEW + 60)
        self.assertEqual(PB.check_record(reg, SUITE, fut, NET, now)[1], "future")
        for host in ("example.org", "127.0.0.1", "10.1.2.3", "0.0.0.0", "224.0.0.1", "::1"):
            self.assertEqual(PB.check_record(reg, SUITE, _rec(0, host, 7000), NET, now)[1], "address", host)
        self.assertEqual(PB.check_record(reg, SUITE, _rec(0, "127.0.0.1", 7000), NET, now, allow_local=True)[0],
                         IDS[0][0], "loopback only where the operator allows it")
        self.assertEqual(PB.check_record(reg, SUITE, dict(r, extra=1), NET, now)[1], "shape")
        self.assertEqual(PB.check_record(reg, SUITE, "junk", NET, now)[1], "shape")

    def test_netgroup(self):
        self.assertEqual(PB.netgroup("93.184.216.7"), PB.netgroup("93.184.200.1"))
        self.assertNotEqual(PB.netgroup("93.184.216.7"), PB.netgroup("93.185.216.7"))
        self.assertEqual(PB.netgroup("::ffff:93.184.216.7"), PB.netgroup("93.184.9.9"))
        self.assertEqual(PB.netgroup("2001:db8:1::1"), PB.netgroup("2001:db8:ffff::2"))
        self.assertNotEqual(PB.netgroup("2001:db8::1"), PB.netgroup("2001:db9::1"))


@mock.patch.object(PB, "check_record", _fake_check)
class TestAddrBook(unittest.TestCase):
    def _book(self, **kw):
        import random
        return PB.AddrBook(reg, SUITE, NET, rng=random.Random(7), key=KEY, **kw)   # fixed placement: repeatable

    def test_one_source_subnet_fills_a_bounded_share(self):
        b = self._book(); now = time.time()
        for n in range(3000):                        # 3000 addresses in 3000 subnets, all sent from 198.51.x.x
            b.add(_fake_rec(n, "%d.%d.0.1" % (20 + n // 200, n % 200), 7000), "198.51.%d.9" % (n % 250), now)
        cap = b.NEW_PER_SOURCE * b.BUCKET_SIZE
        self.assertLessEqual(len(b), cap, "one source /16 reaches at most %d entries" % cap)
        self.assertGreaterEqual(b.stats["new_collision"], 3000 - cap)

    def test_flood_cannot_displace_working_entries(self):
        b = self._book(); now = time.time()
        honest = []
        for n in range(40):                          # 40 honest peers, each heard from its own subnet
            rec = _fake_rec(10_000 + n, "%d.%d.0.1" % (100 + n, n), 7000)
            if b.add(rec, "%d.77.0.1" % (100 + n), now) == "added": honest.append("%s:7000" % rec["host"])
        self.assertGreaterEqual(len(honest), 30)
        for src in range(16):                        # attacker: 16 source subnets, 5000 addresses
            for n in range(5000 // 16):
                k = src * 1000 + n
                b.add(_fake_rec(k, "%d.%d.1.1" % (30 + k // 250, k % 250), 7000), "%d.9.0.1" % (200 + src), now)
        self.assertTrue(all(b.get(a) is not None for a in honest), "no honest entry was displaced")
        self.assertLessEqual(len(b), 40 + 16 * b.NEW_PER_SOURCE * b.BUCKET_SIZE)

    def test_failing_entries_are_replaceable(self):
        b = self._book(); now = time.time()
        b.add(_fake_rec(1, "93.184.216.7", 7000), "151.101.0.1", now)
        a = "93.184.216.7:7000"
        self.assertEqual(b.add(_fake_rec(2, "93.184.216.7", 7000), "151.101.0.1", now), "conflict",
                         "another identity cannot take a working address")
        for _ in range(b.MAX_ATTEMPTS): b.attempt(a, now)
        self.assertTrue(b.terrible(b.get(a), now))
        self.assertEqual(b.add(_fake_rec(2, "93.184.216.7", 7000), "151.101.0.1", now), "added")
        self.assertEqual(b.get(a)["ident"], _fake_check(0, 0, _fake_rec(2, "93.184.216.7", 7000), 0, 0)[0])

    def test_tried_table_bound_and_test_before_evict(self):
        b = self._book(); now = time.time()
        addrs = []
        for n in range(200):                         # 200 reachable peers, all in ONE /16
            rec = _fake_rec(n, "93.184.%d.%d" % (n // 250, 1 + n % 250), 7000)
            if b.add(rec, "%d.1.0.1" % (1 + n % 200), now) == "added":
                addrs.append(("%s:7000" % rec["host"], _fake_check(0, 0, rec, 0, 0)[0]))
        res = [b.good(a, i, now) for a, i in addrs]
        self.assertLessEqual(len(b.tried), b.TRIED_PER_GROUP * b.BUCKET_SIZE, "one /16 holds few tried slots")
        self.assertGreater(res.count("kept"), 0, "recently working tried entries were kept")
        self.assertEqual(b.stats.get("tried_evicted", 0), 0)
        later = now + b.KEEP_TRIED + 1               # incumbents no longer recently confirmed
        res2 = [b.good(a, i, later) for a, i in addrs if b.where.get(a, ("x",))[0] == "new"]
        self.assertGreater(b.stats.get("tried_evicted", 0), 0)
        self.assertIn("tried", res2)

    def test_select_diversity_and_retry(self):
        b = self._book(); now = time.time()
        for n in range(60):
            b.add(_fake_rec(n, "%d.7.%d.1" % (40 + n % 6, n), 7000), "%d.3.0.1" % (1 + n), now)
        groups = {PB.netgroup("%d.7.0.1" % (40 + g)) for g in range(5)}   # all but 45.7
        for _ in range(50):
            e = b.select(now, exclude_groups=groups)
            self.assertIsNotNone(e); self.assertEqual(e["group"], PB.netgroup("45.7.0.1"))
        e = b.select(now); b.attempt(e["addr"], now)
        for _ in range(200):
            self.assertNotEqual(b.select(now + 1)["addr"], e["addr"], "not redialed within RETRY_AFTER")
        self.assertIsNone(b.select(now, exclude_groups={PB.netgroup("%d.7.0.1" % (40 + g)) for g in range(6)}))

    def test_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            b = self._book(); now = time.time()
            for n in range(50):
                b.add(_fake_rec(n, "%d.%d.0.1" % (50 + n, n), 7000), "%d.4.0.1" % (1 + n), now)
            a0 = next(iter(b.where)); b.good(a0, b.get(a0)["ident"], now)
            p = os.path.join(d, "x.peers"); b.save(p)
            c = PB.AddrBook.load(p, reg, SUITE, NET)
            self.assertEqual(c.key, b.key)
            self.assertEqual(c.where, b.where, "same entries in the same places")
            self.assertEqual(PB.AddrBook.load(p, reg, SUITE, "other-net").where, {}, "another network's table")
            with open(p, "w") as f: f.write("{not json")
            e = PB.AddrBook.load(p, reg, SUITE, NET)
            self.assertEqual((len(e), e.stats.get("load_failed")), (0, 1))
            ap = os.path.join(d, "x.anchors")
            PB.save_anchors(ap, [{"host": "93.184.216.7", "port": 7000, "ident": "crn1x"}])
            self.assertEqual(len(PB.take_anchors(ap)), 1)
            self.assertFalse(os.path.exists(ap), "anchors are consumed when read")
            self.assertEqual(PB.take_anchors(ap), [])


def _node(path):
    return Node(path, dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))


def _tls(name, **extra):
    cert, key, _fp = T.generate_self_signed(name)
    d = {"mode": "open", "cert": cert, "key": key, "network": NET, "allow_local_addrs": True}
    d.update(extra); return d


def _cv(d, name, me, host, port, boot, **kw):
    tls = _tls(name, **kw.pop("tls_extra", {}))
    cv = ConsensusValidator(_node(os.path.join(d, name + ".db")), me[0], me[1], me[2], dict(ST),
                            host, port, boot, reg, tls=tls, bind_src=True, **kw)
    cv.GETADDR_RETRY = cv.GETADDR_EVERY = cv.ADDR_CACHE_S = 3.0   # the live tests last seconds, not hours
    return cv


class _Q(asyncio.Queue):
    def __init__(self, inbound, ip="203.0.113.9"):
        super().__init__(); self.inbound = inbound; self.ip = ip; self.ident = "crn1peer"; self.score = 0


class TestMessages(unittest.TestCase):
    def _cv(self, d):
        cv = _cv(d, "x", IDS[7], "127.0.0.1", 8499, [])
        cv._start_discovery(); cv.book.key = KEY; cv.book.rng.seed(7); return cv   # fixed placement: repeatable

    def test_addr_rules(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d)
            recs = [_rec(i, "127.%d.0.1" % (10 + i), 7000) for i in range(6)]
            q = _Q(inbound=True)
            cv._on_addr({"t": "addr", "recs": recs[:6]}, q)      # unsolicited: burst of 4, then dropped
            self.assertEqual(cv.stats.get("addr_added"), 4); self.assertEqual(cv.stats.get("addr_rate_drop"), 2)
            q2 = _Q(inbound=False); q2.getaddr_sent = True
            cv._on_addr({"t": "addr", "recs": recs, "re": 1}, q2)  # our getaddr's reply: not rate limited
            done = sum(v for k, v in cv.stats.items() if k.startswith("addr_") and k not in ("addr_rate_drop", "addr_sent"))
            self.assertEqual(done, 4 + 6, cv.stats)               # every record processed (added/known/collision)
            cv._on_addr({"t": "addr", "recs": [_rec(6, "127.20.0.1", 7000)], "re": 1}, q2)
            self.assertEqual(cv.stats.get("addr_rate_drop"), 2, "a second 'reply' is just unsolicited")
            forged = dict(_rec(5, "127.30.0.1", 7000), port=7001)
            q3 = _Q(inbound=True)
            cv._on_addr({"t": "addr", "recs": [forged]}, q3)
            self.assertEqual(q3.score, 20); self.assertEqual(cv.stats.get("addr_bad_sig"), 1)
            cv._on_addr({"t": "addr", "recs": recs * 3}, q3)
            self.assertEqual(q3.score, 30, "oversized addr message penalized")

    def test_getaddr_only_inbound_rate_limited_cached(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d)
            for i in range(6):
                cv.book.add(_rec(i, "127.%d.0.1" % (10 + i), 7000), "127.%d.0.1" % (60 + i))
            qo = _Q(inbound=False); cv._on_addr({"t": "getaddr"}, qo)
            self.assertTrue(qo.empty(), "an outbound peer cannot ask for our table")
            qi = _Q(inbound=True); cv._on_addr({"t": "getaddr"}, qi); cv._on_addr({"t": "getaddr"}, qi)
            self.assertEqual(qi.qsize(), 1, "at most once per GETADDR_EVERY per connection")
            m = qi.get_nowait()
            self.assertEqual(m["re"], 1); self.assertIn(cv._my_rec, m["recs"])
            for i in (6, 8, 9):                                # the table grows (IDS[7] is this node)...
                cv.book.add(_rec(i, "127.%d.0.1" % (10 + i), 7000), "127.%d.0.1" % (60 + i))
            qi.getaddr_t -= cv.GETADDR_EVERY                   # ... the same connection may ask again ...
            qj = _Q(inbound=True); cv._on_addr({"t": "getaddr"}, qi); cv._on_addr({"t": "getaddr"}, qj)
            a, b = qi.get_nowait(), qj.get_nowait()
            self.assertEqual(a["recs"], m["recs"], "... but within ADDR_CACHE_S everyone gets the same answer")
            self.assertEqual(b["recs"], m["recs"])
            cv._addr_cache = (cv._addr_cache[0] - cv.ADDR_CACHE_S, cv._addr_cache[1])
            qk = _Q(inbound=True); cv._on_addr({"t": "getaddr"}, qk)
            self.assertEqual(len(qk.get_nowait()["recs"]), 10, "refreshed after ADDR_CACHE_S")

    def test_short_of_peers_asks_again(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d)
            q = _Q(inbound=False, ip="127.43.5.5"); q.getaddr_sent = True; q.getaddr_done = True
            cv.peers["127.43.5.5:1"] = (None, q)
            cv._fill_outbound(); cv._fill_outbound()
            self.assertEqual(q.qsize(), 1, "nothing to dial: one repeat getaddr, then wait GETADDR_RETRY")
            self.assertEqual(q.get_nowait(), {"t": "getaddr"})
            self.assertFalse(q.getaddr_done, "its answer is accepted as solicited")
            cv._getaddr_t -= cv.GETADDR_RETRY; cv._fill_outbound()
            self.assertEqual(q.qsize(), 1)

    def test_inbound_eviction_by_subnet(self):
        with tempfile.TemporaryDirectory() as d:
            cv = _cv(d, "x", IDS[7], "127.0.0.1", 0, [], tls_extra={"max_inbound": 4, "max_per_ip": 8,
                                                                    "max_per_group": 8})
            sy = [i[0] for i in IDS[:6]] + ["crn1z%d" % i for i in range(12)]
            def join(ident, ip, t0):
                ok = cv._admit(ident, True, ip)
                if ok:
                    q = _Q(True, ip); q.ident = ident; q.t0 = t0; cv.peers[ident] = (None, q)
                return ok
            for i in range(4): self.assertTrue(join(sy[i], "10.0.0.%d" % (1 + i), i))
            self.assertFalse(join(sy[4], "10.0.0.9", 9), "same crowded subnet: still full")
            self.assertTrue(join(sy[5], "10.9.0.1", 10), "another subnet gets in")
            victims = [q for (_w, q) in cv.peers.values() if getattr(q, "evicted", False)]
            self.assertEqual([q.ident for q in victims], [sy[3]], "the youngest of the crowded subnet goes")
            self.assertTrue(victims[0].kick)
            del cv.peers[sy[3]]
            self.assertTrue(join(sy[6], "10.9.0.2", 11), "10.9 would still be smaller (2 < 3): admitted")
            self.assertEqual(cv.stats["admit_evict"], 2)
            self.assertFalse(join(sy[7], "10.9.0.3", 12), "10.9 would become the most crowded: refused")
            self.assertTrue(join(sy[8], "10.8.0.1", 13))
            cv2 = _cv(d, "y", IDS[6], "127.0.0.1", 0, [], tls_extra={"max_per_group": 2, "max_per_ip": 8})
            for i in range(2):
                self.assertTrue(cv2._admit(sy[9 + i], True, "10.5.0.%d" % i))
                q = _Q(True, "10.5.0.%d" % i); q.ident = sy[9 + i]; cv2.peers[sy[9 + i]] = (None, q)
            self.assertFalse(cv2._admit(sy[11], True, "10.5.7.7")); self.assertEqual(cv2.stats["admit_group_limit"], 1)

    def test_outbound_one_per_subnet(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d); cv.tls["outbound"] = 3
            hosts = ["127.40.0.1", "127.40.0.2", "127.40.9.9", "127.41.0.1", "127.41.0.2", "127.42.0.1",
                     "127.43.0.1"]
            for i, h in enumerate(hosts):
                cv.book.add(_rec(i, h, 7000), "127.%d.0.1" % (60 + i))
            dialed = []
            cv._dial_disc = lambda a, i: (dialed.append(a), cv._outd.__setitem__(a, i))
            q = _Q(inbound=False, ip="127.43.5.5"); q.ident = "crn1other"; cv.peers["127.43.5.5:1"] = (None, q)
            for _ in range(20): cv._fill_outbound()
            groups = [PB.netgroup(a.rsplit(":", 1)[0]) for a in dialed]
            self.assertEqual(len(dialed), 3, dialed)            # 127.40, .41, .42 (.43 already used)
            self.assertEqual(len(groups), len(set(groups)), dialed)
            self.assertNotIn(PB.netgroup("127.43.0.1"), groups)
            cv.book.add(_rec(8, "127.44.0.1", 7000), "127.70.0.1"); cv._fill_outbound()
            self.assertEqual(len(dialed), 3, "target reached")
            cv.stale = True; cv._fill_outbound()
            self.assertEqual(len(dialed), 4, "one extra while the tip is stale")
            cv.book.add(_rec(9, "127.45.0.1", 7000), "127.71.0.1"); cv._fill_outbound()
            self.assertEqual(len(dialed), 4, "3 + 1 reached")

    def test_stale_tip_alarm(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d); cv.stale_tip_s = 5.0
            cv._check_stale(100.0); cv._check_stale(104.0)
            self.assertFalse(cv.stale)
            cv._check_stale(106.0); cv._check_stale(107.0)
            self.assertTrue(cv.stale); self.assertEqual(cv.stats["stale_tip_alarms"], 1, "raised once")
            self.assertEqual(cv._stale_after(), 5.0)
            with mock.patch.object(cv.node, "height", lambda: 1):
                cv._check_stale(108.0)
            self.assertFalse(cv.stale); self.assertEqual(cv.stats["stale_tip_cleared"], 1)
            cv.stale_tip_s = None
            self.assertGreaterEqual(cv._stale_after(), cv.STALE_TIP_MIN)


# ---------- live ----------
VPORTS = [8410 + i for i in range(4)]
FPORTS = [8420 + i for i in range(6)]
FHOST = ["127.%d.0.1" % (20 + i) for i in range(6)]     # six /16 groups on loopback (bind_src=True)


class TestLiveDiscovery(unittest.TestCase):
    def test_discover_diverse_outbound_then_restart_from_anchors(self):
        """4 validators on 127.0.0.1; 6 full nodes, each in its own /16 and told only ONE validator
        address. They learn each other's signed records, dial at most one peer per /16, and follow the
        chain. Then the full node with the most discovered outbound peers restarts with NO bootstrap
        at all: its anchors and saved table bring it back."""
        boot = [("127.0.0.1", p) for p in VPORTS]

        async def go(d):
            vs = [_cv(d, "v%d" % i, K[i], "127.0.0.1", VPORTS[i], boot, block_interval=0.3) for i in range(4)]
            fs = [_cv(d, "f%d" % i, IDS[i], FHOST[i], FPORTS[i], [boot[i % 4]], block_interval=0.3,
                      tls_extra={"outbound": 3}) for i in range(6)]
            snap = {}
            async def look(at):
                await asyncio.sleep(at)
                for f in fs:
                    snap[f.me] = [(q.addr, q.ident, q.inbound) for (_w, q) in f.peers.values()]
                    f.h1 = f.node.height()
                snap["vh"] = min(v.node.height() for v in vs)     # heights at the same moment
            await asyncio.gather(*(v.serve(16.0) for v in vs), *(f.serve(14.0) for f in fs), look(13.0))
            vh = min(v.node.height() for v in vs)                 # (the restart reuses these databases)
            disc = {f.me: [a for a, _i, inb in snap[f.me] if not inb and a.rsplit(":", 1)[0] in FHOST] for f in fs}
            k = max(range(6), key=lambda i: len(disc[fs[i].me]))
            anchors = os.path.exists(fs[k].node.path + ".anchors")
            # restart full node k with an EMPTY bootstrap while the others run on
            mk = lambda i, bt: _cv(d, "f%d" % i, IDS[i], FHOST[i], FPORTS[i], bt, block_interval=0.3,
                                   tls_extra={"outbound": 3})
            fk = mk(k, [])
            fs2 = [mk(i, [boot[i % 4]]) for i in range(6) if i != k]
            vs2 = [_cv(d, "v%d" % i, K[i], "127.0.0.1", VPORTS[i], boot, block_interval=0.3) for i in range(4)]
            peers_b = {}
            async def look2(at):
                await asyncio.sleep(at); peers_b["k"] = {q.ident for (_w, q) in fk.peers.values()}
            async def late(cv, t, dur):
                await asyncio.sleep(t); await cv.serve(dur)
            await asyncio.gather(*(v.serve(14.0) for v in vs2), *(f.serve(14.0) for f in fs2),
                                 late(fk, 2.0, 11.0), look2(12.5))
            return vh, vs, fs, snap, disc, anchors, fk, peers_b, vs2

        with tempfile.TemporaryDirectory() as d:
            vh, vs, fs, snap, disc, anchors, fk, peers_b, vs2 = asyncio.run(go(d))
            info = {"vh": vh, "f": [(f.h1, len(f.book), f.stats.get("disc_dials"), disc[f.me])
                                    for f in fs]}
            self.assertGreaterEqual(vh, 10, info)
            fids = {f.me for f in fs}
            for f in fs:
                self.assertGreaterEqual(f.h1, snap["vh"] - 3, info)
                self.assertGreaterEqual(len(f.book), 3, "learned other nodes' records: %s" % info)
                outs = [a for a, _i, inb in snap[f.me] if not inb]
                groups = [PB.netgroup(a.rsplit(":", 1)[0]) for a in outs]
                self.assertEqual(len(groups), len(set(groups)), "one outbound per /16: %s" % outs)
                self.assertTrue(any(i in fids for _a, i, _inb in snap[f.me]),
                                "linked to another full node it was never told about: %s" % info)
            self.assertGreaterEqual(sum(len(v) for v in disc.values()), 6, info)
            self.assertTrue(anchors, "anchors saved at shutdown")
            self.assertGreaterEqual(fk.stats.get("anchor_dials", 0), 1)
            self.assertEqual(fk.bootstrap, [])
            self.assertGreaterEqual(len(peers_b["k"]), 2, "reconnected with no bootstrap: %s" % peers_b)
            vh2 = min(v.node.height() for v in vs2)
            self.assertGreater(vh2, vh)
            self.assertGreaterEqual(fk.node.height(), vh2 - 4, (fk.node.height(), vh2))
            common = min(x.node.height() for x in vs2 + [fk])
            self.assertLessEqual(len({x.node.stored_root() for x in vs2 + [fk] if x.node.height() == common}), 1)

    def test_stale_tip_alarm_live(self):
        """One validator of four starts alone: no quorum, no blocks, alarm. The others join, blocks
        resume, the alarm clears."""
        boot = [("127.0.0.1", p) for p in VPORTS]
        async def go(d):
            vs = [_cv(d, "v%d" % i, K[i], "127.0.0.1", VPORTS[i], boot, block_interval=0.3) for i in range(4)]
            vs[0].stale_tip_s = 2.0
            async def late(cv, t, dur):
                await asyncio.sleep(t); await cv.serve(dur)
            await asyncio.gather(vs[0].serve(14.0), *(late(v, 6.0, 8.0) for v in vs[1:]))
            return vs
        with tempfile.TemporaryDirectory() as d:
            vs = asyncio.run(go(d))
            s = vs[0].stats
            self.assertEqual(s.get("stale_tip_alarms"), 1, s)
            self.assertEqual(s.get("stale_tip_cleared"), 1, s)
            self.assertFalse(vs[0].stale); self.assertGreaterEqual(vs[0].node.height(), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
