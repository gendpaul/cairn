"""
proto.test_sync_parallel: faster catch-up (compressed replies, parallel requests, peer fallback).
Run: python -m proto.test_sync_parallel

- compressed frames: a sync reply round-trips; a compressed vote, an unknown marker, a truncated or
  padded stream, and one that inflates past FRAME_MAX ("zip bomb") are refused;
- the server compresses only when asked, and its byte budget is charged the compressed size;
- up to SYNC_PARALLEL requests go out at once, to different peers, for different ranges; replies
  that arrive out of order are held and applied strictly in height order, reaching the source
  chain's exact state; a short (byte-capped) reply has its remainder fetched again; a reply with
  a forged certificate is applied only up to the forgery, its peer is set aside and the rest is
  fetched elsewhere; busy answers, timeouts and lost connections put their range back;
- peer groups: on a network that allows local addresses, each local address (with its port) is
  its own group, so nodes sharing a machine or a LAN can find several peers; public addresses
  keep their /16 groups;
- live: a joiner whose first seed is down finds a third server by discovery and syncs from both
  live servers, with compressed replies, to the source chain's exact state.
"""
import asyncio, json, os, shutil, tempfile, time, unittest, zlib
from . import peerbook as PB
from . import transport as T
from .bft_net import ConsensusValidator, decode_frame, ZFRAME, FRAME_MAX
from .certstore import CertStore
from .crypto_core import SuiteRegistry
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .test_cairn_node import free_ports
from .test_live_sync import _mk_vals, _build_chain
from . import finality

reg = SuiteRegistry()
POLICY = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))


class TestFrames(unittest.TestCase):
    def test_round_trip_and_refusals(self):
        msg = {"t": "blocks", "rid": 3, "items": [{"height": 1, "x": "ab" * 500}]}
        raw = json.dumps(msg).encode(); z = ZFRAME + zlib.compress(raw, 3)
        self.assertEqual(decode_frame(z), (msg, len(raw)))
        self.assertEqual(decode_frame(raw), (msg, len(raw)))
        bad = {
            "vote": ZFRAME + zlib.compress(json.dumps({"t": "vote", "h": 1}).encode()),
            "marker": b"\x00z9" + zlib.compress(raw),
            "truncated": z[:-5],
            "padded": z + b"extra",
            "bomb": ZFRAME + zlib.compress(b'{"t": "blocks", "items": ["' + b"a" * (FRAME_MAX + 10) + b'"]}', 9),
        }
        self.assertLess(len(bad["bomb"]), 100_000, "a small frame that inflates past the limit")
        for why, f in bad.items():
            with self.assertRaises(Exception, msg=why): decode_frame(f)


def _chain(d, n=60):
    vals = _mk_vals(4)
    cs_path, root, genesis, _gs, _a, _b = _build_chain(d, vals, n, POLICY)
    return vals, cs_path, root, genesis


def _cv(d, name, vals, genesis, **kw):
    nd = Node(os.path.join(d, name + ".db"), {v[0]: 100 for v in vals}, reg, policy=POLICY); nd.genesis(genesis)
    me = _mk_vals(1)[0]
    return ConsensusValidator(nd, me[0], me[1], me[2], {v[0]: 100 for v in vals}, "127.0.0.1", 0, [], reg, **kw)


def _peer(name, h):
    q = asyncio.Queue(); q.status_h = h; q.srv = True; q.lo = 1; q.addr = name; q.role = "f"; q.status_seen = True
    return q


class TestServing(unittest.TestCase):
    def test_compressed_only_when_asked_and_budget_charged_compressed(self):
        async def run():
            d = tempfile.mkdtemp()
            try:
                vals, cs_path, _root, genesis = _chain(d, 30)
                srv = _cv(d, "srv", vals, genesis, serve_sync=False)
                cs = CertStore(cs_path); finality.sync_from_dicts(srv.node, cs.get_range(1, 30), reg)
                srv.certstore = cs
                q = _peer("p", 0)
                await srv._on_sync({"t": "get_blocks", "frm": 1, "to": 30, "rid": 1}, q)
                plain = q.get_nowait(); q.sync_inflight = 0
                self.assertFalse(plain.raw.startswith(ZFRAME))
                t_before = srv._sync_tokens
                await srv._on_sync({"t": "get_blocks", "frm": 1, "to": 30, "rid": 2, "z": 1}, q)
                z = q.get_nowait(); q.sync_inflight = 0
                self.assertTrue(z.raw.startswith(ZFRAME))
                self.assertLess(len(z.raw), len(plain.raw) * 0.6)
                self.assertEqual([it["height"] for it in z["items"]], list(range(1, 31)), "decodes to the same reply")
                self.assertAlmostEqual(t_before - srv._sync_tokens, len(z.raw), delta=srv.sync_budget_bps * 0.2)
                srv.node.close(); cs.close()
            finally:
                shutil.rmtree(d, ignore_errors=True)
        asyncio.run(run())


class TestParallelRequests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.vals, cs_path, self.root, genesis = _chain(self.d, 60)
        self.cs = CertStore(cs_path)
        self.beh = _cv(self.d, "beh", self.vals, genesis, serve_sync=False)
        self.peers = [_peer(f"p{i}", 60) for i in range(3)]
        self.beh.peers = {q.addr: (None, q) for q in self.peers}
        self.beh._max_peer_h = 60
        self.beh._blk_est = 1.0; self.beh._sync_mb = 20         # 20 blocks per request

    def tearDown(self):
        self.beh.node.close(); self.cs.close(); shutil.rmtree(self.d, ignore_errors=True)

    def sent(self):
        out = {}
        for q in self.peers:
            while not q.empty():
                m = q.get_nowait()
                if m.get("t") == "get_blocks": out[q.addr] = m
        return out

    def reply(self, m, items=None):
        its = items if items is not None else self.cs.get_range(m["frm"], m["to"])
        return asyncio.run(self.beh._on_sync({"t": "blocks", "rid": m["rid"], "items": its, "_n": 20 * len(its)}, None))

    def test_parallel_ranges_out_of_order_replies_applied_in_order(self):
        self.beh._request_next()
        reqs = self.sent()
        self.assertEqual(len(reqs), 3, "three requests, one per peer")
        self.assertEqual(sorted((m["frm"], m["to"]) for m in reqs.values()), [(1, 20), (21, 40), (41, 60)])
        self.assertTrue(all(m.get("z") == 1 for m in reqs.values()), "compressed replies asked for")
        by = {m["frm"]: m for m in reqs.values()}
        self.reply(by[41]); self.assertEqual(self.beh.node.height(), 0, "held: an earlier range is missing")
        self.reply(by[21]); self.assertEqual(self.beh.node.height(), 0)
        self.reply(by[1]);  self.assertEqual(self.beh.node.height(), 60)
        self.assertEqual(self.beh.node.stored_root(), self.root)
        self.assertEqual(self.beh._ahead, {}); self.assertEqual(self.beh._ahead_bytes, 0)

    def test_short_reply_remainder_fetched_again(self):
        self.beh.peers = {"p0": (None, self.peers[0])}
        self.beh._request_next()
        m = self.sent()["p0"]; self.assertEqual((m["frm"], m["to"]), (1, 20))
        self.reply(m, self.cs.get_range(1, 8))                 # byte-capped: 8 of 20
        self.assertEqual(self.beh.node.height(), 8)
        m2 = self.sent()["p0"]
        self.assertEqual(m2["frm"], 9, "the rest of the range, before anything later")
        self.assertLessEqual(m2["to"], 20)

    def test_forged_certificate_stops_there_and_peer_is_set_aside(self):
        self.beh._request_next()
        by = {m["frm"]: (a, m) for a, m in self.sent().items()}
        items = self.cs.get_range(21, 40)
        bad = json.loads(json.dumps(items))
        sig = bad[4]["cert"][0]["sig"]; bad[4]["cert"][0]["sig"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        for k in range(4):                                     # and break quorum: certificate unusable
            bad[4]["cert"][k]["sig"] = bad[4]["cert"][0]["sig"]
        self.reply(by[21][1], bad)
        self.reply(by[1][1])
        self.assertEqual(self.beh.node.height(), 24, "applied up to the forged certificate")
        forger = by[21][0]
        self.assertGreater(self.beh._peer_busy.get(forger, 0), time.monotonic() + 20)
        pending = {(r["frm"], r["to"]) for r in self.beh._reqs.values() if r["frm"] >= 25}
        covered = [tuple(r) for r in self.beh._todo] + list(pending)
        self.assertTrue(all(any(a <= h <= b for a, b in covered) for h in range(25, 41)), "25..40 to fetch again")
        self.reply(by[41][1])                                  # held until 25..40 arrives
        self.assertEqual(self.beh.node.height(), 24)
        for _ in range(20):                                    # honest peers answer everything else
            if self.beh.node.height() >= 60: break
            self.beh._request_next()
            out = self.sent()
            self.assertNotIn(forger, out, "the forging peer is not asked again soon")
            for m in out.values(): self.reply(m)
        self.assertEqual(self.beh.node.height(), 60)
        self.assertEqual(self.beh.node.stored_root(), self.root)

    def test_busy_timeout_and_lost_connection_put_ranges_back(self):
        self.beh._request_next()
        by = {m["frm"]: (a, m) for a, m in self.sent().items()}
        asyncio.run(self.beh._on_sync({"t": "busy", "rid": by[1][1]["rid"], "retry": 0.5}, None))
        self.assertIn([1, 20], self.beh._todo)
        self.beh._reqs[by[21][1]["rid"]]["t"] -= 60             # that one timed out
        del self.beh.peers[by[41][0]]                          # and that connection went away

        async def tick():
            task = asyncio.create_task(self.beh._sync_loop()); self.beh.running = True
            await asyncio.sleep(0.4); self.beh.running = False; task.cancel()
        self.beh._bcast = lambda *a, **k: asyncio.sleep(0)
        asyncio.run(tick())
        self.assertEqual(self.beh.stats.get("sync_timeouts"), 2)
        covered = sorted((m["frm"], m["to"]) for m in self.sent().values()) + [tuple(r) for r in self.beh._todo]
        self.assertEqual(sorted(covered)[0][0], 1)
        self.assertTrue(all(any(a <= h <= b for a, b in covered) for h in range(1, 61)), "nothing lost")


class TestGroups(unittest.TestCase):
    def test_local_addresses_are_their_own_groups_only_when_allowed(self):
        self.assertEqual(PB.netgroup("127.0.0.1"), PB.netgroup("127.0.9.9"))
        self.assertNotEqual(PB.netgroup("127.0.0.1", 7001, True), PB.netgroup("127.0.0.1", 7002, True))
        self.assertNotEqual(PB.netgroup("192.168.1.5", None, True), PB.netgroup("192.168.1.6", None, True))
        self.assertEqual(PB.netgroup("8.8.4.4", 1, True), PB.netgroup("8.8.8.8", 2, True), "public: still /16")

    def test_book_keeps_many_local_peers(self):
        pk, sk = reg.get(SUITE).keygen()
        book = PB.AddrBook(reg, SUITE, "t", allow_local=True, split_local=True)
        res = []
        for i in range(20):
            kpk, ksk = reg.get(SUITE).keygen()
            res.append(book.add(PB.make_record(reg, SUITE, ksk, kpk, "t", "127.0.0.1", 9000 + i), "127.0.0.1"))
        # one source reaches only NEW_PER_SOURCE buckets (anti-flooding, unchanged); with every local
        # address in one group they all shared ONE bucket, so at most BUCKET_SIZE (8) could be kept
        self.assertGreater(res.count("added"), PB.AddrBook.BUCKET_SIZE, res)
        self.assertEqual(len({e["group"] for e in list(book.new.values())}), res.count("added"))


class TestLiveFallback(unittest.TestCase):
    def test_first_seed_down_third_server_found_and_used(self):
        async def run(d):
            vals, cs_path, root, genesis = _chain(d, 400)
            p_down, p2, p3 = free_ports(3)
            def node(name, port, boot, synced):
                nd = Node(os.path.join(d, name + ".db"), {v[0]: 100 for v in vals}, reg, policy=POLICY); nd.genesis(genesis)
                if synced:
                    shutil.copyfile(cs_path, nd.path + ".certs")
                    cs = CertStore(cs_path); finality.sync_from_dicts(nd, cs.get_range(1, 400), reg); cs.close()
                me = _mk_vals(1)[0]; cert, key, _fp = T.generate_self_signed(name)
                t = {"mode": "open", "cert": cert, "key": key, "network": "sync-test", "allow_local_addrs": True,
                     "local_groups": True}
                return ConsensusValidator(nd, me[0], me[1], me[2], {v[0]: 100 for v in vals}, "127.0.0.1", port,
                                          boot, reg, tls=t)
            s2 = node("s2", p2, [("127.0.0.1", p3)], True)
            s3 = node("s3", p3, [("127.0.0.1", p2)], True)
            j = node("j", 0, [("127.0.0.1", p_down), ("127.0.0.1", p2)], False)
            for s in (s2, s3): s.sync_budget_bps = 400_000; s._sync_tokens = 400_000.0   # slow servers: both needed
            tasks = [asyncio.create_task(c.serve(120)) for c in (s2, s3)]
            await asyncio.sleep(3)
            tasks.append(asyncio.create_task(j.serve(120)))
            t0 = time.monotonic()
            while j.node.height() < 400 and time.monotonic() - t0 < 100:
                await asyncio.sleep(0.5)
            h = j.node.height(); root_ok = j.node.stored_root() == root
            peers = {getattr(q, "ident", None) for (_w, q) in list(j.peers.values())}
            served = (s2.stats.get("sync_reqs_served", 0), s3.stats.get("sync_reqs_served", 0))
            wire, raw = j.stats.get("sync_bytes_wire", 0), j.stats.get("sync_bytes_raw", 0)
            for c in (s2, s3, j): c._stop_evt.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            for c in (s2, s3, j):
                if c.certstore is not None: c.certstore.close()
                c.node.close()
            return h, root_ok, s3.me in peers, served, wire, raw
        d = tempfile.mkdtemp()
        try:
            h, root_ok, found, served, wire, raw = asyncio.run(run(d))
        finally:
            shutil.rmtree(d, ignore_errors=True)
        self.assertEqual(h, 400); self.assertTrue(root_ok)
        self.assertTrue(found, "the third server was found by discovery")
        self.assertTrue(all(n > 0 for n in served), f"both live servers served history: {served}")
        self.assertLess(wire, raw * 0.6, "replies were compressed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
