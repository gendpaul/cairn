"""
proto.test_gossip — V-047: bounded consensus gossip.
Run: python -m proto.test_gossip

Before: every proposal, vote and transaction was re-sent in full to every peer by every node that
received it, so each node got each message once from every neighbour. A vote is ~7.5 KB on the wire
(an ML-DSA-44 signature and public key, hex-encoded).
Now: a node's OWN messages go in full to all validators and to at most FULL_PUSH full nodes; RELAYED
messages go out as a 16-character announcement ("inv"), and a peer asks ("want") only for what it
lacks. Each peer is served each message at most once.
"""
import asyncio, json, os, tempfile, time, unittest
from .bft_net import ConsensusValidator, RawFrame
from .crypto_core import address
from .evidence import SUITE
from .node import Node
from .monetary import ScheduleGPolicy
from .test_durable import K, ST, GEN, reg

FULL = sorted((address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(6)))


def _node(path):
    return Node(path, dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))


def _q(role=None, h=0):
    q = asyncio.Queue(); q.role = role; q.status_h = h; q.status_seen = role is not None; return q


def _drain(q):
    out = []
    while not q.empty(): out.append(q.get_nowait())
    return [o.t if isinstance(o, RawFrame) else o["t"] for o in out]


class TestRules(unittest.TestCase):
    def _cv(self, d):
        n = _node(os.path.join(d, "n.db")); n.genesis(GEN)
        return ConsensusValidator(n, *K[0], dict(ST), "127.0.0.1", 0, [], reg, serve_sync=False)

    def test_own_messages_push_to_validators_and_a_few_full_nodes(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d); cv.FULL_PUSH = 2
            vals = [_q("v") for _ in range(3)]; fulls = [_q("f") for _ in range(5)]
            cv.peers = {i: (None, q) for i, q in enumerate(vals + fulls)}
            asyncio.run(cv._bcast({"t": "vote", "x": 1}))
            self.assertEqual([_drain(q) for q in vals], [["vote"]] * 3)
            got = sorted(_drain(q)[0] for q in fulls)
            self.assertEqual(got, ["inv", "inv", "inv", "vote", "vote"])
            cv.node.close()

    def test_relay_announces_only_to_peers_that_lack_it(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d)
            src, a, b, c = _q("v"), _q("v"), _q("f"), _q("f")
            cv.peers = {i: (None, q) for i, q in enumerate((src, a, b, c))}
            raw = json.dumps({"t": "vote", "x": 2}).encode(); mid = cv._mid(raw)
            cv._mark_has(c, mid)                                   # c already announced it to us
            asyncio.run(cv._relay("vote", raw, src, mid))
            self.assertEqual([_drain(q) for q in (src, a, b, c)], [[], ["inv"], ["inv"], []])
            asyncio.run(cv._relay("vote", raw, src, mid))          # a second relay announces nothing new
            self.assertEqual([_drain(q) for q in (src, a, b, c)], [[], [], [], []])
            cv.node.close()

    def test_want_is_served_once_and_retried_elsewhere(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d)
            p1, p2 = _q("f"), _q("f"); cv.peers = {1: (None, p1), 2: (None, p2)}
            async def go():
                await cv._on_inv({"ids": ["a" * 16]}, p1)
                await cv._on_inv({"ids": ["a" * 16]}, p2)          # same id from a second announcer
                self.assertEqual([p1.get_nowait()["ids"], p2.qsize()], [["a" * 16], 0], "asked once")
                cv._retry_wants(time.monotonic() + 1)               # no answer: ask the other announcer
                self.assertEqual(p2.get_nowait(), {"t": "want", "ids": ["a" * 16]})
                cv._retry_wants(time.monotonic() + 2)               # nobody else: give up
                self.assertEqual(cv._wanted, {}); self.assertEqual(cv.stats["want_expired"], 1)
                # serving side: once per peer, and nothing we do not hold
                f = RawFrame("vote", b'{"t":"vote"}'); cv._cache_put("b" * 16, f)
                await cv._on_want({"ids": ["b" * 16, "c" * 16]}, p1)
                await cv._on_want({"ids": ["b" * 16]}, p1)
                self.assertEqual(_drain(p1), ["vote"]); self.assertEqual(cv.stats["want_miss"], 1)
                await cv._on_inv({"ids": ["x", 5, "d" * 16] + ["e" * 16] * 0}, p1)   # malformed ids ignored
                self.assertEqual(p1.get_nowait()["ids"], ["d" * 16])
            asyncio.run(go()); cv.node.close()

    def test_one_peer_cannot_fill_the_request_table(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d); cv.PEER_WANT_CAP = 10
            bad, good = _q("f"), _q("f"); cv.peers = {1: (None, bad), 2: (None, good)}
            async def go():
                await cv._on_inv({"ids": [f"{i:016x}" for i in range(200)]}, bad)
                self.assertEqual(len(bad.get_nowait()["ids"]), 10)
                await cv._on_inv({"ids": ["f" * 16]}, good)
                self.assertEqual(good.get_nowait()["ids"], ["f" * 16], "an honest peer is still asked")
                cv._retry_wants(time.monotonic() + 1)        # the junk expires; the count goes back to 0
                self.assertEqual(cv._want_n, {})
            asyncio.run(go()); cv.node.close()

    def test_cache_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._cv(d); cv.CACHE_BYTES = 1000
            for i in range(50): cv._cache_put(f"{i:016d}", RawFrame("vote", b"x" * 100))
            self.assertLessEqual(cv._cache_bytes, 1000); self.assertEqual(len(cv._cache), 10)
            cv.node.close()


def _run(d, inv, ports, topology, dur=12.0):
    """4 validators + 6 full nodes. topology 'mesh': everyone connected; 'ring': validators connect
    only to their ring neighbours and each full node to one validator, so most messages must be relayed."""
    async def go():
        nodes = []
        allk = K + FULL
        for i, k in enumerate(allk):
            n = _node(os.path.join(d, f"{i}.db")); n.genesis(GEN)
            if topology == "mesh":
                boot = [("127.0.0.1", ports[j]) for j in range(i)]
            elif i < 4:
                boot = [("127.0.0.1", ports[(i - 1) % 4])]
            else:
                boot = [("127.0.0.1", ports[i % 4])]
            cv = ConsensusValidator(n, *k, dict(ST), "127.0.0.1", ports[i], boot, reg, block_interval=0.2)
            cv.GOSSIP_INV = inv; nodes.append(cv)
        await asyncio.gather(*(cv.serve(dur) for cv in nodes)); return nodes
    nodes = asyncio.run(go())
    hs = [cv.node.height() for cv in nodes]
    out = {"heights": hs, "val_MB": round(sum(cv.stats.get("bytes_out_cons", 0) for cv in nodes[:4]) / 4 / 1e6, 2),
           "full_MB": round(sum(cv.stats.get("bytes_out_cons", 0) for cv in nodes[4:]) / 6 / 1e6, 2),
           "in_MB": round(sum(cv.stats.get("bytes_in", 0) for cv in nodes) / len(nodes) / 1e6, 2)}
    common = min(hs)
    out["agree"] = len({cv.finalized[common][0] for cv in nodes if common in cv.finalized}) == 1 if common else None
    out["roots"] = len({cv.node.state.root() for cv in nodes if cv.node.height() == common})
    out["per_block_KB"] = round(out["val_MB"] * 1e3 / max(1, min(hs[:4])), 1)
    out["want_retry"] = sum(cv.stats.get("want_retry", 0) for cv in nodes)
    out["want_expired"] = sum(cv.stats.get("want_expired", 0) for cv in nodes)
    for cv in nodes: cv.node.close(); cv.certstore.close()
    return out


class TestLiveBandwidth(unittest.TestCase):
    RESULTS = {}

    def _pair(self, topology, base):
        res = {}
        for inv, off in ((False, 0), (True, 20)):
            with tempfile.TemporaryDirectory() as d:
                res[inv] = _run(d, inv, [base + off + i for i in range(10)], topology)
        print(f"    [{topology}] flood {res[False]}\n    [{topology}] inv   {res[True]}")
        self.RESULTS[topology] = res
        return res[False], res[True]

    def test_mesh(self):
        old, new = self._pair("mesh", 8300)
        for r in (old, new):
            self.assertTrue(r["agree"]); self.assertEqual(r["roots"], 1)
            self.assertGreater(min(r["heights"][:4]), 15, r)
            self.assertGreaterEqual(min(r["heights"][4:]), min(r["heights"][:4]) - 3, "full nodes keep up")
        self.assertLess(new["per_block_KB"], 0.5 * old["per_block_KB"], (old, new))
        self.assertGreaterEqual(min(new["heights"][:4]), 0.7 * min(old["heights"][:4]), "no large slowdown")

    def test_ring(self):
        old, new = self._pair("ring", 8360)
        for r in (old, new):
            self.assertTrue(r["agree"]); self.assertEqual(r["roots"], 1)
            self.assertGreater(min(r["heights"][:4]), 10, r)
            self.assertGreaterEqual(min(r["heights"][4:]), min(r["heights"][:4]) - 3, "full nodes keep up")


if __name__ == "__main__":
    unittest.main(verbosity=2)
