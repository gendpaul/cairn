"""
proto.test_onboarding — permissionless peer onboarding (Phase IX completion §3).
Run: python -m proto.test_onboarding

The 21.6 h soak could only add a node by REUSING another node's TLS certificate, because the
transport trusted a fixed list. OPEN admission mode (proto.transport, ConsensusValidator) fixes that:

1. Two nodes with independently generated transport certificates and identity keys, and NO prior
   configuration of each other, authenticate each other over TLS 1.3.
2. A relaying man-in-the-middle (terminates TLS on both sides, forwards every frame) is rejected:
   the identity signatures are bound to the server's certificate fingerprint.
3. Wrong network id, and a dialed peer that is not the identity we pinned for that address, are rejected.
4. Admission: bounded non-validator inbound slots, a per-IP limit (Sybil identities are free), a
   reserved slot for validators (by stake), self/duplicate rejection, bans for misbehaviour.
5. A live network: 4 validators + 2 brand-new full nodes that join mid-run with their own fresh
   credentials; the validators were never told about them; the full nodes catch up and follow.
6. Identity is not consensus weight: a vote signed by an admitted non-validator is ignored.
"""
import asyncio, os, ssl, tempfile, time, unittest
from .crypto_core import SuiteRegistry, address
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .bft import PREVOTE
from .bft_net import ConsensusValidator, SUITE, vote_bytes
from . import transport as T

reg = SuiteRegistry()
NET = "cairn-onboard-test"


def _keys(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk, sk))
    return out


def _open_tls(name, **extra):
    cert, key, _fp = T.generate_self_signed(name)
    d = {"mode": "open", "cert": cert, "key": key, "network": NET}
    d.update(extra); return d


def _cv(d, name, me, stakes, genesis, port, boot, tls, **kw):
    nd = Node(os.path.join(d, name + ".db"), stakes, reg,
              policy=ScheduleGPolicy(sum(b + s for _, b, s in genesis)))
    nd.genesis(genesis)
    return ConsensusValidator(nd, me[0], me[1], me[2], stakes, "127.0.0.1", port, boot, reg, tls=tls, **kw)


def _setup(n_val=4):
    vals = _keys(n_val)
    stakes = {v[0]: 100 for v in vals}
    genesis = [(v[0], 1_000_000 * PEB // n_val, 100) for v in vals]
    return vals, stakes, genesis


def _idents(cv):
    """Identities admitted at any time during the run (connections close when serve() ends)."""
    return set(getattr(cv, "_snap", set())) | {getattr(q, "ident", None) for (_w, q) in cv.peers.values()}


async def _snapshot(cvs, at):
    await asyncio.sleep(at)
    for cv in cvs:
        cv._snap = {getattr(q, "ident", None) for (_w, q) in cv.peers.values()}


class TestOpenHandshake(unittest.TestCase):
    def _pair(self, d, pa, pb, b_tls_extra=None, boot_port=None, b_net=NET):
        vals, stakes, genesis = _setup()
        fa, fb = _keys(2)                                   # two non-validator identities
        a = _cv(d, "a", fa, stakes, genesis, pa, [], _open_tls("a"))
        tb = _open_tls("b", **(b_tls_extra or {})); tb["network"] = b_net
        b = _cv(d, "b", fb, stakes, genesis, pb, [("127.0.0.1", boot_port or pa)], tb)
        return a, b

    def test_fresh_identities_authenticate(self):
        async def go(d):
            a, b = self._pair(d, 7720, 7721)
            await asyncio.gather(a.serve(4.0), b.serve(4.0), _snapshot([a, b], 6.0))
            return a, b
        with tempfile.TemporaryDirectory() as d:
            a, b = asyncio.run(go(d))
            self.assertIn(b.me, _idents(a), "server admitted the new identity")
            self.assertIn(a.me, _idents(b), "client verified the server's identity")
            self.assertNotEqual(a.tls["cert"], b.tls["cert"])
            self.assertEqual(a.stats.get("auth_fail", 0) + b.stats.get("auth_fail", 0), 0)

    def test_wrong_network_rejected(self):
        async def go(d):
            a, b = self._pair(d, 7722, 7723, b_net="some-other-net")
            await asyncio.gather(a.serve(3.5), b.serve(3.5), _snapshot([a, b], 5.5))
            return a, b
        with tempfile.TemporaryDirectory() as d:
            a, b = asyncio.run(go(d))
            self.assertNotIn(b.me, _idents(a))
            self.assertNotIn(a.me, _idents(b))

    def test_pinned_identity_mismatch_rejected(self):
        async def go(d):
            stranger = _keys(1)[0][0]
            a, b = self._pair(d, 7724, 7725, b_tls_extra={"expect": {("127.0.0.1", 7724): stranger}})
            await asyncio.gather(a.serve(3.5), b.serve(3.5), _snapshot([a, b], 5.5))
            return a, b
        with tempfile.TemporaryDirectory() as d:
            a, b = asyncio.run(go(d))
            self.assertNotIn(a.me, _idents(b))
            self.assertGreaterEqual(b.stats.get("admit_wrong_identity", 0), 1)

    def test_relaying_mitm_rejected(self):
        """MITM at 7727 terminates the client's TLS with ITS OWN certificate, opens its own TLS to the
        real server at 7726, and forwards every frame verbatim in both directions."""
        mcert, mkey, _ = T.generate_self_signed("mitm")
        async def pump(r, w):
            try:
                while True:
                    data = await r.read(65536)
                    if not data: break
                    w.write(data); await w.drain()
            except Exception: pass
            finally:
                try: w.close()
                except Exception: pass
        async def mitm_conn(cr, cw):
            try:
                sr, sw = await asyncio.open_connection("127.0.0.1", 7726, ssl=T.open_client_context(NET),
                                                       server_hostname="cairn")
            except Exception:
                cw.close(); return
            await asyncio.gather(pump(cr, sw), pump(sr, cw))
        async def go(d):
            a, b = self._pair(d, 7726, 7728, boot_port=7727)
            srv = await asyncio.start_server(mitm_conn, "127.0.0.1", 7727,
                                             ssl=T.open_server_context(mcert, mkey, NET))
            await asyncio.gather(a.serve(4.0), b.serve(4.0), _snapshot([a, b], 6.0))
            srv.close()
            return a, b
        with tempfile.TemporaryDirectory() as d:
            a, b = asyncio.run(go(d))
            self.assertNotIn(b.me, _idents(a), "server must not accept the client through a relay")
            self.assertNotIn(a.me, _idents(b), "client must not accept the server through a relay")
            self.assertGreaterEqual(a.stats.get("auth_fail", 0) + b.stats.get("auth_fail", 0), 1)

    def test_transcript_binds_server_certificate(self):
        k = _keys(1)[0]
        kx = {"pk_client": k[1], "pk_server": b"S" * 1312, "kem_ek": b"E" * 1184,   # V-027 key-exchange fields
              "chain_id": "ab" * 32, "hello_c": b"c" * 32, "hello_s": b"s" * 32}      # V-105
        t1 = T.auth_transcript(NET, "aa" * 32, "11" * 16, "22" * 16, "c", **kx)
        t2 = T.auth_transcript(NET, "bb" * 32, "11" * 16, "22" * 16, "c", **kx)
        sig = reg.sign(SUITE, "p2p", k[2], t1)
        self.assertTrue(reg.verify(SUITE, "p2p", k[1], t1, sig))
        self.assertFalse(reg.verify(SUITE, "p2p", k[1], t2, sig), "different server cert")
        self.assertFalse(reg.verify(SUITE, "p2p", k[1], T.auth_transcript(NET, "aa" * 32, "11" * 16, "22" * 16, "s",
                                                                       kem_ct=b"C" * 1088, **kx), sig),
                         "role-bound: a client signature is not a server signature")
        self.assertFalse(reg.verify(SUITE, "vote", k[1], t1, sig), "domain-separated from votes")
        for ch in ({"chain_id": "cd" * 32}, {"hello_c": b"x" * 32}, {"hello_s": b"x" * 32}):   # V-105
            self.assertFalse(reg.verify(SUITE, "p2p", k[1], T.auth_transcript(NET, "aa" * 32, "11" * 16, "22" * 16,
                                                                           "c", **dict(kx, **ch)), sig), ch)


class _FakeQ:
    def __init__(self, ident, inbound, ip):
        self.ident = ident; self.inbound = inbound; self.ip = ip


class TestAdmission(unittest.TestCase):
    def _cv(self, d, **tls_extra):
        vals, stakes, genesis = _setup()
        me = _keys(1)[0]
        cv = _cv(d, "x", me, stakes, genesis, 0, [], _open_tls("x", **tls_extra))
        return cv, vals

    def test_limits_reserved_validators_self_dup_ban(self):
        with tempfile.TemporaryDirectory() as d:
            cv, vals = self._cv(d, max_inbound=3, max_per_ip=2)
            sybils = [k[0] for k in _keys(6)]
            ok = []
            for i, s in enumerate(sybils):
                ip = "10.0.0.1" if i < 4 else f"10.0.1.{i}"
                if cv._admit(s, True, ip):
                    cv.peers[s] = (None, _FakeQ(s, True, ip)); ok.append(s)
            self.assertEqual(len(ok), 3, "non-validator inbound slots are bounded")
            self.assertEqual(cv.stats.get("admit_ip_limit"), 2, "at most 2 from one IP")
            self.assertGreaterEqual(cv.stats.get("admit_full", 0), 1)
            self.assertTrue(cv._admit(vals[0][0], True, "10.0.0.1"), "validators keep a reserved slot")
            self.assertFalse(cv._admit(cv.me, True, "10.0.0.9"), "self-connection")
            cv.peers["v"] = (None, _FakeQ(vals[1][0], True, "10.0.2.1"))
            self.assertFalse(cv._admit(vals[1][0], True, "10.0.2.1"), "same identity, same direction")
            self.assertTrue(cv._admit(vals[1][0], False, "10.0.2.1"), "the other direction is allowed")
            cv._banned[sybils[5]] = time.monotonic() + 60
            del cv.peers[ok[0]]
            self.assertFalse(cv._admit(sybils[5], True, "10.0.9.9"), "banned identity")

    def test_bad_signature_votes_lead_to_ban(self):
        async def go(d):
            vals, stakes, genesis = _setup()
            me = _keys(1)[0]
            cv = _cv(d, "x", me, stakes, genesis, 0, [], _open_tls("x"))
            cv._start_height()
            q = asyncio.Queue(); q.ident = "crn1attacker"; q.inbound = True; q.ip = "10.0.0.1"; q.score = 0
            import json
            for r in range(4):
                v = vals[0]
                bad = reg.sign(SUITE, "vote", vals[1][2], vote_bytes(1, r, PREVOTE, ""))   # wrong key
                m = {"t": "vote", "h": 1, "r": r, "s": PREVOTE, "b": "", "v": v[0], "pk": v[1].hex(), "sig": bad.hex()}
                await cv._on_msg(json.dumps(m).encode(), m, q)
            return cv, q
        with tempfile.TemporaryDirectory() as d:
            cv, q = asyncio.run(go(d))
            self.assertEqual(cv.stats["bad_sig"], 4)
            self.assertTrue(getattr(q, "kick", False))
            self.assertIn("crn1attacker", cv._banned)

    def test_identity_is_not_consensus_weight(self):
        async def go(d):
            vals, stakes, genesis = _setup()
            cv = _cv(d, "v0", vals[0], stakes, genesis, 0, [], _open_tls("v0"))
            cv._start_height()
            outsider = _keys(1)[0]
            import json
            sig = reg.sign(SUITE, "vote", outsider[2], vote_bytes(1, 0, PREVOTE, ""))
            m = {"t": "vote", "h": 1, "r": 0, "s": PREVOTE, "b": "", "v": outsider[0],
                 "pk": outsider[1].hex(), "sig": sig.hex()}
            await cv._on_msg(json.dumps(m).encode(), m, None)
            return cv, outsider
        with tempfile.TemporaryDirectory() as d:
            cv, outsider = asyncio.run(go(d))
            self.assertNotIn(outsider[0], cv.engine.prevotes.get(0, {}),
                             "a validly signed vote from a non-validator identity is ignored")


class TestOpenNetworkOnboarding(unittest.TestCase):
    def test_new_full_nodes_join_without_preconfiguration(self):
        vals, stakes, genesis = _setup()
        ports = [7730 + i for i in range(4)]
        boot = [("127.0.0.1", p) for p in ports]
        joiners = _keys(2)

        async def go(d):
            cvs = [_cv(d, f"v{i}", v, stakes, genesis, ports[i], boot, _open_tls(f"v{i}"),
                       block_interval=0.5) for i, v in enumerate(vals)]
            js = [_cv(d, f"j{i}", k, stakes, genesis, 7740 + i, boot, _open_tls(f"j{i}"),
                      block_interval=0.5) for i, k in enumerate(joiners)]
            async def late(cv):
                await asyncio.sleep(5.0); await cv.serve(12.0)
            await asyncio.gather(*(cv.serve(17.0) for cv in cvs), *(late(j) for j in js),
                                 _snapshot(cvs + js, 18.0))
            return cvs, js

        with tempfile.TemporaryDirectory() as d:
            cvs, js = asyncio.run(go(d))
            vh = min(cv.node.height() for cv in cvs)
            info = {"val_h": vh, "joiners": [(j.node.height(), j.stats["synced_blocks"], j.stats["committed"])
                                             for j in js]}
            self.assertGreaterEqual(vh, 10, info)
            for j in js:
                self.assertGreaterEqual(j.node.height(), vh - 4, info)
                self.assertGreaterEqual(j.stats["synced_blocks"], 1, info)    # caught up over sync
            for cv in cvs:
                self.assertTrue({j.me for j in js} <= _idents(cv), "validators admitted the new nodes")
                self.assertNotIn("peer_certs", cv.tls, "validators were given no joiner credentials")
            certs = [x.tls["cert"] for x in cvs + js]
            self.assertEqual(len(set(certs)), len(certs), "every node has its own transport certificate")
            common = min(cv.node.height() for cv in cvs + js)
            ids = {x.node.stored_root() for x in cvs + js if x.node.height() == common}
            self.assertLessEqual(len(ids), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
