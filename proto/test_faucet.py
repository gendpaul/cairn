"""
proto.test_faucet: the testnet faucet service.
Run: python -m proto.test_faucet

Unit tests drive the faucet with a fake chain, a fake connection and a controlled clock: puzzles (bound
to the address, single use, expiring, unforgeable), per-address / per-requester / hourly limits that
survive a restart, the empty-faucet stop, an unreachable node (nothing recorded), consecutive grants
(consecutive nonces) and resending grants the chain has not taken. The HTTP layer is tested on a real
socket. A live test runs four TLS validators and claims grants over HTTP until they are finalized.
"""
import asyncio, json, os, socket, tempfile, threading, time, unittest, urllib.error, urllib.request
from . import faucet as F
from . import transport as T
from . import wallet
from .bft_net import ConsensusValidator
from .consensus_min import verify_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node

reg = SuiteRegistry()
FPK, FSK = reg.get(SUITE).keygen()
FADDR = address(SUITE, FPK)
KS = {"address": FADDR, "pubkey": FPK.hex()}
A = [address(SUITE, reg.get(SUITE).keygen()[0]) for _ in range(5)]
GRANT = 50 * PEB


class Clock:
    def __init__(self): self.t = 1_800_000_000.0
    def __call__(self): return self.t


class FakeChain:
    def __init__(self, bal):
        self.acct = {"bal": bal, "nonce": 0, "stake": 0}; self.chain_id = None
    def account(self, addr): return dict(self.acct) if addr == FADDR else {"bal": 0, "nonce": 0, "stake": 0}
    def height(self): return 7


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks: s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks: s.close()
    return ports


def free_port(): return free_ports(1)[0]


class Base(unittest.TestCase):
    def make(self, bal=10 * GRANT, **cfg):
        self.d = getattr(self, "d", None) or tempfile.mkdtemp()
        self.sent = []; self.clock = getattr(self, "clock", None) or Clock(); self.chain = FakeChain(bal)
        c = dict({"grant": GRANT, "pow_bits": 6, "state": os.path.join(self.d, "st.json"), "net": "n"}, **cfg)
        self.f = F.Faucet(c, FSK, KS, self.chain, clock=self.clock, submit=self.sent.append)
        return self.f

    def claim(self, addr, ip="198.51.100.1", f=None):
        f = f or self.f; c = f.challenge()["challenge"]
        return f.claim(addr, c, F.solve(c, addr, f.cfg["pow_bits"]), ip)

    def refused(self, status, fn, *a):
        with self.assertRaises(F.Refused) as e: fn(*a)
        self.assertEqual(e.exception.status, status, str(e.exception)); return e.exception


class TestPuzzle(Base):
    def test_puzzle_rules(self):
        f = self.make(); c = f.challenge()["challenge"]
        s = F.solve(c, A[0], 6)
        self.refused(400, f.claim, A[1], c, s, "1.1.1.1")                 # solved for another address
        if not F.puzzle_ok(c, A[0], "x", 6):
            self.refused(400, f.claim, A[0], c, "x", "1.1.1.1")           # not solved
        self.assertTrue(f.claim(A[0], c, s, "1.1.1.1")["ok"])
        self.refused(400, f.claim, A[2], c, F.solve(c, A[2], 6), "1.1.1.2")  # single use
        exp, r, mac = c.split(".")
        forged = f"{int(exp) + 9999}.{r}.{mac}"
        self.refused(400, f.claim, A[3], forged, F.solve(forged, A[3], 6), "1.1.1.3")
        c2 = f.challenge()["challenge"]; self.clock.t += F.CHALLENGE_TTL + 1
        e = self.refused(400, f.claim, A[3], c2, F.solve(c2, A[3], 6), "1.1.1.3")
        self.assertIn("expired", str(e))
        g = self.make(); self.refused(400, g.claim, A[4], c2, F.solve(c2, A[4], 6), "1.1.1.4")  # other secret

    def test_difficulty(self):
        self.assertEqual(F.leading_zero_bits(b"\x00\x0f"), 12)
        self.assertEqual(F.leading_zero_bits(b"\x80"), 0)
        self.assertEqual(F.leading_zero_bits(b"\x00\x00"), 16)


class TestGrants(Base):
    def test_grant_is_a_valid_signed_transfer(self):
        f = self.make(); r = self.claim(A[0])
        self.assertEqual((r["ok"], r["amount"], r["to"]), (True, GRANT, A[0]))
        tx = self.sent[0]
        self.assertEqual((tx.frm, tx.to, tx.amount, tx.nonce, tx.fee, tx.kind), (FADDR, A[0], GRANT, 1, 96_500, "transfer"), "the default minimum fee")
        self.assertTrue(verify_tx(reg, tx, None))

    def test_limits(self):
        f = self.make(per_hour=3)
        self.claim(A[0], "198.51.100.1")
        e = self.refused(429, self.claim, A[0], "198.51.100.2"); self.assertGreater(e.retry_after, 86000)  # address
        self.refused(429, self.claim, A[1], "198.51.100.1")                                              # IP
        self.claim(A[1], "2001:db8:1:2::5")
        self.refused(429, self.claim, A[2], "2001:db8:1:2:ffff::9")      # same IPv6 /64
        self.claim(A[2], "2001:db8:1:3::5")
        e = self.refused(429, self.claim, A[3], "203.0.113.4"); self.assertIn("hourly", str(e))
        self.chain.acct["nonce"] = 3; self.chain.acct["bal"] -= 3 * GRANT     # the chain took the three grants
        self.clock.t += 3601; self.claim(A[3], "203.0.113.4")
        self.assertEqual([t.nonce for t in self.sent], [1, 2, 3, 4], "consecutive nonces while pending")
        self.clock.t += 86400 + 1; self.claim(A[0], "198.51.100.1")    # a day later: allowed again

    def test_limits_survive_restart(self):
        self.make(); self.claim(A[0], "198.51.100.7")
        g = self.make()                                                 # same state file
        self.refused(429, self.claim, A[0], "198.51.100.8", g)
        self.refused(429, self.claim, A[1], "198.51.100.7", g)

    def test_empty_and_reserve(self):
        self.make(bal=GRANT + GRANT // 2); self.claim(A[0])
        e = self.refused(503, self.claim, A[1], "198.51.100.9"); self.assertIn("empty", str(e))
        self.assertFalse(self.f.info()["available"])
        self.make(bal=3 * GRANT, reserve=2 * GRANT + 1)
        self.refused(503, self.claim, A[2], "198.51.100.10")

    def test_unreachable_node_records_nothing(self):
        f = self.make()
        def down(tx): raise wallet.SubmitError("refused")
        f._submit = down
        self.refused(503, self.claim, A[0])
        self.assertEqual((f.pending, f.by_addr, f.by_ip, len(f.hour)), ({}, {}, {}, 0))
        f._submit = self.sent.append
        self.assertTrue(self.claim(A[0])["ok"])
        self.assertEqual(self.sent[0].nonce, 1, "the failed attempt used no nonce")

    def test_resend_untaken_grants(self):
        f = self.make(); self.claim(A[0], "203.0.113.1"); self.claim(A[1], "203.0.113.2")
        self.clock.t += F.RESUBMIT_AFTER + 1
        self.claim(A[2], "203.0.113.3")
        self.assertEqual([t.nonce for t in self.sent], [1, 2, 1, 2, 3], "stuck grants resent in order first")
        self.chain.acct["nonce"] = 3; self.chain.acct["bal"] -= 3 * GRANT
        self.clock.t += F.RESUBMIT_AFTER + 1; self.claim(A[3], "203.0.113.4")
        self.assertEqual(self.sent[-1].nonce, 4); self.assertEqual(list(f.pending), [4])

    def test_bad_addresses(self):
        f = self.make()
        typo = A[0][:-1] + ("q" if A[0][-1] != "q" else "p")          # one character changed: checksum fails
        legacy = "crn10001" + "ab" * 32                                 # the pre-checksum form
        for bad in (None, 5, "", "crn1", A[0].upper(), A[0][:-1], A[0] + "q", typo, legacy, FADDR):
            self.refused(400, f.claim, bad, "x", "1", "1.2.3.4")


class TestHTTP(Base):
    def test_idle_connections_cannot_exhaust_the_faucet(self):
        """V-096: idle connections time out, and past MAX_CONN extra ones are closed, not queued."""
        import socket
        f = self.make(listen=["127.0.0.1", free_port()])
        old = (F.BoundedServer.MAX_CONN, )
        F.BoundedServer.MAX_CONN = 8
        try:
            srv = F.serve(f); srv.RequestHandlerClass.timeout = 1.0
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            port = f.cfg["listen"][1]
            idle = [socket.create_connection(("127.0.0.1", port)) for _ in range(8)]
            time.sleep(0.3)
            extra = socket.create_connection(("127.0.0.1", port)); extra.settimeout(3)
            self.assertEqual(extra.recv(10), b"", "over the cap: closed at once")
            time.sleep(1.8)                                      # the idle ones time out ...
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/faucet/info", timeout=5) as r:
                self.assertEqual(r.status, 200)                  # ... and service resumes
            for c in idle + [extra]: c.close()
            srv.shutdown(); srv.server_close()
        finally:
            F.BoundedServer.MAX_CONN = old[0]

    def test_http(self):
        f = self.make(allow_origin="https://cairn.example", listen=["127.0.0.1", free_port()])
        srv = F.serve(f); threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{f.cfg['listen'][1]}"
        def req(path, body=None, raw=None):
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            rq = urllib.request.Request(base + path, data=data, method="POST" if data is not None else "GET",
                                        headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(rq, timeout=10) as r: return r.status, json.loads(r.read()), r.headers
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read() or b"{}"), e.headers
        try:
            s, info, h = req("/faucet/info")
            self.assertEqual((s, info["testnet"], info["grant"], info["available"]), (200, True, GRANT, True))
            self.assertEqual(h["Access-Control-Allow-Origin"], "https://cairn.example")
            self.assertEqual(h["Cache-Control"], "no-store")
            s, ch, _ = req("/faucet/challenge", raw=b"")
            sol = F.solve(ch["challenge"], A[0], ch["bits"])
            s, r, _ = req("/faucet/claim", {"address": A[0], "challenge": ch["challenge"], "solution": sol})
            self.assertEqual((s, r["ok"]), (200, True), r)
            s, ch, _ = req("/faucet/challenge", raw=b"")
            s, r, h = req("/faucet/claim", {"address": A[0], "challenge": ch["challenge"],
                                             "solution": F.solve(ch["challenge"], A[0], ch["bits"])})
            self.assertEqual(s, 429); self.assertIsNotNone(h["Retry-After"])
            self.assertEqual(h["Access-Control-Expose-Headers"], "Retry-After", "readable by the web page")
            self.assertEqual(req("/faucet/claim", raw=b"{not json")[0], 400)
            self.assertEqual(req("/faucet/claim", raw=b"[1]")[0], 400)
            self.assertEqual(req("/faucet/claim", raw=b"x" * (F.MAX_BODY + 1))[0], 413)
            self.assertEqual(req("/nope")[0], 404)
        finally:
            srv.shutdown(); srv.server_close()


class TestLive(unittest.TestCase):
    """Four TLS validators; the faucet account is funded at genesis; two people claim over HTTP."""
    def test_live(self):
        K = sorted((address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(4)))
        W = 1_000_000; NET = "cairn-faucet-test"
        gen = [(k[0], 1000 * PEB, W) for k in K] + [(FADDR, 1000 * PEB, 0)]
        with tempfile.TemporaryDirectory() as d:
            ports = free_ports(5)
            out = {}

            async def go():
                cvs = []
                for i, k in enumerate(K):
                    n = Node(os.path.join(d, f"n{i}.db"), {kk[0]: W for kk in K}, reg,
                             policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                    n.genesis(gen)
                    cert, key, _ = T.generate_self_signed(f"v{i}")
                    tls = {"mode": "open", "cert": cert, "key": key, "network": NET, "allow_local_addrs": True}
                    cvs.append(ConsensusValidator(n, *k, {kk[0]: W for kk in K}, "127.0.0.1", ports[i],
                                                  [("127.0.0.1", ports[j]) for j in range(i)], reg, tls=tls,
                                                  bind_src=True, block_interval=0.2))
                v0 = cvs[0]
                cfg = {"node": ["127.0.0.1", ports[0]], "net": NET, "node_id": K[0][0], "grant": GRANT,
                       "pow_bits": 10, "listen": ["127.0.0.1", ports[4]], "state": os.path.join(d, "f.json")}
                f = F.Faucet(cfg, FSK, KS, F.ChainView(os.path.join(d, "n0.db")))
                srv = F.serve(f); threading.Thread(target=srv.serve_forever, daemon=True).start()

                def claim(addr):
                    base = f"http://127.0.0.1:{ports[4]}"
                    with urllib.request.urlopen(urllib.request.Request(base + "/faucet/challenge", data=b""), timeout=30) as r:
                        ch = json.loads(r.read())
                    body = json.dumps({"address": addr, "challenge": ch["challenge"],
                                       "solution": F.solve(ch["challenge"], addr, ch["bits"])}).encode()
                    rq = urllib.request.Request(base + "/faucet/claim", data=body, headers={"Content-Type": "application/json"})
                    try:
                        with urllib.request.urlopen(rq, timeout=60) as r: return json.loads(r.read())
                    except urllib.error.HTTPError as e:
                        return dict(json.loads(e.read() or b"{}"), status=e.code)

                async def person():
                    while v0.node.height() < 3: await asyncio.sleep(0.2)
                    out["c0"] = await asyncio.to_thread(claim, A[0])
                    out["c1"] = await asyncio.to_thread(claim, A[1])   # same requester IP: refused
                    f.by_ip.clear()                                    # a second person on another IP
                    out["c2"] = await asyncio.to_thread(claim, A[1])
                    h = v0.node.height()
                    while v0.node.finalized_height() < h + 6: await asyncio.sleep(0.2)
                    out["bal"] = [v0.node.state.balance(a) for a in A[:2]]
                    out["info"] = await asyncio.to_thread(f.info)
                    srv.shutdown(); srv.server_close()
                    for cv in cvs: cv._stop_evt.set()

                async def safe_person():
                    try:
                        await person()
                    except Exception as e:
                        out["err"] = repr(e)
                        for cv in cvs: cv._stop_evt.set()
                await asyncio.gather(safe_person(), *(cv.serve(120) for cv in cvs))

            asyncio.run(go())
            print("    ", {k: v for k, v in out.items() if k != "info"})
            self.assertNotIn("err", out, out.get("err"))
            self.assertTrue(out["c0"]["ok"]); self.assertTrue(out["c2"]["ok"])
            self.assertEqual(out["c1"].get("status"), 429, "one grant per requester per day")
            self.assertEqual(out["bal"], [GRANT, GRANT], "both grants finalized")
            self.assertTrue(out["info"]["available"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
