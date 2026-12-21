"""
proto.test_wallet_tls: the wallet submits to open-mode (TLS) nodes, as the real CLI.
Run: python -m proto.test_wallet_tls

Four validators run the real network stack in open mode (TLS 1.3 + the ML-DSA greeting). The wallet:
- delivers a transfer to a validator over TLS, and the transfer is included in a finalized block;
- greets with a throwaway key, never the account key;
- sends nothing when the node is on another network (--net) or proves another identity (--node-id);
- sends nothing through a relaying man in the middle (the signed greeting binds the real node's
  certificate, so the relay is detected on both sides);
- reports an unreachable node clearly.
"""
import asyncio, json, os, socket, sys, tempfile, unittest
from . import transport as T
from . import wallet
from .bft_net import ConsensusValidator
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node

reg = SuiteRegistry()
PW = "test-only-password"
ENV = dict(os.environ, CAIRN_WALLET_PW=PW, PYTHONDONTWRITEBYTECODE="1")
NET = "cairn-wallet-tls-test"
K = sorted((address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(4)))
W = 1_000_000
DEST = address(SUITE, reg.get(SUITE).keygen()[0])     # not a validator: earns no block rewards


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks: s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks: s.close()
    return ports


async def run_cli(*a):
    p = await asyncio.create_subprocess_exec(sys.executable, "-m", "proto.wallet", *map(str, a), env=ENV,
                                             stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    out = (await asyncio.wait_for(p.communicate(), 120))[0].decode()
    return p.returncode, out


class Relay:
    """A man in the middle: terminates the wallet's TLS with its own certificate and relays every byte
    to the real node over a second TLS connection."""
    def __init__(self, port, target):
        self.port, self.target = port, target
        cert, key, _ = T.generate_self_signed("relay")
        self.ctx = T.open_server_context(cert, key, NET)

    async def start(self):
        self.server = await asyncio.start_server(self._conn, "127.0.0.1", self.port, ssl=self.ctx)

    async def _conn(self, r1, w1):
        r2, w2 = await asyncio.open_connection(*self.target, ssl=T.open_client_context(NET))
        async def pump(r, w):
            try:
                while True:
                    b = await r.read(65536)
                    if not b: break
                    w.write(b); await w.drain()
            except Exception:
                pass
            finally:
                try: w.close()
                except Exception: pass
        await asyncio.gather(pump(r1, w2), pump(r2, w1))


class TestOptions(unittest.TestCase):
    def setUp(self):
        self.saved = dict(wallet.CONN)
    def tearDown(self):
        wallet.CONN.clear(); wallet.CONN.update(self.saved)

    def test_parse(self):
        # RC8 (X-5): --node-id must be a valid address; the all-capitals spelling is lowered
        nid = K[0][0]
        rest = wallet._take_options(["send", "ks", "db", "--net", "n1", "to", "5", f"--node-id={nid.upper()}", "1", "h", "7"])
        self.assertEqual(rest, ["send", "ks", "db", "to", "5", "1", "h", "7"])
        self.assertEqual((wallet.CONN["mode"], wallet.CONN["net"], wallet.CONN["node_id"]), ("tls", "n1", nid))
        with self.assertRaises(SystemExit):              # a malformed identity is refused when read
            wallet._take_options(["send", "--node-id=crn1x"])

    def test_plain_excludes_identity_checks(self):
        with self.assertRaises(SystemExit):
            wallet._take_options(["send", "--plain", "--node-id", "crn1x"])


class TestLiveTLS(unittest.TestCase):
    def test_live(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "ks.json")
            code, out = asyncio.run(run_cli("new", ks)); self.assertEqual(code, 0, out)
            with open(ks) as f: addr = json.load(f)["address"]
            gen = [(k[0], 1000 * PEB, W) for k in K] + [(addr, 1000 * PEB, 0)]
            ports = free_ports(6); relay_port, dead_port = ports[4], ports[5]
            log, admitted = {}, []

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
                                                  bind_src=True, block_interval=0.2, min_fee_per_byte=25))
                v0 = cvs[0]
                real_admit = v0._admit
                def spy(ident, inbound, ip, expected=None):
                    ok = real_admit(ident, inbound, ip, expected)
                    if inbound and ident not in v0.stakes: admitted.append((ident, ok))
                    return ok
                v0._admit = spy
                relay = Relay(relay_port, ("127.0.0.1", ports[0]))

                async def operator():
                    await relay.start()
                    db = os.path.join(d, "n0.db")
                    async def send(amount, *opts, port=ports[0], fee="min"):
                        v0.node.db.commit()
                        return await run_cli("send", ks, db, DEST, amount, fee, "127.0.0.1", port, *opts)
                    while v0.node.height() < 3: await asyncio.sleep(0.2)
                    log["wrong_net"] = await send(11, "--net", "cairn-other")
                    log["wrong_id"] = await send(12, "--node-id", K[2][0])
                    log["relay"] = await send(13, port=relay_port)
                    log["dead"] = await send(14, port=dead_port)
                    log["low_fee"] = await send(15, fee=1)      # below the node's minimum: nothing sent
                    log["bal0"] = v0.node.state.balance(DEST)
                    log["ok"] = await send(777, "--net", NET, "--node-id", K[0][0])
                    h0 = v0.node.height()
                    while v0.node.finalized_height() < h0 + 6: await asyncio.sleep(0.2)
                    log["bal1"] = v0.node.state.balance(DEST)
                    log["nonce"] = v0.node.state.nonce(addr)
                    log["ok_default"] = await send(5)           # no options: network and identity printed
                    h1 = v0.node.height()
                    while v0.node.finalized_height() < h1 + 6: await asyncio.sleep(0.2)
                    log["nonce2"] = v0.node.state.nonce(addr)
                    log["auth_fail"] = v0.stats.get("auth_fail", 0)
                    relay.server.close()
                    for cv in cvs: cv._stop_evt.set()
                await asyncio.gather(operator(), *(cv.serve(150) for cv in cvs))
                return cvs

            cvs = asyncio.run(go())
            for k in ("wrong_net", "wrong_id", "relay", "dead", "low_fee", "ok", "ok_default"):
                print(f"    {k}: exit {log[k][0]}: {log[k][1].strip().splitlines()[-1][:150]}")

            code, out = log["wrong_net"]
            self.assertEqual(code, 1, out); self.assertIn("is on network 'cairn-wallet-tls-test', not 'cairn-other'", out)
            code, out = log["wrong_id"]
            self.assertEqual(code, 1, out); self.assertIn(f"not the expected {K[2][0]}", out)
            code, out = log["relay"]
            self.assertEqual(code, 1, out); self.assertIn("possible interception", out)
            self.assertGreaterEqual(log["auth_fail"], 1, "the real node also rejected the relayed greeting")
            code, out = log["dead"]
            self.assertEqual(code, 1, out); self.assertIn("not submitted:", out)
            code, out = log["low_fee"]                     # the node's minimum, learned in its greeting
            self.assertEqual(code, 1, out); self.assertIn("relays only transactions paying at least 96,500 peb", out)

            code, out = log["ok"]
            self.assertEqual(code, 0, out)
            self.assertIn(f"delivered over TLS to 127.0.0.1:{cvs[0].port}: node {K[0][0]} on network '{NET}'", out)
            self.assertEqual(log["bal1"] - log["bal0"], 777, "the transfer is in a finalized block")
            self.assertEqual(log["nonce"], 1, "only the successful submission used a nonce")
            code, out = log["ok_default"]
            self.assertEqual(code, 0, out); self.assertIn(f"node {K[0][0]} on network '{NET}'", out)
            self.assertEqual(log["nonce2"], 2)

            self.assertTrue(admitted and all(ok for _i, ok in admitted), admitted)
            idents = {i for i, _ok in admitted}
            self.assertNotIn(addr, idents, "the account key never greets a node")
            self.assertEqual(len(idents), len(admitted), "a fresh throwaway identity per connection")


if __name__ == "__main__":
    unittest.main(verbosity=2)
