"""
proto.test_wallet — wallet stake commands (bond, unbond, unjail, stake), run as the real CLI.
Run: python -m proto.test_wallet
"""
import asyncio, json, os, socket, subprocess, sys, tempfile, threading, unittest
from . import admission as adm
from .admission import AdmissionParams
from .bft_net import ConsensusValidator
from .consensus_min import Block, verify_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, block_id
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import tx_from_dict
from . import wallet

reg = SuiteRegistry()
PW = "test-only-password"
ENV = dict(os.environ, CAIRN_WALLET_PW=PW, PYTHONDONTWRITEBYTECODE="1")
P = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20, evidence_max_age=8,
                    commit_every=10**6, live_window=5, min_signed_bps=4000, jail_blocks=4)
K = sorted((address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(4)))
W = 1_000_000


def cli(*args):
    r = subprocess.run([sys.executable, "-m", "proto.wallet", *map(str, args)], env=ENV,
                       capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


class Catcher:
    """A TCP listener standing in for a node: records every frame the wallet sends."""
    def __init__(self):
        self.s = socket.socket(); self.s.bind(("127.0.0.1", 0)); self.s.listen(8)
        self.port = self.s.getsockname()[1]; self.got = []
        threading.Thread(target=self._run, daemon=True).start()
    def _run(self):
        while True:
            try: c, _ = self.s.accept()
            except OSError: return
            buf = b""
            while True:
                x = c.recv(65536)
                if not x: break
                buf += x
            c.close()
            if len(buf) > 4: self.got.append(json.loads(buf[4:4 + int.from_bytes(buf[:4], "big")]))
    def take(self):
        for _ in range(100):
            if self.got: return tx_from_dict(self.got.pop(0)["d"])
            threading.Event().wait(0.05)
        return None


def keystore(d, name="ks.json"):
    path = os.path.join(d, name)
    code, out = cli("new", path); assert code == 0, out
    return path, json.load(open(path))["address"]


def make_chain(d, addr, admission=P):
    gen = [(k[0], 1000 * PEB, W) for k in K] + [(addr, 1000 * PEB, 0)]
    n = Node(os.path.join(d, "node.db"), {k[0]: W for k in K}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
    n.genesis(gen, admission=admission); return n


def step(n, txs=(), up=None):
    h = n.height() + 1
    prop = sorted(a for a in n.validator_set_at(h) if up is None or a in up)[0]
    n.apply_block(Block(h, n.stored_root(), prop, n.policy.permitted_reward(h), list(txs), time=n.next_block_time()))


class TestStakeCommands(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.ks, self.addr = keystore(self.d)
        self.n = make_chain(self.d, self.addr); self.db = os.path.join(self.d, "node.db"); self.c = Catcher()
    def tearDown(self):
        self.n.close(); self.c.s.close()
    def run_cli(self, *a):
        self.n.db.commit(); return cli(*a)
    def submit(self, cmd, *a):
        code, out = self.run_cli(cmd, self.ks, self.db, *a, "127.0.0.1", self.c.port, "--plain")
        self.assertEqual(code, 0, out); tx = self.c.take(); self.assertIsNotNone(tx, out)
        self.assertTrue(verify_tx(reg, tx, self.n.chain_id), "signed for this chain"); return tx, out
    def status(self):
        code, out = self.run_cli("stake", self.ks, self.db); self.assertEqual(code, 0, out)
        return out.split("status         : ")[1].splitlines()[0]

    def test_bond_join_unbond_release(self):
        self.assertEqual(self.status(), "not bonded")
        tx, out = self.submit("bond", 500, 3)
        self.assertEqual((tx.kind, tx.amount, tx.fee, tx.nonce, tx.to), ("bond", 500, 3, 1, self.addr))
        step(self.n, [tx]); self.assertTrue(self.status().startswith("candidate: considered at height 10"))
        while self.n.height() < 10: step(self.n)
        self.assertTrue(self.status().startswith("admitted"))
        step(self.n); step(self.n); self.assertTrue(self.status().startswith("VALIDATING, weight 500 of a set of 5"))
        tx, out = self.submit("unbond", 500, 0); self.assertEqual((tx.kind, tx.nonce), ("unbond", 2))
        step(self.n, [tx])
        code, out = self.run_cli("stake", self.ks, self.db)
        self.assertIn(f"unbonding      : 500 peb, released at height {self.n.height() + P.unbond_delay}", out)
        self.assertIn("(leaving: stake below the minimum; out from about height 22)", out)
        bal = self.n.state.balance(self.addr)
        # Another validator proposes: `step` picks the first address in sort order, and this test's
        # random address sorted first about 1 run in 5, earning the block rewards (found at the RC4 freeze).
        others = lambda: {a for a in self.n.validator_set_at(self.n.height() + 1) if a != self.addr}
        while self.n.height() < 13 + P.unbond_delay: step(self.n, up=others())
        self.assertEqual(self.n.state.balance(self.addr), bal + 500)

    def test_explains_entry_cap(self):
        tx, _ = self.submit("bond", 3 * W, 0); step(self.n, [tx])
        self.assertIn("you will be deferred", self.status())
        while self.n.height() < 12: step(self.n)
        self.assertNotIn(self.addr, self.n.validators, "the cap really defers it")

    def test_refused_before_signing(self):
        """Mistakes are reported with the chain's own reason; nothing is sent, no nonce is used."""
        for args, why in [(("bond", 99, 0), "below min_bond"), (("bond", 2000 * PEB, 0), "insufficient balance"),
                          (("unbond", 1, 0), "exceeds stake"), (("unjail", 0), "not jailed")]:
            with self.subTest(args):
                code, out = self.run_cli(args[0], self.ks, self.db, *args[1:], "127.0.0.1", self.c.port)
                self.assertEqual(code, 1, out); self.assertIn(why, out); self.assertIn("not submitted", out)
        threading.Event().wait(0.3); self.assertEqual(self.c.got, []); self.assertEqual(self.n.state.nonce(self.addr), 0)

    def test_jailed_then_unjail(self):
        tx, _ = self.submit("bond", 500, 0); step(self.n, [tx])
        while self.n.height() < 12: step(self.n)
        # jail directly in state (the downtime rule itself is tested in test_slashing)
        adm._set_jail(self.n.state, self.addr, self.n.height() + 4, 0)
        self.n._commit_block(self.n.height(), self.n.state.root())
        self.assertIn("JAILED for downtime: send `unjail` from height 16", self.status())
        code, out = self.run_cli("unjail", self.ks, self.db, 0, "127.0.0.1", self.c.port)
        self.assertEqual(code, 1); self.assertIn("jailed until height 16", out)
        while self.n.height() < 15: step(self.n)
        self.assertIn("`unjail` is possible now", self.status())
        tx, _ = self.submit("unjail", 0); step(self.n, [tx])
        self.assertFalse(adm.is_jailed(self.n.state, self.addr))

    def test_tombstoned(self):
        tx, _ = self.submit("bond", 500, 0); step(self.n, [tx])
        adm._set_jail(self.n.state, self.addr, 1, 1); self.n._commit_block(self.n.height(), self.n.state.root())
        self.assertTrue(self.status().startswith("TOMBSTONED"))
        for a in (("bond", 100, 0), ("unjail", 0)):
            code, out = self.run_cli(a[0], self.ks, self.db, *a[1:], "127.0.0.1", self.c.port, "--plain")
            self.assertEqual(code, 1); self.assertIn("tombstoned", out)
        tx, _ = self.submit("unbond", 500, 0); self.assertEqual(tx.kind, "unbond")

    def test_setkey(self):
        """V-094: register the node's consensus key from the wallet; it takes effect at the next set change."""
        from .cairn_node import write_pub
        pk, _sk = reg.get(SUITE).keygen(); ck = address(SUITE, pk)
        nd = os.path.join(self.d, "nodedir"); os.makedirs(nd); write_pub(nd, ck, pk)
        tx, _ = self.submit("bond", 500, 0); step(self.n, [tx])
        tx, out = self.submit("setkey", nd, 0)                            # the node's directory
        self.assertEqual((tx.kind, tx.to, tx.amount, tx.nonce), ("setkey", ck, 0, 2))
        self.assertIn("takes effect at the next validator-set change", out)
        step(self.n, [tx])
        code, out = self.run_cli("stake", self.ks, self.db)
        self.assertIn(f"consensus key  : {ck} (registered; the key in force now is the account key", out)
        while self.n.height() < 12: step(self.n)
        code, out = self.run_cli("stake", self.ks, self.db)
        self.assertIn(f"consensus key  : {ck}\n", out); self.assertIn("VALIDATING", out)
        for arg, why in [(nd, "already registered"), ("crn1nope", "must be a node directory"),
                         (pk.hex()[:-2], "must be a node directory")]:
            with self.subTest(arg):
                code, out = self.run_cli("setkey", self.ks, self.db, arg, 0, "127.0.0.1", self.c.port)
                self.assertEqual(code, 1, out); self.assertIn(why, out); self.assertIn("not submitted", out)
        tx, _ = self.submit("setkey", self.addr, 0)                       # back to the account key
        self.assertEqual(tx.to, self.addr); step(self.n, [tx])
        tx2, _ = self.submit("setkey", pk.hex(), 0)                      # a public key in hex works too
        self.assertEqual(tx2.to, ck)

    def test_wrong_password_sends_nothing(self):
        env = dict(ENV, CAIRN_WALLET_PW="wrong")
        r = subprocess.run([sys.executable, "-m", "proto.wallet", "bond", self.ks, self.db, "500", "0",
                            "127.0.0.1", str(self.c.port), "--plain"], env=env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(r.returncode, 0); threading.Event().wait(0.3); self.assertEqual(self.c.got, [])

    def test_send_still_works(self):
        tx, out = self.submit("send", K[0][0], 7, 1)
        self.assertEqual((tx.kind, tx.to, tx.amount, tx.fee), ("transfer", K[0][0], 7, 1))
        code, out = self.run_cli("send", self.ks, self.db, K[0][0], 2000 * PEB, 0, "127.0.0.1", self.c.port, "--plain")
        self.assertEqual(code, 1); self.assertIn("insufficient balance", out)

    def test_chain_without_admission(self):
        n = Node(os.path.join(self.d, "plain.db"), {k[0]: W for k in K}, reg)
        n.genesis([(k[0], 1000 * PEB, W) for k in K] + [(self.addr, 1000 * PEB, 0)]); n.close()
        for a in (("bond", 500, 0), ("stake",)):
            code, out = cli(a[0], self.ks, os.path.join(self.d, "plain.db"), *a[1:], "127.0.0.1", self.c.port)
            self.assertIn("no on-chain validator admission", out)
        self.assertEqual(self.c.got, [])


class TestLiveWalletBond(unittest.TestCase):
    """4 validators and one new node over the real network stack. The new node's operator uses the wallet
    CLI, pointed at its own node's database and at a validator's port, to bond, then to unbond."""
    def test_live(self):
        pl = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60,
                             evidence_max_age=30, commit_every=2, commit_lag=2, live_window=10, min_signed_bps=3000)
        with tempfile.TemporaryDirectory() as d:
            ks, addr = keystore(d)
            ksd = json.load(open(ks)); sk = wallet._decrypt(ksd["enc_sk"], PW); pk = bytes.fromhex(ksd["pubkey"])
            keys = K + [(addr, pk, sk)]
            gen = [(k[0], 1000 * PEB, W) for k in K] + [(addr, 1000 * PEB, 0)]
            ports = [7990 + i for i in range(5)]; log = {}

            async def go():
                cvs = []
                for i, k in enumerate(keys):
                    n = Node(os.path.join(d, f"n{i}.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                    n.genesis(gen, admission=pl)
                    cvs.append(ConsensusValidator(n, *k, n.validator_set_at(1), "127.0.0.1", ports[i],
                                                  [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=0.1))
                me = cvs[4]
                async def operator():
                    async def run(*a):
                        me.node.db.commit()
                        p = await asyncio.create_subprocess_exec(sys.executable, "-m", "proto.wallet", *map(str, a),
                                                                 env=ENV, stdout=asyncio.subprocess.PIPE,
                                                                 stderr=asyncio.subprocess.STDOUT)
                        out = (await p.communicate())[0].decode(); assert p.returncode == 0, out; return out
                    db = os.path.join(d, "n4.db")
                    await asyncio.sleep(3)
                    log["bond_out"] = await run("bond", ks, db, W, 0, "127.0.0.1", ports[0], "--plain")
                    while me.node.height() < 50 and addr not in me.node.validator_set_at(me.node.height() + 1):
                        await asyncio.sleep(0.2)
                    log["joined_at"] = me.node.height(); await asyncio.sleep(4)
                    log["status_in"] = await run("stake", ks, db)
                    log["pc_before_unbond"] = me.stats.get("precommits", 0)
                    log["unbond_out"] = await run("unbond", ks, db, W, 0, "127.0.0.1", ports[1], "--plain")
                    h0 = me.node.height()
                    while me.node.height() < h0 + 60 and addr in me.node.validator_set_at(me.node.height() + 1):
                        await asyncio.sleep(0.2)
                    log["left_at"] = me.node.height(); await asyncio.sleep(1)
                    log["status_out"] = await run("stake", ks, db)
                    for cv in cvs: cv._stop_evt.set()
                await asyncio.gather(operator(), *(cv.serve(90) for cv in cvs))
                return cvs

            cvs = asyncio.run(go())
            print(f"    joined at {log.get('joined_at')}, left at {log.get('left_at')}, "
                  f"heights {[cv.node.height() for cv in cvs]}")
            self.assertIn("VALIDATING, weight 1,000,000 of a set of 5", log["status_in"])
            self.assertGreaterEqual(log["pc_before_unbond"], 3, "the new validator signs precommits")
            self.assertIn("unbonding      : 1,000,000 peb", log["status_out"])
            self.assertNotIn("VALIDATING", log["status_out"])
            st = cvs[0].node.state
            self.assertEqual(adm.jail_info(st, addr), (0, 0))
            self.assertEqual(len({cv.node.stored_root() for cv in cvs if cv.node.height() == cvs[0].node.height()}), 1)
            for cv in cvs: self.assertEqual(cv.stats.get("apply_fail", 0), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
