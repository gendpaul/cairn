"""
proto.test_locks: genesis stake locks (a founder's stake staked and locked: nothing released before a
cliff height, then released evenly per block until an end height), and V-059 (a node reopened at
height 0 re-applied the genesis allocations).
Run: python -m proto.test_locks

- the release schedule: exact values, never understated, monotone, bounds;
- genesis: locks are validated, enter the chain id, need admission; chains without locks are unchanged;
  a chain reopened at height 0 opens (V-059) and keeps its lock;
- unbond: refused while locked (as a transaction, inside a block, and by a proposer's selection);
  stake bonded on top of the lock is free; the released part, and only it, can be unbonded; all of it
  after the end;
- a locked validator validates, proposes and is paid; its rewards are spendable;
- slashing still burns locked stake, and the lock then leaves less to unbond;
- a long randomized sequence keeps stake >= the locked amount at every height and every pebble counted;
- the wallet shows the lock and refuses an early unbond before signing;
- network files: locks parsed and validated; a lock changes the chain id.
"""
import json, os, random, subprocess, sys, tempfile, unittest
from fractions import Fraction
from . import admission as adm
from . import cairn_node as CN
from .admission import AdmissionParams
from .consensus_min import Block, Tx, sign_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .test_admission import _held

reg = SuiteRegistry()
P = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=8, evidence_max_age=2,
                    commit_every=10**6)
KEYS = [(address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(5))]
F = KEYS[0]                        # the founder: 10,000 staked, all of it locked
VALS = KEYS[1:4]
USER = KEYS[4]
LOCK = (F[0], 10_000, 20, 60)      # nothing released through height 20; evenly over 21..59; free from 60
GEN = [(F[0], 1_000 * PEB, 10_000)] + [(v[0], 1_000 * PEB, 10_000) for v in VALS] + [(USER[0], 1_000 * PEB, 0)]
GSUP = sum(b + s for _, b, s in GEN)


def node(d, name="c.db", locks=(LOCK,), admission=P, message=None):
    n = Node(os.path.join(d, name), {}, reg, policy=ScheduleGPolicy(GSUP))
    n.genesis(GEN, admission=admission, message=message, locks=list(locks) if locks is not None else None)
    return n


def tx(n, k, kind, amount, fee=0, to=None):
    nonce = n.state.nonce(k[0]) + 1
    return sign_tx(reg, Tx(k[0], to or k[0], amount, nonce, fee, SUITE, k[1], kind=kind), k[2], n.chain_id)


def block(n, txs=(), proposer=None):
    h = n.height() + 1
    prop = proposer or sorted(n.validator_set_at(h))[0]
    return Block(h, n.stored_root(), prop, n.policy.permitted_reward(h), list(txs))


def advance_to(n, h):
    while n.height() < h: n.apply_block(block(n))


def try_tx(n, t):
    """Apply `t` in the next block if the chain accepts it; return the refusal otherwise."""
    b = block(n, [t]); err = n.block_error(b)
    if err is None: n.apply_block(b)
    return err


class TestSchedule(unittest.TestCase):
    def test_values(self):
        lk = [10_000, 20, 60]
        self.assertEqual([adm.locked_at(lk, h) for h in (0, 1, 20)], [10_000] * 3, "nothing released through the cliff")
        self.assertEqual(adm.locked_at(lk, 21), 9_750)
        self.assertEqual(adm.locked_at(lk, 40), 5_000, "half way: half released")
        self.assertEqual(adm.locked_at(lk, 59), 250)
        self.assertEqual([adm.locked_at(lk, h) for h in (60, 61, 10**9)], [0, 0, 0])
        self.assertEqual(adm.locked_at(None, 5), 0)
        self.assertEqual(adm.locked_at([7, 5, 5], 5), 7); self.assertEqual(adm.locked_at([7, 5, 5], 6), 0)

    def test_properties(self):
        rnd = random.Random(59)
        for _ in range(300):
            amount = rnd.randint(1, 10**15); cliff = rnd.randint(1, 500); end = cliff + rnd.randint(0, 500)
            lk = [amount, cliff, end]; prev = amount
            for h in range(0, end + 3):
                v = adm.locked_at(lk, h)
                self.assertTrue(0 <= v <= amount); self.assertLessEqual(v, prev, "never increases"); prev = v
                if cliff < h < end:
                    exact = Fraction(amount * (end - h), end - cliff)          # exact, no float rounding
                    self.assertTrue(exact <= v < exact + 1, "rounded up, never understated")


class TestGenesis(unittest.TestCase):
    def test_validation(self):
        with tempfile.TemporaryDirectory() as d:
            for i, (lock, why) in enumerate([((F[0], 10_001, 20, 60), "exceeds the genesis stake"),
                                             ((F[0], 0, 20, 60), "positive"),
                                             ((F[0], 10, 0, 60), "cliff"),
                                             ((F[0], 10, 61, 60), "cliff"),
                                             ((USER[0], 1, 20, 60), "exceeds the genesis stake"),
                                             ((F[0], 10.5, 20, 60), "integers")]):
                with self.assertRaises(ValueError) as e: node(d, f"bad{i}.db", locks=[lock])
                self.assertIn(why, str(e.exception))
            with self.assertRaises(ValueError) as e: node(d, "dup.db", locks=[LOCK, LOCK])
            self.assertIn("two locks", str(e.exception))
            with self.assertRaises(ValueError) as e: node(d, "noadm.db", admission=None)
            self.assertIn("need on-chain admission", str(e.exception))

    def test_chain_id_commits_to_the_lock(self):
        with tempfile.TemporaryDirectory() as d:
            ids = {node(d, "a.db").chain_id, node(d, "b.db", locks=[(F[0], 10_000, 20, 61)]).chain_id,
                   node(d, "c.db", locks=[(F[0], 9_999, 20, 60)]).chain_id, node(d, "d.db", locks=()).chain_id}
            self.assertEqual(len(ids), 4, "any change to a lock is a different chain")
            n = node(d, "e.db", locks=None)
            self.assertFalse(any(k.startswith(adm.K_LOCK) for k in n.state.t.leaves()), "no lock, no lock keys")
            self.assertEqual(n.chain_id, node(d, "f.db", locks=()).chain_id)

    def test_reopen_at_height_zero(self):
        """V-059: reopening before the first block used to credit the allocations again (refused to open)."""
        with tempfile.TemporaryDirectory() as d:
            n = node(d); cid, root, sup = n.chain_id, n.stored_root(), n.state.supply(); n.close()
            for _ in range(2):
                n = node(d)
                self.assertEqual((n.height(), n.chain_id, n.stored_root(), n.state.supply()), (0, cid, root, sup))
                self.assertEqual(adm.lock_of(n.state, F[0]), [10_000, 20, 60])
                self.assertEqual(n.state.balance(F[0]), 1_000 * PEB); n.close()
            n = node(d); n.apply_block(block(n)); self.assertEqual(n.height(), 1); n.close()


class TestUnbond(unittest.TestCase):
    def test_lock_rules_through_the_schedule(self):
        with tempfile.TemporaryDirectory() as d:
            n = node(d)
            self.assertIn(F[0], n.validator_set_at(1), "locked stake validates from the first block")
            err = try_tx(n, tx(n, F, "unbond", 100))
            self.assertIn("stake is locked: 10000 must stay bonded", err)
            self.assertIn("at most 0 can be unbonded now; release starts after height 20", err)
            self.assertIsNone(try_tx(n, tx(n, F, "bond", 500)), "bonding more is allowed")
            self.assertIsNone(try_tx(n, tx(n, F, "unbond", 500)), "stake above the lock is free")
            self.assertIn("stake is locked", try_tx(n, tx(n, F, "unbond", 100)))
            advance_to(n, 19)
            self.assertIn("stake is locked", try_tx(n, tx(n, F, "unbond", 100)), "height 20: still all locked")
            advance_to(n, 39)                                 # next block is 40: 5,000 locked, 5,000 free
            self.assertIn("at most 5000 can be unbonded now", try_tx(n, tx(n, F, "unbond", 5_001)))
            advance_to(n, 40)                                 # next block is 41: ceil(10000*19/40) = 4,750 locked
            self.assertIn("at most 5250 can be unbonded now", try_tx(n, tx(n, F, "unbond", 5_251)))
            self.assertIsNone(try_tx(n, tx(n, F, "unbond", 5_250)), "exactly the released part")
            self.assertEqual(n.state.stake(F[0]), 4_750)
            # next block is 42: ceil(10000*18/40) = 4,500 locked, so another 250 has been released
            self.assertIn("at most 250 can be unbonded now", try_tx(n, tx(n, F, "unbond", 251)))
            self.assertIsNone(try_tx(n, tx(n, F, "unbond", 250)))
            self.assertEqual(n.state.stake(F[0]), 4_500)
            advance_to(n, 58)                                 # next block is 59: 250 locked
            self.assertIn("fully released at height 60", try_tx(n, tx(n, F, "unbond", 4_500)))
            advance_to(n, 59)                                 # next block is 60: everything released
            self.assertIsNone(try_tx(n, tx(n, F, "unbond", 4_500)))
            self.assertEqual(n.state.stake(F[0]), 0)
            bal = n.state.balance(F[0]); advance_to(n, n.height() + P.unbond_delay + 1)
            self.assertGreaterEqual(n.state.balance(F[0]) - bal, 4_500, "released to the balance after the delay")
            self.assertEqual(_held(n), n.state.supply(), "every pebble accounted")

    def test_rewards_are_spendable_while_locked(self):
        with tempfile.TemporaryDirectory() as d:
            n = node(d); bal0 = n.state.balance(F[0])
            for _ in range(5): n.apply_block(block(n, proposer=F[0]))
            gained = n.state.balance(F[0]) - bal0
            self.assertGreater(gained, 0, "the locked validator is paid block rewards")
            self.assertIsNone(try_tx(n, tx(n, F, "transfer", bal0 + gained - 1, to=USER[0])),
                              "the whole balance, rewards included, can be spent while the stake is locked")
            self.assertEqual(n.state.stake(F[0]), 10_000)

    def test_proposer_leaves_an_early_unbond_out(self):
        from .bft_net import ConsensusValidator
        with tempfile.TemporaryDirectory() as d:
            n = node(d)
            cv = ConsensusValidator(n, VALS[0][0], VALS[0][1], VALS[0][2], n.validator_set_at(1), "127.0.0.1", 1,
                                    [], reg, serve_sync=False)
            t = tx(n, F, "unbond", 100); cv.mempool[(t.frm, t.nonce)] = t
            ok = tx(n, USER, "transfer", 5, to=VALS[1][0]); cv.mempool[(ok.frm, ok.nonce)] = ok
            sel = cv._select_txs()
            self.assertEqual([x.frm for x in sel], [USER[0]], "the refused unbond is left out; the block executes")
            self.assertNotIn((t.frm, t.nonce), cv.mempool, "and dropped")

    def test_slashing_still_burns_locked_stake(self):
        with tempfile.TemporaryDirectory() as d:
            n = node(d); sup = n.state.supply()
            self.assertEqual(adm.burn_bonded(n.state, F[0], 1_000, P), 1_000)   # as a double-sign penalty would
            self.assertEqual(n.state.stake(F[0]), 9_000)
            self.assertEqual(n.state.supply(), sup - 1_000)
            self.assertIn("at most 0 can be unbonded now", try_tx(n, tx(n, F, "unbond", 100)))
            advance_to(n, 40)                                 # next block 41: 4,750 locked of 9,000
            self.assertIn("at most 4250 can be unbonded now", try_tx(n, tx(n, F, "unbond", 4_251)))
            self.assertIsNone(try_tx(n, tx(n, F, "unbond", 4_250)))
            self.assertEqual(_held(n), n.state.supply())

    def test_randomized_never_below_the_lock(self):
        rnd = random.Random(2026)
        with tempfile.TemporaryDirectory() as d:
            n = node(d); accepted = refused = 0
            while n.height() < 70:
                h = n.height() + 1
                r = rnd.random()
                if r < 0.45:
                    t = tx(n, F, "unbond", rnd.choice([100, 250, 1_000, 2_500, rnd.randint(100, 10_000)]))
                elif r < 0.6:
                    t = tx(n, F, "bond", rnd.choice([100, 400]))
                else:
                    t = None
                if t is None:
                    n.apply_block(block(n))
                else:
                    err = try_tx(n, t)
                    if err is None: accepted += t.kind == "unbond"
                    else:
                        refused += 1; n.apply_block(block(n))
                lock_now = adm.locked_at(adm.lock_of(n.state, F[0]), n.height())
                self.assertGreaterEqual(n.state.stake(F[0]), lock_now, f"height {n.height()}")
                self.assertEqual(_held(n), n.state.supply(), f"accounting at {n.height()}")
            self.assertGreater(accepted, 3); self.assertGreater(refused, 3)
            print(f"    randomized: {accepted} unbonds accepted, {refused} refused over 70 blocks")


class TestWalletAndNetworkFile(unittest.TestCase):
    def test_wallet(self):
        env = dict(os.environ, CAIRN_WALLET_PW="pw", PYTHONDONTWRITEBYTECODE="1")
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "f.json")
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "new", ks], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(ks) as f: fa = json.load(f)["address"]
            gen = [(fa, 10 * PEB, 10_000)] + [(v[0], 10 * PEB, 10_000) for v in VALS]
            n = Node(os.path.join(d, "w.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
            n.genesis(gen, admission=P, locks=[(fa, 8_000, 20, 60)]); n.close()
            def cli(*a):
                r = subprocess.run([sys.executable, "-m", "proto.wallet", *map(str, a)], env=env,
                                   capture_output=True, text=True, timeout=120)
                return r.returncode, r.stdout + r.stderr
            code, out = cli("stake", ks, os.path.join(d, "w.db"))
            self.assertEqual(code, 0, out)
            self.assertIn("locked stake   : 8,000 peb of a genesis lock of 8,000", out)
            self.assertIn("can unbond now: 2,000 peb", out)
            code, out = cli("unbond", ks, os.path.join(d, "w.db"), 2_001, 0, "127.0.0.1", 9, "--plain")
            self.assertEqual(code, 1); self.assertIn("the chain would refuse this unbond: stake is locked", out)

    def test_network_file(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"network": "lock-test", "genesis_message": "lock test", "admission": P.to_dict(),
                    "alloc": [[a, b, s] for a, b, s in GEN]}
            def write(net, name):
                p = os.path.join(d, name)
                with open(p, "w") as f: json.dump(net, f)
                return p
            plain = CN.load_network(write(base, "plain.json"))
            self.assertEqual(plain["locks"], [])
            locked = json.loads(json.dumps(base)); locked["alloc"][0].append({"amount": 10_000, "cliff": 20, "end": 60})
            ln = CN.load_network(write(locked, "locked.json"))
            self.assertEqual(ln["locks"], [LOCK])
            self.assertNotEqual(CN.chain_id_of(ln), CN.chain_id_of(plain))
            for bad in ({"amount": 1, "cliff": 2}, {"amount": 1.5, "cliff": 2, "end": 3}, [1, 2, 3],
                        {"amount": True, "cliff": 2, "end": 3}):
                b = json.loads(json.dumps(base)); b["alloc"][0].append(bad)
                with self.assertRaises(CN.NodeError): CN.load_network(write(b, "bad.json"))
            over = json.loads(json.dumps(base)); over["alloc"][0].append({"amount": 10_001, "cliff": 20, "end": 60})
            with self.assertRaises(CN.NodeError) as e: CN.chain_id_of(CN.load_network(write(over, "over.json")))
            self.assertIn("exceeds the genesis stake", str(e.exception))


class TestLive(unittest.TestCase):
    """Four TLS validators; the founder's stake is locked. A signed early unbond is delivered straight to
    a node (skipping the wallet's own check, as an attacker would): it is never included. The locked
    validator keeps validating and is paid; ordinary transactions keep flowing."""
    def test_live(self):
        import asyncio
        from . import transport as T
        from . import wallet
        from .bft_net import ConsensusValidator
        from .test_wallet_tls import free_ports
        LP = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60, evidence_max_age=30,
                             commit_every=2, commit_lag=2, live_window=10, min_signed_bps=3000)
        vals = [F] + VALS
        gen = [(k[0], 1_000 * PEB, 10_000) for k in vals] + [(USER[0], 1_000 * PEB, 0)]
        NET = "cairn-lock-test"; out = {}
        with tempfile.TemporaryDirectory() as d:
            ports = free_ports(4)

            async def go():
                cvs = []
                for i, k in enumerate(vals):
                    n = Node(os.path.join(d, f"n{i}.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                    n.genesis(gen, admission=LP, locks=[(F[0], 10_000, 1_000, 4_000)])
                    cert, key, _ = T.generate_self_signed(f"v{i}")
                    tls = {"mode": "open", "cert": cert, "key": key, "network": NET, "allow_local_addrs": True}
                    cvs.append(ConsensusValidator(n, *k, n.validator_set_at(1), "127.0.0.1", ports[i],
                                                  [("127.0.0.1", ports[j]) for j in range(i)], reg, tls=tls,
                                                  bind_src=True, block_interval=0.2))
                fn, v1 = cvs[0].node, cvs[1]

                async def attacker():
                    try:
                        while v1.node.height() < 3: await asyncio.sleep(0.2)
                        out["bal0"] = fn.state.balance(F[0])
                        nonce = v1.node.state.nonce(F[0]) + 1
                        bad = sign_tx(reg, Tx(F[0], F[0], 5_000, nonce, 0, SUITE, F[1], kind="unbond"), F[2], v1.node.chain_id)
                        out["sent"] = await wallet.submit_open(bad, "127.0.0.1", ports[1], NET, VALS[0][0])
                        ok = sign_tx(reg, Tx(USER[0], VALS[2][0], 777, v1.node.state.nonce(USER[0]) + 1, 0, SUITE, USER[1]),
                                     USER[2], v1.node.chain_id)
                        await wallet.submit_open(ok, "127.0.0.1", ports[2], NET, VALS[1][0])
                        h = v1.node.height()
                        while v1.node.finalized_height() < h + 15: await asyncio.sleep(0.2)
                        out.update(stake=v1.node.state.stake(F[0]), unb=adm.unbonding_of(v1.node.state, F[0]),
                                   nonce=v1.node.state.nonce(F[0]), user_nonce=v1.node.state.nonce(USER[0]),
                                   in_set=F[0] in v1.node.validator_set_at(v1.node.height() + 1),
                                   bal1=fn.state.balance(F[0]), props=cvs[0].stats.get("proposals", 0),
                                   skipped=sum(cv.stats.get("tx_skipped_invalid", 0) for cv in cvs),
                                   roots={cv.node.stored_root() for cv in cvs if cv.node.height() == v1.node.height()})
                    except Exception as e:
                        out["err"] = repr(e)
                    finally:
                        for cv in cvs: cv._stop_evt.set()
                await asyncio.gather(attacker(), *(cv.serve(120) for cv in cvs))

            asyncio.run(go())
            print("    ", {k: v for k, v in out.items() if k not in ("sent", "roots")})
            self.assertNotIn("err", out, out.get("err"))
            self.assertEqual(out["stake"], 10_000, "the locked stake did not move")
            self.assertEqual((out["unb"], out["nonce"]), ([], 0), "the early unbond was never included")
            self.assertGreaterEqual(out["skipped"], 1, "a proposer tried it and left it out")
            self.assertEqual(out["user_nonce"], 1, "ordinary transactions still go through")
            self.assertTrue(out["in_set"]); self.assertGreater(out["props"], 0, "the locked validator proposes")
            self.assertGreater(out["bal1"], out["bal0"], "and is paid")


if __name__ == "__main__":
    unittest.main(verbosity=2)
