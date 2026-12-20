"""
proto.test_one_suite: V-099, one signature scheme on the chain (ML-DSA-44).
Run: python -m proto.test_one_suite

ML-DSA-65 and SLH-DSA-SHA2-128s stay in the library (proto.crypto_core) but are inactive in consensus,
as Bitcoin had exactly one signature scheme until a coordinated upgrade added another (BIP 340/341).

- the library still signs and verifies with all three schemes; only ML-DSA-44 is a consensus scheme;
- a correctly signed transaction of another scheme, from a funded account, is refused: by verify_tx,
  in a block (block_error), by the pool before any signature work, and on the wire (a tx or a block
  carrying one); the ML-DSA-44 control transaction is accepted;
- a transfer TO an address of another scheme is refused in a block and by the pool (nobody could
  spend those coins); a bond from such an account is refused;
- votes, proposals and evidence: a vote or proposal signature of another scheme does not verify, even
  when the signer id is that key's own address;
- proto.scheme_check lists the accounts holding coins under another scheme (and none otherwise);
- network files: an allocation or a seed id of another scheme is refused;
- wallets: they create ML-DSA-44 keys only, refuse to send to another scheme's address, and refuse to
  open (or use as a node key) a keystore of another scheme.
"""
import asyncio, json, os, subprocess, sys, tempfile, unittest
from . import crypto_core as C
from . import cairn_node as CN
from . import evidence as E
from . import wallet, wallet_core as WC
from .admission import AdmissionParams
from .consensus_min import Block, Tx, sign_tx, verify_tx
from .mempool import Mempool
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import tx_to_dict, tx_from_dict, block_to_dict, block_from_dict

reg = C.SuiteRegistry()
ML44, ML65, SLH = 0x0001, 0x0002, 0x0010
P = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=8, evidence_max_age=2,
                    commit_every=10**6)


def _key(suite):
    pk, sk = reg.get(suite).keygen()
    return C.address(suite, pk), pk, sk


VALS = [_key(ML44) for _ in range(3)]
U44, U65, USLH = _key(ML44), _key(ML65), _key(SLH)
# genesis funds the other schemes' accounts too (Node.genesis takes any id): the refusals below are
# then about the scheme, not about a missing balance
GEN = [(k[0], 1000 * PEB, 10_000) for k in VALS] + [(k[0], 1000 * PEB, 0) for k in (U44, U65, USLH)]


def _node(d):
    n = Node(os.path.join(d, "c.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))
    n.genesis(GEN, admission=P)
    return n


def _tx(n, k, to, amount=5, kind="transfer", fee=0):
    t = Tx(k[0], to, amount, n.state.nonce(k[0]) + 1, fee, C.parse_address(k[0])[0], k[1], kind=kind)
    return sign_tx(reg, t, k[2], n.chain_id)


def _block(n, txs):
    h = n.height() + 1
    return Block(h, n.stored_root(), sorted(n.validator_set_at(h))[0], n.policy.permitted_reward(h), txs,
                 time=n.next_block_time())


class _State:
    def nonce(self, a): return 0
    def balance(self, a): return 10**12


class TestRule(unittest.TestCase):
    def test_constants_and_library(self):
        self.assertEqual(C.CONSENSUS_SUITES, frozenset({ML44}))
        self.assertEqual(E.SUITE, ML44); self.assertEqual(wallet.SUITE, ML44); self.assertEqual(WC.SUITE, ML44)
        self.assertTrue(C.is_consensus_suite(ML44))
        for s in (ML65, SLH, 0, 3, 0xFFFF, True, "1", None):
            self.assertFalse(C.is_consensus_suite(s), s)
        for s in (ML44, ML65, SLH):          # the library itself is unchanged (research, tests, upgrades)
            pk, sk = reg.get(s).keygen()
            self.assertTrue(reg.verify(s, "tx", pk, b"m", reg.sign(s, "tx", sk, b"m")), hex(s))

    def test_other_schemes_refused_everywhere(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); to = _key(ML44)[0]
            for k in (U65, USLH):
                t = _tx(n, k, to)
                self.assertTrue(reg.verify(t.suite_id, "tx", t.pubkey, t.signing_bytes(n.chain_id), t.sig),
                                "the signature itself is good")
                self.assertFalse(verify_tx(reg, t, n.chain_id))
                err = n.block_error(_block(n, [t]))
                self.assertIsNotNone(err); self.assertIn("not accepted", err)
                self.assertEqual(Mempool().precheck(t, _State(), 1), "suite_not_accepted")
                with self.assertRaises(ValueError): tx_from_dict(tx_to_dict(t))
                bd = block_to_dict(_block(n, [t]))
                with self.assertRaises(ValueError): block_from_dict(bd)
                b = _tx(n, k, k[0], amount=100, kind="bond")            # nor can it become a validator
                self.assertIsNotNone(n.block_error(_block(n, [b])))
                self.assertEqual(n.state.balance(k[0]), 1000 * PEB, "the coins stay where they are")
            ok = _tx(n, U44, to)                                         # control: ML-DSA-44 is accepted
            self.assertTrue(verify_tx(reg, ok, n.chain_id))
            self.assertIsNone(Mempool().precheck(ok, _State(), 1))
            self.assertEqual(tx_from_dict(tx_to_dict(ok)).sig, ok.sig)
            blk = _block(n, [ok]); self.assertIsNone(n.block_error(blk)); n.apply_block(blk)
            self.assertEqual(n.state.balance(to), 5)

    def test_no_transfer_to_another_scheme(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d)
            for s in (ML65, SLH):
                dest = _key(s)[0]
                t = _tx(n, U44, dest)
                self.assertTrue(verify_tx(reg, t, n.chain_id), "the sender's signature is fine")
                err = n.block_error(_block(n, [t]))
                self.assertIsNotNone(err); self.assertIn("signature scheme", err)
                self.assertEqual(Mempool().precheck(t, _State(), 1), "suite_not_accepted")
                self.assertEqual(n.state.balance(dest), 0)

    def test_wire_refusal_in_the_validator(self):
        from .test_mempool import _cv, _msg, _relayed
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d)
                cv, peer = _cv(n)
                for k in (U65, USLH):
                    await cv._on_msg(*_msg(_tx(n, k, U44[0])))
                self.assertEqual(len(cv.mempool), 0); self.assertEqual(_relayed(peer), 0)
                self.assertEqual(cv.stats.get("tx_malformed"), 2)
                self.assertIsNone(cv.stats.get("tx_bad_sig"), "refused before any signature work")
        asyncio.run(go())


class TestVotes(unittest.TestCase):
    def test_vote_and_proposal_of_another_scheme(self):
        chain = "c" * 64
        for s in (ML65, SLH):
            k = _key(s)
            vb = E.vote_bytes(5, 0, E.PRECOMMIT, "ab" * 32, chain)
            sig = reg.sign(s, "vote", k[2], vb)
            self.assertTrue(reg.verify(s, "vote", k[1], vb, sig), "a good signature of its own scheme")
            for signer in (k[0], C.address(ML44, k[1])):
                self.assertFalse(E.verify_sig(reg, signer, k[1].hex(), vb, sig.hex()))
            m = {"h": 5, "r": 0, "s": E.PRECOMMIT, "b": "ab" * 32, "v": k[0], "pk": k[1].hex(), "sig": sig.hex()}
            with self.assertRaises(E.EvidenceError): E.check_vote(reg, m, chain)
            pb = E.proposal_bytes(5, 0, "ab" * 32, -1, chain, None)
            self.assertFalse(E.verify_sig(reg, k[0], k[1].hex(), pb, reg.sign(s, "vote", k[2], pb).hex()))
        k = _key(ML44)                                                    # control
        vb = E.vote_bytes(5, 0, E.PRECOMMIT, "ab" * 32, chain)
        m = {"h": 5, "r": 0, "s": E.PRECOMMIT, "b": "ab" * 32, "v": k[0], "pk": k[1].hex(),
             "sig": reg.sign(ML44, "vote", k[2], vb).hex()}
        E.check_vote(reg, m, chain)


class TestSchemeCheck(unittest.TestCase):
    def test_lists_stranded_accounts(self):
        from . import scheme_check as SC
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); n.close()
            bad = SC.stranded(os.path.join(d, "c.db"))
            self.assertEqual(sorted((a, s) for a, s, _b, _st in bad), sorted([(U65[0], ML65), (USLH[0], SLH)]))
            self.assertTrue(all(b == 1000 * PEB for _a, _s, b, _st in bad))
            self.assertEqual(SC.main([os.path.join(d, "c.db")]), 1)
        with tempfile.TemporaryDirectory() as d:
            gen = [(k[0], 1000 * PEB, 10_000) for k in VALS]
            n = Node(os.path.join(d, "chain.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
            n.genesis(gen, admission=P); n.close()
            self.assertEqual(SC.stranded(os.path.join(d, "chain.db")), [])
            self.assertEqual(SC.main([d]), 0)                            # a node folder works too


class TestFiles(unittest.TestCase):
    def _net(self, d, net):
        net.update(network="suite-test", genesis_message="one suite test 1", genesis_time=1_767_225_600, admission={"epoch": 20, "delay": 2, "unbond_delay": 200, "min_bond": 100})
        p = os.path.join(d, "n.json")
        with open(p, "w") as f: json.dump(net, f)
        return p

    def test_network_files(self):
        with tempfile.TemporaryDirectory() as d:
            for s in (ML65, SLH):
                other = _key(s)[0]
                for net, why in [({"alloc": [[U44[0], 0, 1000], [other, 5, 0]]}, "alloc address"),
                                 ({"alloc": [[U44[0], 0, 1000]],
                                   "seeds": [{"host": "203.0.113.5", "port": 7200, "id": other}]}, "seed id")]:
                    with self.assertRaises(CN.NodeError) as e: CN.load_network(self._net(d, net))
                    self.assertIn(why, str(e.exception)); self.assertIn("not accepted", str(e.exception))
            CN.load_network(self._net(d, {"alloc": [[U44[0], 0, 1000]]}))     # control

    def _other_keystore(self, path, s):
        k = _key(s)
        with open(path, "w") as f:
            json.dump({"network": "x", "suite": s, "pubkey": k[1].hex(), "address": k[0], "label": "TESTNET",
                       "kdf": wallet.KDF_NEW, "enc_sk": {"salt": "00" * 16, "nonce": "00" * 12, "ct": "00" * 32}}, f)
        return k

    def test_wallets(self):
        from .test_cairn_node import ENV, ROOT, PW
        for s in (ML65, SLH):
            with self.assertRaises(WC.WalletError) as e: WC.check_address(_key(s)[0])
            self.assertIn("does not accept", str(e.exception))
        self.assertEqual(WC.check_address(U44[0]), U44[0])
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "new.json")                         # what `wallet new` writes
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "new", ks], env=ENV, cwd=ROOT,
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(ks) as f: k = json.load(f)
            self.assertEqual(k["suite"], ML44); self.assertEqual(C.parse_address(k["address"])[0], ML44)
            g = WC.create_keystore(os.path.join(d, "app.json"), PW, PW)  # what the desktop wallet writes
            self.assertEqual(g["suite"], ML44); self.assertEqual(C.parse_address(g["address"])[0], ML44)
            other = os.path.join(d, "other.json"); self._other_keystore(other, SLH)
            with self.assertRaises(WC.WalletError) as e: WC.load_keystore(other)
            self.assertIn("does not accept", str(e.exception))
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "address", other], env=ENV, cwd=ROOT,
                               capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0); self.assertIn("does not accept", r.stdout + r.stderr)
            # the node program refuses it as a validator key
            net = {"alloc": [[U44[0], 0, 1000]]}; np_ = self._net(d, net)
            net["chain_id"] = CN.chain_id_of(CN.load_network(np_)); np_ = self._net(d, net)   # V-089
            with self.assertRaises(CN.NodeError) as e: CN.cmd_init(os.path.join(d, "n1"), np_, key=other)
            self.assertIn("not accepted", str(e.exception))
            self.assertFalse(os.path.exists(os.path.join(d, "n1")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
