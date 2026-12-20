"""
proto.test_consensus_keys — V-094: a validator's node signs with a separate CONSENSUS key that the
account registers on-chain (SETKEY tx), so the funds key never has to be on the server.

Covers: setkey rules; activation at the next validator-set change and rotation; votes, commit records,
certificates and evidence checked against the key in force at their height; evidence made with the
consensus key slashes the account; signatures cannot be relabelled to another validator; the state
root and chain id cover the keys; sync, restart and snapshot keep the key history; a live network in
which validators hold only consensus keys, and node processes set up that way (ports 9400-9413).
Run: python -m proto.test_consensus_keys
"""
import asyncio, json, os, tempfile, unittest
from dataclasses import replace
from . import admission as adm
from . import evidence as evd
from .admission import AdmissionParams
from .bft_net import ConsensusValidator
from .consensus_min import Block, Tx, sign_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, vote_bytes, block_id, make_evidence, strict_vote, PRECOMMIT
from .finality import incremental_sync, verify_finality_cert
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import tx_to_dict

reg = SuiteRegistry()
W = 1_000_000
P = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20,
                    evidence_max_age=8, double_sign_bps=500, commit_every=2, commit_lag=2,
                    live_window=5, min_signed_bps=4000, jail_blocks=12)


def _keys(n, suite=SUITE):
    ks = [reg.get(suite).keygen() for _ in range(n)]
    return sorted((address(suite, pk), pk, sk) for pk, sk in ks)

K = _keys(4); BY = {k[0]: k for k in K}            # account (funds) keys of the validators
C = _keys(6); CK = {c[0]: c for c in C}            # consensus keys
OUT = _keys(1)[0]                                  # an account with no stake
GEN = [(k[0], 1000 * PEB, W) for k in K] + [(OUT[0], 1000 * PEB, 0)]
SUP = sum(b + s for _, b, s in GEN)


def _node(d, name="a.db", keys=None, p=P, gen=GEN):
    n = Node(os.path.join(d, name), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
    n.genesis(gen, admission=p, keys=keys); return n

def _vote(sk_key, v, h, r, s, b, chain, keyed):
    """A vote for validator v signed by sk_key = (addr, pk, sk); keyed: the preimage names v (V-094)."""
    return {"t": "vote", "h": h, "r": r, "s": s, "b": b, "v": v, "pk": sk_key[1].hex(),
            "sig": reg.sign(SUITE, "vote", sk_key[2], vote_bytes(h, r, s, b, chain, v if keyed else None)).hex()}

def _signing_key(n, v, h):
    """The key the chain expects for validator v at height h, and whether it is a consensus key."""
    ck = n.consensus_keys_at(h).get(v)
    return (CK[ck], True) if ck else (BY[v], False)

def _proper_vote(n, v, h, r, s, b):
    k, keyed = _signing_key(n, v, h)
    return _vote(k, v, h, r, s, b, n.chain_id, keyed)

def _tx(k, kind, to, nonce, amount=0, chain="auto", n=None):
    return sign_tx(reg, Tx(k[0], to, amount, nonce, 0, SUITE, k[1], kind=kind), k[2],
                   n.chain_id if chain == "auto" else chain)


class Chain:
    """Drives a Node with commit records signed by whichever key is in force for each validator."""
    def __init__(self, n): self.n = n; self.ids = {}; self.items = []
    def commit(self, h, sign=None):
        t = adm.commit_target(h, self.n.admission)
        if not t: return []
        vs = self.n.validator_set_at(t)
        mk = sign or (lambda v: _proper_vote(self.n, v, t, 0, PRECOMMIT, self.ids[t]))
        return [strict_vote(mk(a)) for a in sorted(vs)]
    def block(self, txs=(), ev=(), commit=None):
        h = self.n.height() + 1
        prop = sorted(self.n.validator_set_at(h))[0]
        return Block(h, self.n.stored_root(), prop, self.n.policy.permitted_reward(h), list(txs),
                     commit=self.commit(h) if commit is None else commit, evidence=list(ev),
                     time=self.n.next_block_time())
    def cert(self, b):
        bid = block_id(b)
        return [strict_vote(_proper_vote(self.n, a, b.height, 0, PRECOMMIT, bid))
                for a in sorted(self.n.validator_set_at(b.height))]
    def step(self, txs=(), ev=()):
        b = self.block(txs, ev); self.ids[b.height] = block_id(b)
        self.items.append((replace(b), self.cert(b))); self.n.apply_block(b); return b   # apply sets new_root
    def to(self, h):
        while self.n.height() < h: self.step()


class TestSetkeyRules(unittest.TestCase):
    def test_validation(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); c.to(2); k = K[0]
            other_suite = _keys(1, 0x0002)[0][0]
            cases = {
                "wrong suite": (_tx(k, "setkey", other_suite, 1, n=n), "suite"),
                "malformed": (_tx(k, "setkey", "crn1notakey", 1, n=n), "address"),
                "capital letters": (_tx(k, "setkey", C[0][0].upper(), 1, n=n), "address"),
                "carries an amount": (_tx(k, "setkey", C[0][0], 1, amount=5, n=n), "no amount"),
                "account key again, none registered": (_tx(k, "setkey", k[0], 1, n=n), "already registered"),
                "bad nonce": (_tx(k, "setkey", C[0][0], 2, n=n), "nonce"),
            }
            for name, (tx, why) in cases.items():
                with self.subTest(name):
                    err = n.block_error(c.block([tx])); self.assertIsNotNone(err); self.assertIn(why, err)
            c.step([_tx(k, "setkey", C[0][0], 1, n=n)])
            self.assertEqual(adm.registered_key(n.state, k[0]), C[0][0])
            self.assertIn("already registered", n.block_error(c.block([_tx(k, "setkey", C[0][0], 2, n=n)])))
            # an account with no stake may register (before bonding is the recommended order)
            c.step([_tx(OUT, "setkey", C[1][0], 1, n=n)])
            self.assertEqual(adm.registered_key(n.state, OUT[0]), C[1][0])
            # the funds key signs setkey: one signed by the consensus key for the account is refused
            forged = sign_tx(reg, Tx(k[0], C[2][0], 0, 2, 0, SUITE, C[0][1], kind="setkey"), C[0][2], n.chain_id)
            self.assertIsNotNone(n.block_error(c.block([forged])))
            # wire form: setkey travels like any other tx kind
            self.assertEqual(tx_to_dict(_tx(k, "setkey", C[2][0], 2, n=n))["kind"], "setkey")

    def test_not_on_a_chain_without_admission(self):
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "x"), {k[0]: W for k in K}, reg, policy=ScheduleGPolicy(SUP)); n.genesis(GEN)
            b = Block(1, n.stored_root(), sorted(n.validators)[0], n.policy.permitted_reward(1),
                      [_tx(K[0], "setkey", C[0][0], 1, chain=None)])
            self.assertIn("not enabled", n.block_error(b))
            with self.assertRaises(ValueError):
                Node(os.path.join(d, "y"), {}, reg).genesis(GEN, keys={K[0][0]: C[0][0]})


class TestActivation(unittest.TestCase):
    def test_takes_effect_at_the_next_set_change_and_rotates(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); a = K[0][0]
            c.to(2); c.step([_tx(K[0], "setkey", C[0][0], 1, n=n)])       # h=3, boundary 10, effective 12
            c.to(9)
            self.assertEqual(adm.keys_at(n.state, 12), {}, "not before the boundary")
            c.step()                                                        # h=10: the boundary
            self.assertEqual(n.consensus_keys_at(11), {}); self.assertEqual(n.consensus_keys_at(12), {a: C[0][0]})
            self.assertEqual(adm.keys_at(n.state, 12), {a: C[0][0]})
            c.to(13)                                                        # h=12, 13 carry records of 10, 11
            # the commit record for target 12 (in block 14) must carry the consensus key's vote
            bid12 = c.ids[12]
            acct_vote = lambda v: _vote(BY[v], v, 12, 0, PRECOMMIT, bid12, n.chain_id, False)
            self.assertIn("signature", n.block_error(c.block(commit=c.commit(14, sign=acct_vote))))
            unkeyed = lambda v: (_vote(CK[C[0][0]], v, 12, 0, PRECOMMIT, bid12, n.chain_id, False) if v == a
                                 else _proper_vote(n, v, 12, 0, PRECOMMIT, bid12))
            self.assertIn("signature", n.block_error(c.block(commit=c.commit(14, sign=unkeyed))),
                          "a consensus-key vote must also sign the validator's address")
            c.step()                                                        # h=14, proper record
            # a target before activation still needs the account key (block 12 records target 10)
            self.assertEqual(n.consensus_keys_at(10), {})
            # rotate: C[3] registered at 15, in force from 22; C[0] stays valid for heights before
            c.step([_tx(K[0], "setkey", C[3][0], 2, n=n)])
            c.to(20)
            self.assertEqual(n.consensus_keys_at(21), {a: C[0][0]})
            self.assertEqual(n.consensus_keys_at(22), {a: C[3][0]})
            c.to(23)
            # back to the account key: registered at 24, in force from 32
            c.step([_tx(K[0], "setkey", a, 3, n=n)])
            c.to(31)
            self.assertEqual(n.consensus_keys_at(31), {a: C[3][0]}); self.assertEqual(n.consensus_keys_at(32), {})
            c.to(35)
            self.assertTrue(n.recover_and_verify())
            for k in K: self.assertEqual(adm.jail_info(n.state, k[0]), (0, 0), "every record counted")
            # restart: the key history is durable
            sched = n._meta("vkey_transitions"); n.close()
            n2 = _node(d)
            self.assertEqual(n2._meta("vkey_transitions"), sched)
            self.assertEqual(n2.consensus_keys_at(25), {a: C[3][0]}); n2.close()

    def test_non_member_key_enters_with_the_validator(self):
        """A key registered before bonding is in force from the height the account joins the set."""
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); o = OUT[0]
            c.step([_tx(OUT, "setkey", C[1][0], 1, n=n)]); c.to(8)
            self.assertEqual(n.consensus_keys_at(12), {}, "not a member: nothing to put in force")
            c.step([_tx(OUT, "bond", o, 2, amount=W // 10, n=n)]); c.to(10)
            self.assertIn(o, n.validator_set_at(12)); self.assertEqual(n.consensus_keys_at(12), {o: C[1][0]})
            c.to(16)
            self.assertEqual(adm.jail_info(n.state, o), (0, 0))

    def test_jailing_removal_is_a_set_change(self):
        """A set change at a jailing also applies pending keys (the rule is: the next set change)."""
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); a = K[0][0]
            c.to(10); c.step([_tx(K[0], "setkey", C[0][0], 1, n=n)])       # h=11, next boundary 20
            bad = K[3]
            c.step(ev=[make_evidence(_vote(bad, bad[0], 11, 0, PRECOMMIT, "aa", n.chain_id, False),
                                     _vote(bad, bad[0], 11, 0, PRECOMMIT, "bb", n.chain_id, False))])   # h=12
            self.assertNotIn(bad[0], n.validator_set_at(14))
            self.assertEqual(n.consensus_keys_at(14), {a: C[0][0]}); self.assertEqual(n.consensus_keys_at(13), {})


class TestEvidenceRelabel(unittest.TestCase):
    def test_consensus_key_evidence_slashes_the_account(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, keys={K[0][0]: C[0][0]}); c = Chain(n); a = K[0][0]; ck = CK[C[0][0]]
            self.assertEqual(n.consensus_keys_at(1), {a: C[0][0]})
            c.to(5); ch = n.chain_id
            by_acct = make_evidence(_vote(K[0], a, 4, 0, PRECOMMIT, "aa", ch, False),
                                    _vote(K[0], a, 4, 0, PRECOMMIT, "bb", ch, False))
            self.assertIn("signature", n.block_error(c.block(ev=[by_acct])), "the account key no longer counts")
            unkeyed = make_evidence(_vote(ck, a, 4, 0, PRECOMMIT, "aa", ch, False),
                                    _vote(ck, a, 4, 0, PRECOMMIT, "bb", ch, False))
            self.assertIn("signature", n.block_error(c.block(ev=[unkeyed])))
            good = make_evidence(_vote(ck, a, 4, 0, PRECOMMIT, "aa", ch, True),
                                 _vote(ck, a, 4, 0, PRECOMMIT, "bb", ch, True))
            c.step(ev=[good])
            self.assertEqual(n.state.stake(a), W - W * 5 // 100, "the account's stake is burned")
            self.assertEqual(adm.jail_info(n.state, a)[1], 1)
            self.assertNotIn(a, n.validator_set_at(n.height() + P.delay))

    def test_old_key_still_proves_old_heights(self):
        """After a rotation, evidence of a height before it is checked against the key of that height."""
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); a = K[1][0]
            c.step([_tx(K[1], "setkey", C[2][0], 1, n=n)]); c.to(13)          # in force from 12
            ch = n.chain_id; ck = CK[C[2][0]]
            pair = lambda k, h, keyed: make_evidence(_vote(k, a, h, 0, PRECOMMIT, "aa", ch, keyed),
                                                     _vote(k, a, h, 0, PRECOMMIT, "bb", ch, keyed))
            self.assertIsNotNone(n.block_error(c.block(ev=[pair(ck, 11, True)])), "new key, old height")
            self.assertIsNotNone(n.block_error(c.block(ev=[pair(K[1], 12, False)])), "old key, new height")
            self.assertIsNone(n.block_error(c.block(ev=[pair(ck, 12, True)])))
            self.assertIsNone(n.block_error(c.block(ev=[pair(K[1], 11, False)])), "old key, old height")

    def test_no_relabelling_and_shared_keys(self):
        """Two accounts register ONE consensus key (by mistake, or one copies the other's): a vote signed
        for one of them never counts for the other, and cannot frame it for double-signing."""
        with tempfile.TemporaryDirectory() as d:
            a, b = K[0][0], K[1][0]
            n = _node(d, keys={a: C[0][0], b: C[0][0]}); c = Chain(n); c.to(3)
            ck = CK[C[0][0]]; ch = n.chain_id; keys = n.consensus_keys_at(3)
            va = strict_vote(_vote(ck, a, 3, 0, PRECOMMIT, "aa", ch, True))
            evd.check_vote(reg, va, ch, keys)
            with self.assertRaises(evd.EvidenceError):
                evd.check_vote(reg, dict(va, v=b), ch, keys)                 # relabelled
            vb = strict_vote(_vote(ck, b, 3, 0, PRECOMMIT, "bb", ch, True))
            mixed = make_evidence(va, dict(vb, v=a))
            self.assertIsNotNone(n.block_error(c.block(ev=[mixed])), "no evidence from two accounts' votes")


class TestSyncAndCertificates(unittest.TestCase):
    def test_sync_snapshot_and_chain_id(self):
        with tempfile.TemporaryDirectory() as d:
            gk = {K[2][0]: C[4][0]}
            n = _node(d, keys=gk); c = Chain(n)
            c.step([_tx(K[0], "setkey", C[0][0], 1, n=n)]); c.to(25)
            self.assertEqual(n.consensus_keys_at(12), {K[0][0]: C[0][0], K[2][0]: C[4][0]})
            # a certificate signed with the account key is refused once the consensus key is in force
            b, cert = c.items[13]
            self.assertEqual(b.height, 14)
            self.assertTrue(verify_finality_cert(14, block_id(b), cert, n.validator_set_at(14), reg, n.chain_id,
                                                 n.consensus_keys_at(14)))
            self.assertFalse(verify_finality_cert(14, block_id(b), cert, n.validator_set_at(14), reg, n.chain_id),
                             "without the keys the consensus-key votes do not count")
            # a fresh node syncs every block, checking each certificate against the keys at its height
            m = _node(d, "b.db", keys=gk)
            self.assertEqual(incremental_sync(m, c.items, m.validator_set_at, reg), len(c.items))
            self.assertEqual(m.stored_root(), n.stored_root())
            self.assertEqual(m._meta("vkey_transitions"), n._meta("vkey_transitions"))
            # snapshot: the keys come from the state (whose root the trusted checkpoint covers)
            s = Node.from_snapshot(os.path.join(d, "s.db"), {}, n.snapshot(), n.height(), n.stored_root(), reg)
            self.assertTrue(s.recover_and_verify())
            self.assertEqual(s.consensus_keys_at(n.height() + 1), n.consensus_keys_at(n.height() + 1))
            # the chain id commits to genesis keys; the state root to registered ones
            self.assertNotEqual(_node(d, "c.db").chain_id, n.chain_id)
            self.assertNotEqual(_node(d, "e.db", keys={K[2][0]: C[5][0]}).chain_id, n.chain_id)
            x, y = _node(d, "x.db"), _node(d, "y.db"); cx, cy = Chain(x), Chain(y)
            cx.step([_tx(K[0], "setkey", C[0][0], 1, n=x)]); cy.step([_tx(K[0], "setkey", C[1][0], 1, n=y)])
            self.assertNotEqual(x.stored_root(), y.stored_root(), "the state root covers the registered key")

    def test_genesis_key_validation(self):
        with tempfile.TemporaryDirectory() as d:
            for name, keys in {"capital letters": {K[0][0]: C[0][0].upper()},
                               "wrong suite": {K[0][0]: _keys(1, 0x0002)[0][0]},
                               "not an address": {K[0][0]: "crn1xyz"}}.items():
                with self.subTest(name), self.assertRaises(ValueError):
                    _node(d, name, keys=keys)


class TestNodeSide(unittest.TestCase):
    def test_validator_signs_only_with_the_key_in_force(self):
        async def go(d):
            n = _node(d); c = Chain(n); a = K[0][0]; ck = CK[C[0][0]]
            cv = ConsensusValidator(n, a, ck[1], ck[2], n.validator_set_at(1), "127.0.0.1", 9409, [], reg)
            self.assertEqual(cv.ident, C[0][0]); self.assertEqual(cv.me, a)
            self.assertFalse(cv._can_sign(1), "not registered: the node holding only its key stays silent")
            c.step([_tx(K[0], "setkey", C[0][0], 1, n=n)]); c.to(10)
            self.assertFalse(cv._can_sign(11)); self.assertTrue(cv._can_sign(12))
            c.to(11); cv._start_height()                                    # engine at 12
            self.assertTrue(cv._val_ident(C[0][0]), "its consensus key gets a validator's peer slot")
            self.assertTrue(cv._can_sign(12))
            vm = cv._vote_msg(12, 0, PRECOMMIT, "ab" * 32)
            self.assertTrue(cv._verify_vote(vm))
            evd.check_vote(reg, strict_vote(vm), n.chain_id, n.consensus_keys_at(12))
            old = _vote(K[0], a, 12, 0, PRECOMMIT, "ab" * 32, n.chain_id, False)
            self.assertFalse(cv._verify_vote(old), "the account key's vote is refused after activation")
            self.assertTrue(cv._verify_vote(_vote(K[0], a, 11, 0, PRECOMMIT, "ab" * 32, n.chain_id, False)))
            # a node still holding the account key stops signing at activation
            n2 = _node(d, "b.db"); c2 = Chain(n2)
            old_cv = ConsensusValidator(n2, a, K[0][1], K[0][2], n2.validator_set_at(1), "127.0.0.1", 9408, [], reg)
            c2.step([_tx(K[0], "setkey", C[0][0], 1, n=n2)]); c2.to(11)
            self.assertTrue(old_cv._can_sign(11)); self.assertFalse(old_cv._can_sign(12))
        with tempfile.TemporaryDirectory() as d:
            asyncio.run(go(d))


class TestLive(unittest.TestCase):
    """Real network stack. Two validators run with only their genesis consensus keys, one with its
    account key, and one switches: its account-key node runs until its newly registered consensus key
    takes effect, and a second node holding only that key takes over. Nobody is jailed or slashed,
    and the chain does not stop. Ports 9400-9404."""
    PL = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60,
                         evidence_max_age=30, commit_every=2, commit_lag=2, live_window=10,
                         min_signed_bps=3000, jail_blocks=1000)

    def test_validators_with_consensus_keys_only(self):
        ports = [9400 + i for i in range(5)]; gen = [(k[0], 1000 * PEB, W) for k in K]
        gk = {K[0][0]: C[0][0], K[1][0]: C[1][0]}
        run = [(K[0][0], CK[C[0][0]]), (K[1][0], CK[C[1][0]]), (K[2][0], K[2]), (K[3][0], K[3]),
               (K[3][0], CK[C[3][0]])]                                    # the last two: one account
        async def go(d):
            cvs = []
            for i, (acct, key) in enumerate(run):
                n = Node(os.path.join(d, f"{i}"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                n.genesis(gen, admission=self.PL, keys=gk)
                cvs.append(ConsensusValidator(n, acct, key[1], key[2], n.validator_set_at(1), "127.0.0.1", ports[i],
                                              [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=0.1))
            async def register():
                await asyncio.sleep(1.0)
                tx = _tx(K[3], "setkey", C[3][0], 1, n=cvs[0].node)
                m = {"t": "tx", "d": tx_to_dict(tx)}
                await cvs[2]._on_msg(json.dumps(m).encode(), m)
            await asyncio.gather(register(), *(cv.serve(30.0) for cv in cvs))
            return cvs
        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d)); n = cvs[0].node; st = n.state
            hs = [cv.node.height() for cv in cvs]; tip = min(hs)
            print(f"    heights {hs}, keys {n._meta('vkey_transitions')}, "
                  f"liveness {adm.liveness(st)}, stats acct-node {cvs[3].stats.get('vote_key_inactive')} "
                  f"ck-node {cvs[4].stats.get('vote_key_inactive')}/{cvs[4].stats['precommits']}")
            self.assertEqual(sum(cv.stats.get("apply_fail", 0) for cv in cvs), 0)
            self.assertLessEqual(max(hs) - tip, 2)
            self.assertEqual(len({cv.finalized[tip - 1][0] for cv in cvs}), 1, "one chain")
            self.assertEqual(adm.registered_key(st, K[3][0]), C[3][0])
            eff = next(h for h, k in n._meta("vkey_transitions") if K[3][0] in k)
            self.assertGreater(tip, eff + 20, "the chain kept going after the switch")
            for k in K: self.assertEqual(adm.jail_info(st, k[0]), (0, 0), "nobody jailed or tombstoned")
            self.assertEqual(adm.burned(st), 0)
            self.assertEqual(sum(cv.stats.get("bad_sig", 0) for cv in cvs), 0)
            self.assertGreater(cvs[0].stats["precommits"], 20, "consensus-key-only node votes from genesis")
            self.assertGreater(cvs[3].stats.get("vote_key_inactive", 0), 0, "the account-key node stopped")
            self.assertGreater(cvs[4].stats.get("vote_key_inactive", 0), 0, "the new node waited")
            self.assertGreater(cvs[4].stats["precommits"], 10, "then took over")


class TestProcesses(unittest.TestCase):
    """The recommended setup, run the way an operator runs it: four genesis validators whose network
    file names their consensus keys; each node is set up with `keygen` + `init --key <consensus key>
    --validator <account>` and never sees an account key or password. Ports 9410-9413."""
    def test_genesis_validators_hold_only_consensus_keys(self):
        import signal, subprocess, sys, time
        from .test_cairn_node import py, ADM, ENV, ROOT
        with tempfile.TemporaryDirectory() as d:
            ports = [9410 + i for i in range(4)]
            accts = [k[0] for k in K]                    # their keys stay here, in the "wallets"
            cks = []
            for i in range(4):
                code, out = py("-m", "proto.cairn_node", "keygen", os.path.join(d, f"c{i}.key"))
                self.assertEqual(code, 0, out); cks.append(out.strip().splitlines()[-1])
            code, out = py("-m", "proto.cairn_node", "keygen", os.path.join(d, "c0.key"))
            self.assertEqual(code, 1); self.assertIn("refusing to overwrite", out)
            if os.name == "posix":
                self.assertEqual(os.stat(os.path.join(d, "c0.key")).st_mode & 0o777, 0o600)
            net = {"network": "cairn-ck-test", "genesis_message": "consensus key test 1", "genesis_time": 1_767_225_600, "block_interval": 0.3,
                   "admission": ADM,
                   "alloc": [[a, 1000 * PEB, W] for a in accts],
                   "consensus_keys": dict(zip(accts, cks)),
                   "seeds": [{"host": "127.0.0.1", "port": p, "id": c} for c, p in zip(cks, ports)]}
            netp = os.path.join(d, "network.json")
            with open(netp, "w") as f: json.dump(net, f)
            code, out = py("-m", "proto.cairn_node", "network-id", netp); self.assertEqual(code, 0, out)
            net["chain_id"] = out.strip().splitlines()[0]
            with open(netp, "w") as f: json.dump(net, f)
            ks = os.path.join(d, "w.json")
            code, out = py("-m", "proto.wallet", "new", ks); self.assertEqual(code, 0, out)
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "bad"), netp, "--key", ks,
                           "--validator", accts[0])
            self.assertEqual(code, 1); self.assertIn("never takes a wallet keystore", out)
            dirs = []
            for i in range(4):
                nd = os.path.join(d, f"v{i}"); dirs.append(nd)
                code, out = py("-m", "proto.cairn_node", "init", nd, netp, "--key", os.path.join(d, f"c{i}.key"),
                               "--validator", accts[i], "--host", "127.0.0.1", "--port", ports[i], "--local")
                self.assertEqual(code, 0, out); self.assertIn(f"consensus key  : {cks[i]}", out)
                with open(os.path.join(nd, "config.json")) as f: self.assertEqual(json.load(f)["validator"], accts[i])
                with open(os.path.join(nd, "node.pub.json")) as f: self.assertEqual(json.load(f)["address"], cks[i])
                self.assertFalse(os.path.exists(os.path.join(nd, "node.keystore.json")))
            procs = []
            def status(nd):
                try:
                    with open(os.path.join(nd, "status.json")) as f: return json.load(f)
                except (OSError, ValueError):
                    return {}
            try:
                for nd in dirs:
                    with open(nd + ".log", "a") as log:
                        procs.append(subprocess.Popen([sys.executable, "-m", "proto.cairn_node", "run", nd],
                                                      env=dict(ENV, CAIRN_NODE_PW=""), cwd=ROOT, stdout=log,
                                                      stderr=subprocess.STDOUT))
                t = time.time() + 120
                while time.time() < t and min(status(nd).get("finalized", 0) for nd in dirs) < 12:
                    time.sleep(0.5)
                sts = [status(nd) for nd in dirs]
                if min(s.get("finalized", 0) for s in sts) < 12:
                    tails = []
                    for nd in dirs:
                        with open(nd + ".log") as f: tails.append(f.read()[-800:])
                    self.fail("the network did not finalize 12 blocks\n" + "".join(tails))
                for i, s in enumerate(sts):
                    self.assertTrue(s["validator"]); self.assertEqual(s["validator_account"], accts[i])
                    self.assertEqual(s["node"], cks[i]); self.assertTrue(s["key_matches"])
                    self.assertEqual(s["key_in_force"], cks[i])
                    self.assertIsNone(s["jailed_until"])
                code, out = py("-m", "proto.cairn_node", "status", dirs[0])
                self.assertEqual(code, 0, out); self.assertIn("key_matches    : True", out)
                with open(dirs[0] + ".log") as f: self.assertIn("this node's key is registered", f.read())
            finally:
                for p in procs:
                    if p.poll() is None: p.send_signal(signal.SIGTERM)
                for p in procs:
                    try: p.wait(30)
                    except subprocess.TimeoutExpired: p.kill()
            self.assertTrue(all(p.returncode == 0 for p in procs), [p.returncode for p in procs])


if __name__ == "__main__":
    unittest.main(verbosity=2)
