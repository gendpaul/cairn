"""
proto.test_slashing — V-030 (slashing and jailing from block contents) and the consensus-message
flaws found while building it: V-053 block id not bound to its body, V-054 unsigned proposals,
V-055 mixed-round certificates, V-056 unweighted proposer slots, V-057 truncated block id,
V-058 votes not bound to the chain.
Run: python -m proto.test_slashing
"""
import asyncio, json, os, tempfile, unittest
from . import admission as adm
from . import evidence as evd
from .admission import AdmissionParams
from .adversary import AdversaryValidator
from .bft import Engine, PREVOTE, PRECOMMIT, weighted_proposer
from .bft_net import ConsensusValidator
from .consensus_min import Block, Tx, sign_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, vote_bytes, proposal_bytes, block_id, make_evidence, strict_vote
from .finality import incremental_sync, verify_finality_cert
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import block_to_dict, block_from_dict
from .txmodel import ACCT
from . import codec

reg = SuiteRegistry()
W = 1_000_000
P = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20,
                    evidence_max_age=8, double_sign_bps=500, commit_every=2, commit_lag=2,
                    live_window=5, min_signed_bps=4000, jail_blocks=12)


def _keys(n):
    ks = [reg.get(SUITE).keygen() for _ in range(n)]
    return sorted((address(SUITE, pk), pk, sk) for pk, sk in ks)

K = _keys(4); BY = {k[0]: k for k in K}; OUT = _keys(1)[0]
GEN = [(k[0], 1000 * PEB, W) for k in K] + [(OUT[0], 1000 * PEB, 0)]
SUP = sum(b + s for _, b, s in GEN)


def _node(d, name="a.db", p=P, message=None, network=None):
    n = Node(os.path.join(d, name), {}, reg, policy=ScheduleGPolicy(SUP))
    n.genesis(GEN, admission=p, message=message, network=network); CUR["chain"] = n.chain_id; return n

def _vote(k, h, r, s, b, chain):
    return {"t": "vote", "h": h, "r": r, "s": s, "b": b, "v": k[0], "pk": k[1].hex(),
            "sig": reg.sign(SUITE, "vote", k[2], vote_bytes(h, r, s, b, chain)).hex()}

def _ev(k, h, chain, b1="aa", b2="bb", r=0, s=PRECOMMIT):
    return make_evidence(_vote(k, h, r, s, b1, chain), _vote(k, h, r, s, b2, chain))

CUR = {}
def _tx(k, kind, amount, nonce, chain="auto"):
    return sign_tx(reg, Tx(k[0], k[0], amount, nonce, 0, SUITE, k[1], kind=kind), k[2],
                   CUR.get("chain") if chain == "auto" else chain)

class Chain:
    """Drives a Node, supplying the commit record each height requires (signed by `up`)."""
    def __init__(self, n, up=None): self.n = n; self.up = up or [k[0] for k in K]; self.ids = {}; self.items = []
    def commit(self, h, up=None, r=0):
        t = adm.commit_target(h, self.n.admission)
        if not t: return []
        vs = self.n.validator_set_at(t)
        return [strict_vote(_vote(BY[a], t, r, PRECOMMIT, self.ids[t], self.n.chain_id))
                for a in sorted(up or self.up) if a in vs]
    def block(self, txs=(), ev=(), commit=None):
        h = self.n.height() + 1
        prop = next(a for a in sorted(self.n.validator_set_at(h)) if a in self.up)
        return Block(h, self.n.stored_root(), prop, self.n.policy.permitted_reward(h), list(txs),
                     commit=self.commit(h) if commit is None else commit, evidence=list(ev),
                     time=self.n.next_block_time())
    def step(self, txs=(), ev=(), k=1):
        for i in range(k):
            b = self.block(txs if not i else (), ev if not i else ())
            self.ids[b.height] = block_id(b)
            self.items.append(block_to_dict(b)); self.n.apply_block(b)
    def to(self, h):
        while self.n.height() < h: self.step()

def _held(n):
    tot = adm.unbonding_total(n.state)
    for key, v in n.state.t.leaves().items():
        if key.startswith(ACCT): a = codec.decode(v); tot += a["bal"] + a["stake"]
    return tot


class TestDoubleSign(unittest.TestCase):
    def test_penalty_tombstone_and_early_removal(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); bad = K[3]; c.to(3); sup = n.state.supply()
            c.step(ev=[_ev(bad, 3, n.chain_id)])                             # h=4
            self.assertEqual(n.state.stake(bad[0]), W - W * 5 // 100)
            self.assertEqual(adm.burned(n.state), W * 5 // 100)
            self.assertEqual(n.state.supply(), sup + n.policy.permitted_reward(4) - W * 5 // 100)
            self.assertEqual(_held(n), n.state.supply())
            self.assertIn(bad[0], n.validator_set_at(5)); self.assertNotIn(bad[0], n.validator_set_at(6))
            self.assertEqual(n.validator_set_at(6), {k[0]: W for k in K[:3]}, "other weights unchanged")
            c.up = [k[0] for k in K[:3]]; c.to(13)
            self.assertNotIn(bad[0], n.validator_set_at(99), "the epoch selection does not bring it back")
            for t in (_tx(bad, "bond", 100, 1), _tx(bad, "unjail", 0, 1)):
                self.assertIn("tombstoned", n.block_error(c.block([t])))
            # Changed with V-107: the rest of the stake is held until the correlated penalty is settled
            # (it used to be withdrawable at once). Changed with RC8 (review S-1): settled once no later
            # inclusion can be correlated with this one, in block x + X + 1, X = evidence_max_age + epoch
            # + delay: 4 + 20 + 1 = 25 (RC7: 3 + corr_window + evidence_max_age + 1 = 112). Alone, this
            # validator holds 1/4 of the stake, so its total penalty is 3 * 1/4 = 75 % of its weight.
            self.assertIn("held until the correlated double-sign penalty",
                          n.block_error(c.block([_tx(bad, "unbond", W - W * 5 // 100, 1)])))
            c.to(24)
            self.assertEqual(n.state.stake(bad[0]), W - W * 5 // 100, "nothing more before the window closes")
            c.to(25)
            self.assertEqual(n.state.stake(bad[0]), W - W * 3 // 4)
            self.assertEqual(adm.burned(n.state), W * 3 // 4)
            self.assertEqual(_held(n), n.state.supply())
            self.assertIsNone(n.block_error(c.block([_tx(bad, "unbond", W - W * 3 // 4, 1)])),
                              "the rest of the stake can be withdrawn once the penalty is settled")
            self.assertTrue(n.recover_and_verify())

    def test_punished_once(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); bad = K[3]; c.to(3)
            e1, e2 = _ev(bad, 3, n.chain_id), _ev(bad, 2, n.chain_id)
            self.assertIn("tombstoned", n.block_error(c.block(ev=[e1, e2])), "twice in one block")
            c.step(ev=[e1])
            self.assertIn("tombstoned", n.block_error(c.block(ev=[e1])))
            self.assertIn("tombstoned", n.block_error(c.block(ev=[e2])))

    def test_unbonding_first_does_not_escape(self):
        """Double-sign, then withdraw everything: the penalty is taken from the unbonding queue."""
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); bad = K[3]; c.to(3)
            c.step([_tx(bad, "unbond", W, 1)])                               # h=4, release at 24
            self.assertEqual(n.state.stake(bad[0]), 0)
            c.step(ev=[_ev(bad, 3, n.chain_id)])
            # Changed with V-107: the base penalty still comes out of the unbonding queue, and what is
            # left of the queue returns to the stake, held until the correlated penalty is settled (it
            # used to stay in the queue and be released at 24, before that penalty could be known)
            self.assertEqual(adm.unbonding_of(n.state, bad[0]), [])
            self.assertEqual(adm.unbonding_total(n.state), 0)
            self.assertEqual(n.state.stake(bad[0]), W - W * 5 // 100)
            self.assertEqual(_held(n), n.state.supply())
            bal = n.state.balance(bad[0])
            c.up = [k[0] for k in K[:3]]; c.to(25)                          # RC8: settles at 5 + 20 + 1 = 26
            self.assertEqual(n.state.balance(bad[0]), bal, "nothing released at 24")
            self.assertIn("held", n.block_error(c.block([_tx(bad, "unbond", W - W * 5 // 100, 2)])))
            c.to(26)
            self.assertEqual(n.state.stake(bad[0]), W - W * 3 // 4, "the delayed part reached it")
            self.assertEqual(_held(n), n.state.supply())

    def test_worst_case_window_is_covered(self):
        """Unbond right after a boundary, vote until the last height the weight is in force, and have the
        evidence included at the last height it is accepted: the stake is still there to be burned."""
        p = AdmissionParams(**{**P.to_dict(), "unbond_delay": P.epoch + P.delay + P.evidence_max_age})
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, p=p); c = Chain(n); bad = K[3]; c.to(10)
            c.step([_tx(bad, "unbond", W, 1)])                               # h=11 > boundary 10
            self.assertIn(bad[0], n.validator_set_at(21)); last = 21         # boundary 20, effective 22
            c.to(last + p.evidence_max_age - 1)
            e = _ev(bad, last, n.chain_id)
            c.step(ev=[e]); self.assertEqual(n.height(), 29)
            self.assertEqual(adm.burned(n.state), W * 5 // 100)
            with self.assertRaises(ValueError):
                AdmissionParams(**{**p.to_dict(), "unbond_delay": p.unbond_delay - 1}).validate()

    def test_bad_evidence_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); k = K[3]; c.to(12); ch = n.chain_id
            nil_ = _vote(k, 10, 0, PRECOMMIT, None, ch); nil2 = dict(nil_, b="")
            same = {"a": strict_vote(nil_), "b": strict_vote(nil2)}
            good = _ev(k, 12, ch)
            swapped = {"a": good["b"], "b": good["a"]}
            v1, v2 = _vote(k, 12, 0, PRECOMMIT, "aa", ch), _vote(k, 12, 1, PRECOMMIT, "bb", ch)
            forged = json.loads(json.dumps(good)); forged["a"]["b"] = "ab"
            upper = json.loads(json.dumps(good)); upper["a"]["pk"] = upper["a"]["pk"].upper()
            cases = {"one nil vote written two ways": same, "wrong order": swapped,
                     "different rounds": make_evidence(v1, v2),
                     "different steps": make_evidence(v1, _vote(k, 12, 0, PREVOTE, "bb", ch)),
                     "two validators": make_evidence(v1, _vote(K[2], 12, 0, PRECOMMIT, "bb", ch)),
                     "forged": forged, "non-canonical hex": upper, "extra field": {**good, "x": 1},
                     "outsider": _ev(OUT, 12, ch), "too old": _ev(k, 4, ch), "future": _ev(k, 13, ch),
                     "another chain": _ev(k, 12, "00" * 32), "no chain id": _ev(k, 12, None), "junk": 5}
            for name, e in cases.items():
                with self.subTest(name):
                    self.assertIsNotNone(n.block_error(c.block(ev=[e])))
            self.assertIsNone(n.block_error(c.block(ev=[good])))
            self.assertIsNone(n.block_error(c.block(ev=[_ev(k, 5, ch)])), "oldest accepted height")
            self.assertIsNone(n.block_error(c.block(ev=[_ev(k, 12, ch, b1="")])), "nil against a block counts")

    def test_chain_id_separates_relaunches(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, a2 = _node(d, "a"), _node(d, "b", message="relaunch-2"), _node(d, "a2")
            self.assertEqual(a.chain_id, a2.chain_id); self.assertNotEqual(a.chain_id, b.chain_id)
            p2 = AdmissionParams(**{**P.to_dict(), "double_sign_bps": 1})
            self.assertNotEqual(_node(d, "c", p2).chain_id, a.chain_id, "the parameters are committed to")

    def test_disabled_without_admission(self):
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "x"), {k[0]: W for k in K}, reg, policy=ScheduleGPolicy(SUP)); n.genesis(GEN)
            self.assertIsNone(n.chain_id)
            b = Block(1, n.stored_root(), K[0][0], n.policy.permitted_reward(1), [], evidence=[_ev(K[3], 0, None)])
            self.assertIsNotNone(n.block_error(b))


class TestV058TxChainBinding(unittest.TestCase):
    """A transaction is valid only on the chain it was signed for."""
    def _send(self, k, to, nonce, chain):
        return sign_tx(reg, Tx(k[0], to, 5, nonce, 0, SUITE, k[1]), k[2], chain)

    def test_replay_across_relaunch_refused(self):
        with tempfile.TemporaryDirectory() as d:
            old = _node(d, "old", message="launch-1"); new = _node(d, "new", message="launch-2")
            self.assertNotEqual(old.chain_id, new.chain_id)
            co, cn = Chain(old), Chain(new)
            t = self._send(K[0], OUT[0], 1, old.chain_id)
            co.step([t]); self.assertEqual(old.state.balance(OUT[0]), 1000 * PEB + 5)
            self.assertIn("signature", cn.n.block_error(cn.block([t])), "replayed on the relaunch")
            for chain in (None, new.chain_id.upper(), new.chain_id[:-1]):
                self.assertIsNotNone(new.block_error(cn.block([self._send(K[0], OUT[0], 1, chain)])))
            cn.step([self._send(K[0], OUT[0], 1, new.chain_id)])
            self.assertEqual(new.state.balance(OUT[0]), 1000 * PEB + 5)
            # stake operations too: an unbond signed for the old chain cannot withdraw on the new one
            u = _tx(K[3], "unbond", W, 1, chain=old.chain_id)
            self.assertIn("signature", new.block_error(cn.block([u])))

    def test_mempool_refuses_and_does_not_relay(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                other = _node(d, "other", message="elsewhere"); n = _node(d, "here")
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
                from .p2p import tx_to_dict
                for chain in (other.chain_id, None, n.chain_id):
                    m = {"t": "tx", "d": tx_to_dict(self._send(K[1], OUT[0], 1, chain))}
                    await cv._on_msg(json.dumps(m).encode(), m)
                self.assertEqual(cv.stats.get("tx_bad_sig"), 2); self.assertEqual(len(cv.mempool), 1)
        asyncio.run(go())

    def test_chains_without_admission_unchanged(self):
        """RC2-style chains: same preimage as before, and a tx signed with a chain id is refused."""
        t = self._send(K[0], OUT[0], 1, None)
        self.assertEqual(t.signing_bytes(), codec.encode({"frm": t.frm, "to": t.to, "amount": 5, "nonce": 1, "fee": 0}))
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "x"), {k[0]: W for k in K}, reg, policy=ScheduleGPolicy(SUP)); n.genesis(GEN)
            mk = lambda tx: Block(1, n.stored_root(), K[0][0], n.policy.permitted_reward(1), [tx])
            self.assertIsNone(n.block_error(mk(t)))
            self.assertIsNotNone(n.block_error(mk(self._send(K[0], OUT[0], 1, "ab" * 32))))

    def test_wallet_signs_for_the_node_chain(self):
        import subprocess, sys
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "w.db"); cid = n.chain_id; n.close()
            env = dict(os.environ, CAIRN_WALLET_PW="test-only")
            ks = os.path.join(d, "ks.json")
            subprocess.run([sys.executable, "-m", "proto.wallet", "new", ks], env=env, check=True, capture_output=True)
            from . import wallet
            got = {}
            class Cap:
                def __init__(s): s.buf = b""
                def write(s, b): s.buf += b
                async def drain(s): pass
                def close(s): got["m"] = json.loads(s.buf[4:])
            async def fake_open(*a, **k): return None, Cap()
            old = wallet.asyncio.open_connection; wallet.asyncio.open_connection = fake_open
            try:
                os.environ["CAIRN_WALLET_PW"] = "test-only"
                # fund the keystore address so the balance check passes
                addr = json.load(open(ks))["address"]
                n = Node(os.path.join(d, "w.db"), {}, reg, policy=ScheduleGPolicy(SUP))
                a = n.state._get_acct(addr); a["bal"] = 10**6; n.state._put_acct(addr, a)
                n._commit_block(n.height(), n.state.root()); n.close()
                wallet.CONN["mode"] = "plain"          # the fake connection below is unencrypted
                wallet.cmd_send(ks, os.path.join(d, "w.db"), OUT[0], 7, 0)
            finally:
                wallet.asyncio.open_connection = old; os.environ.pop("CAIRN_WALLET_PW", None)
                wallet.CONN["mode"] = "tls"
            from .p2p import tx_from_dict
            from .consensus_min import verify_tx
            tx = tx_from_dict(got["m"]["d"])
            self.assertTrue(verify_tx(reg, tx, cid)); self.assertFalse(verify_tx(reg, tx, None))



class TestV081ChainIdV2(unittest.TestCase):
    """V-081: like a Bitcoin network's genesis block, the chain id commits to the network name and a
    required genesis message, so a relaunch of the same allocations is a different chain."""
    def _send(self, k, to, nonce, chain):
        return sign_tx(reg, Tx(k[0], to, 5, nonce, 0, SUITE, k[1]), k[2], chain)

    def test_network_name_changes_the_id(self):
        with tempfile.TemporaryDirectory() as d:
            a = _node(d, "a", message="same message", network="cairn-net-a")
            b = _node(d, "b", message="same message", network="cairn-net-b")
            a2 = _node(d, "a2", message="same message", network="cairn-net-a")
            self.assertEqual(a.chain_id, a2.chain_id, "deterministic")
            self.assertNotEqual(a.chain_id, b.chain_id, "the network name enters the chain id")
            self.assertEqual(a.state.root(), a2.state.root())

    def test_message_changes_the_id(self):
        with tempfile.TemporaryDirectory() as d:
            a = _node(d, "a", message="2027-01-01 launch one", network="cairn-x")
            b = _node(d, "b", message="2027-01-01 launch two", network="cairn-x")
            self.assertNotEqual(a.chain_id, b.chain_id, "the genesis message enters the chain id")
            self.assertEqual(adm.genesis_info(a.state), ("cairn-chain-v2", "cairn-x", "2027-01-01 launch one"))
            self.assertEqual(adm.genesis_info(b.state)[2], "2027-01-01 launch two")

    def test_empty_or_bad_label_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for i, (msg, net) in enumerate([("", "cairn-x"), ("   ", "cairn-x"), ("two\nlines", "cairn-x"),
                                            ("caf\u00e9", "cairn-x"), ("zero\u200bwidth", "cairn-x"),
                                            ("x" * 257, "cairn-x"), ("ok", ""), ("ok", "Cairn"),
                                            ("ok", "has space"), ("ok", "-lead"), ("ok", "a" * 65)]):
                with self.assertRaises(ValueError, msg=(msg[:20], net)):
                    _node(d, f"bad{i}", message=msg, network=net)
            self.assertIsNotNone(_node(d, "max", message="x" * 256, network="a" * 64).chain_id)

    def test_library_default_is_not_empty(self):
        """Tests and local tools that name no message get a fixed, non-empty development label."""
        from .node import DEV_NETWORK, DEV_GENESIS_MESSAGE
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "dev")
            self.assertEqual(adm.genesis_info(n.state), ("cairn-chain-v2", DEV_NETWORK, DEV_GENESIS_MESSAGE))
            self.assertEqual(n.chain_id, _node(d, "dev2", message=DEV_GENESIS_MESSAGE, network=DEV_NETWORK).chain_id)

    def test_relaunch_refuses_old_transactions(self):
        """Identical allocations and parameters; only the message (or the name) differs."""
        with tempfile.TemporaryDirectory() as d:
            old = _node(d, "old", message="cairn-x genesis 1", network="cairn-x")
            co = Chain(old)
            t = self._send(K[0], OUT[0], 1, old.chain_id)
            co.step([t]); self.assertEqual(old.state.balance(OUT[0]), 1000 * PEB + 5)
            for name, net, msg in (("msg", "cairn-x", "cairn-x genesis 2"), ("name", "cairn-y", "cairn-x genesis 1")):
                new = _node(d, name, message=msg, network=net)
                self.assertNotEqual(new.chain_id, old.chain_id)
                self.assertEqual(new.validator_set_at(1), old.validator_set_at(1), "same genesis set")
                cn = Chain(new)
                self.assertIn("signature", new.block_error(cn.block([t])), f"replayed on the relaunch ({name})")
                u = _tx(K[3], "unbond", W, 1, chain=old.chain_id)
                self.assertIn("signature", new.block_error(cn.block([u])))
                cn.step([self._send(K[0], OUT[0], 1, new.chain_id)])      # the same transfer, signed anew
                self.assertEqual(new.state.balance(OUT[0]), 1000 * PEB + 5)

class TestDowntime(unittest.TestCase):
    def test_jail_unjail_rejoin(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n, up=[k[0] for k in K[:3]]); v = K[3]
            # window 5, at least 2 signed: the 4th miss is decisive. Records at h=4,6,8,10.
            c.to(9); self.assertEqual(adm.liveness(n.state)[v[0]], [3, 3]); self.assertFalse(adm.is_jailed(n.state, v[0]))
            c.step(); self.assertEqual(adm.jail_info(n.state, v[0]), (22, 0))
            self.assertIn(v[0], n.validator_set_at(11)); self.assertNotIn(v[0], n.validator_set_at(12))
            self.assertEqual(n.state.stake(v[0]), W, "no stake burned by default")
            c.to(20); self.assertIn("jailed until", n.block_error(c.block([_tx(v, "unjail", 0, 1)])))
            c.to(21); c.step([_tx(v, "unjail", 0, 1)]); c.up = [k[0] for k in K]
            self.assertFalse(adm.is_jailed(n.state, v[0]))
            c.to(30); self.assertNotIn(v[0], n.validator_set_at(31)); self.assertIn(v[0], n.validator_set_at(32))
            c.to(45); self.assertIn(v[0], n.validators); self.assertFalse(adm.is_jailed(n.state, v[0]))
            self.assertIn("not jailed", n.block_error(c.block([_tx(v, "unjail", 0, 2)])))

    def test_stays_out_until_unjail(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n, up=[k[0] for k in K[:3]]); c.to(45)
            self.assertNotIn(K[3][0], n.validators)

    def test_occasional_misses_are_fine(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n)
            for h in range(1, 60):
                # each record omits a different validator
                cm = c.commit(h); cm = [m for m in cm if m["v"] != K[(h // 2) % 4][0]]
                b = c.block(commit=cm); c.ids[h] = block_id(b); n.apply_block(b)
            self.assertEqual(len(n.validators), 4)

    def test_downtime_burn_is_optional(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, p=AdmissionParams(**{**P.to_dict(), "downtime_bps": 10}))
            Chain(n, up=[k[0] for k in K[:3]]).to(10)
            self.assertEqual(n.state.stake(K[3][0]), W - W // 1000); self.assertEqual(_held(n), n.state.supply())

    def test_commit_record_rules(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); c.to(5); ok = c.commit(6); ch = n.chain_id
            bad = {"missing": [], "below quorum": ok[:2], "unsorted": ok[::-1], "duplicate": ok[:2] + [ok[1]],
                   "mixed rounds": ok[:2] + c.commit(6, [K[2][0]], r=1),
                   "wrong block": [strict_vote(_vote(k, 4, 0, PRECOMMIT, "ab" * 32, ch)) for k in K],
                   "outsider": sorted(ok[:3] + [strict_vote(_vote(OUT, 4, 0, PRECOMMIT, c.ids[4], ch))], key=lambda m: m["v"]),
                   "bad signature": ok[:3] + [dict(ok[3], sig=ok[2]["sig"])],
                   "prevotes": [strict_vote(_vote(k, 4, 0, PREVOTE, c.ids[4], ch)) for k in K]}
            for name, cm in bad.items():
                with self.subTest(name): self.assertIsNotNone(n.block_error(c.block(commit=cm)))
            self.assertIsNone(n.block_error(c.block(commit=ok[:3])))
            c.step(); self.assertIn("unexpected", n.block_error(c.block(commit=ok)))


class TestDeterminism(unittest.TestCase):
    def _history(self, d):
        n = _node(d, "src"); c = Chain(n, up=[k[0] for k in K[:3]]); c.to(3)
        c.step([_tx(K[2], "bond", 5000, 1)]); c.to(11); c.step(ev=[_ev(K[3], 9, n.chain_id)]); c.to(25)
        return n, c

    def test_sync_restart_and_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            src, c = self._history(d)
            items = []
            for x in json.loads(json.dumps(c.items)):                        # through the wire format
                b = block_from_dict(x); vs = src.validator_set_at(b.height)
                items.append((b, [_vote(BY[a], b.height, 0, PRECOMMIT, block_id(b), src.chain_id) for a in vs]))
            dst = _node(d, "dst")
            self.assertEqual(incremental_sync(dst, iter(items[:15]), dst.validator_set_at, reg), 15)
            dst.close(); dst = Node(os.path.join(d, "dst"), {}, reg, policy=ScheduleGPolicy(SUP))
            self.assertEqual(dst.chain_id, src.chain_id)
            self.assertEqual(incremental_sync(dst, iter(items[15:]), dst.validator_set_at, reg), 10)
            self.assertEqual(dst.state.root(), src.state.root())
            self.assertEqual(dst._meta("vset_transitions"), src._meta("vset_transitions"))
            s = Node.from_snapshot(os.path.join(d, "snap"), {}, src.snapshot(), src.height(), src.stored_root(), reg)
            self.assertEqual((s.chain_id, s.admission, s.genesis_supply()), (src.chain_id, src.admission, SUP))
            for _ in range(8):
                b = c.block(); c.ids[b.height] = block_id(b); dd = json.loads(json.dumps(block_to_dict(b)))
                src.apply_block(b); s.apply_block(block_from_dict(dd)); self.assertEqual(s.stored_root(), src.stored_root())


class TestMessages(unittest.TestCase):
    """The flaws that made votes, ids and certificates unreliable as evidence."""
    def _cv(self, d, i=0, name=None):
        n = _node(d, name or f"cv{i}")
        return ConsensusValidator(n, *K[i], n.validator_set_at(1), "127.0.0.1", 0, [], reg)

    def _prop(self, cv, k, r=0, body=None, sign=None, **over):
        h = cv.node.height() + 1
        b = body or Block(h, cv.node.stored_root(), k[0], cv.node.policy.permitted_reward(h), time=cv.node.next_block_time())
        bid = block_id(b)
        m = {"t": "prop", "r": r, "bid": bid, "blk": block_to_dict(b), "v": k[0], "vr": -1, "pk": k[1].hex(),
             "sig": reg.sign(SUITE, "vote", (sign or k)[2], proposal_bytes(h, r, bid, -1, cv.chain)).hex()}
        m.update(over); return m

    def test_V053_V054_proposals(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._cv(d); cv._start_height(); cv.engine.outbox.clear(); e = cv.engine
                if e.proposer(0) == cv.me:
                    cv = self._cv(d, 1); cv._start_height(); cv.engine.outbox.clear(); e = cv.engine
                pk = BY[e.proposer(0)]; good = self._prop(cv, pk); send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                swapped = dict(good, blk=dict(good["blk"], proposer=next(k[0] for k in K if k[0] != pk[0])))
                await send(swapped); self.assertEqual(cv.stats.get("prop_bad_id"), 1)
                nosig = {x: y for x, y in good.items() if x not in ("pk", "sig")}
                await send(nosig); await send(self._prop(cv, pk, sign=OUT)); await send(dict(good, vr=0))
                self.assertEqual(cv.stats.get("prop_malformed"), 1)          # no key/signature: refused unread (V-064)
                self.assertEqual(cv.stats.get("prop_bad_sig"), 2)
                await send(self._prop(cv, OUT)); self.assertEqual((e.proposals, cv.blocks), ({}, {}))
                await send(good); self.assertEqual(e.proposals[0].block_hash, good["bid"])
                await send(dict(swapped, x=1))                               # after the vote: must not replace the body
                self.assertEqual(cv.blocks[good["bid"]].proposer, pk[0])
        asyncio.run(go())

    def test_V055_mixed_round_certificate(self):
        st = {k[0]: 100 for k in K}
        mixed = [_vote(K[i], 5, 2 * i, PRECOMMIT, "B", None) for i in range(3)]
        self.assertFalse(verify_finality_cert(5, "B", mixed, st, reg))
        one = [_vote(K[i], 5, 2, PRECOMMIT, "B", None) for i in range(3)]
        self.assertTrue(verify_finality_cert(5, "B", one, st, reg))
        self.assertTrue(verify_finality_cert(5, "B", mixed[:1] + one, st, reg))
        self.assertFalse(verify_finality_cert(5, "B", one, st, reg, chain="x"))

    def test_V056_proposer_slots_follow_stake(self):
        st = {f"h{i}": 10_000 for i in range(3)}; st.update({f"s{i}": 100 for i in range(9)})
        tot = sum(st.values())
        for start in (1, 777, 10**9):
            N = 3000; got = [weighted_proposer(st, k) for k in range(start, start + N)]
            for v in st: self.assertLess(abs(got.count(v) - N * st[v] / tot), 6, v)
        eq = {f"v{i}": 7 for i in range(4)}
        seq = [Engine("v0", h, eq, weighted=True).proposer(0) for h in range(1, 400)]
        self.assertTrue(all(a != b for a, b in zip(seq, seq[1:])), "a dead proposer never gets two rounds running")
        self.assertEqual({seq.count(v) // 10 for v in eq} <= {9, 10}, True)

    def test_V057_full_block_id(self):
        self.assertEqual(len(block_id(Block(1, b"", "x", 0))), 64)

    def test_vote_malleability(self):
        """A relay can re-encode an honest vote without its key. That must neither look like a double-sign
        nor get into a commit record in a form other nodes refuse."""
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._cv(d); cv._start_height(); send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                nil_ = _vote(K[1], 1, 0, PREVOTE, None, cv.chain)
                await send(nil_); await send(dict(nil_, b=""))
                self.assertEqual((cv._evpool, cv.engine.equivocations), ({}, []))
                good = _vote(K[2], 1, 0, PRECOMMIT, "ab", cv.chain)
                up = dict(good, sig=good["sig"].upper())
                await send(up)                                   # re-encoded: refused as malformed (V-064) ...
                self.assertEqual(cv.stats.get("vote_malformed"), 1)
                self.assertNotIn((K[2][0], 0, PRECOMMIT), cv._votes.get(1, {}))
                await send(good)                                 # ... and it does not block the real one (V-071)
                evd.check_vote(reg, strict_vote(cv._votes[1][(K[2][0], 0, PRECOMMIT)]), cv.chain)
                self.assertEqual((cv._evpool, cv.engine.equivocations), ({}, []))
        asyncio.run(go())

    def test_evidence_pool(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv = self._cv(d); c = Chain(cv.node); c.to(3); cv._start_height()
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]
                await send(_vote(bad, 3, 0, PRECOMMIT, "aa", cv.chain))      # both votes arrive late, for a past height
                await send(_vote(bad, 3, 0, PRECOMMIT, "bb", cv.chain))
                self.assertEqual(list(cv._evpool), [bad[0]])
                await send({"t": "evid", "e": _ev(OUT, 3, cv.chain)}); self.assertEqual(len(cv._evpool), 1)
                again = self._cv(d, name="cv0"); self.assertEqual(list(again._evpool), [bad[0]], "survives a restart")
                ev = cv._select_evidence(4); self.assertEqual(len(ev), 1)
                c.step(ev=ev); cv._start_height(); self.assertEqual(cv._evpool, {})
                self.assertEqual(adm.jail_info(cv.node.state, bad[0])[1], 1)
        asyncio.run(go())


class SlowValidator(ConsensusValidator):
    async def _on_msg(self, raw, m, q=None):
        go = super()._on_msg
        asyncio.get_running_loop().call_later(0.15, lambda: asyncio.ensure_future(go(raw, m, q)))


class TestLive(unittest.TestCase):
    """Real network stack, one real fault, no outside help. The chain itself must find, punish and
    remove the faulty validator, and keep the healthy ones."""
    PL = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60, evidence_max_age=30,
                         commit_every=2, commit_lag=2, live_window=10, min_signed_bps=3000, jail_blocks=1000)

    def _run(self, port, fault, dur=20.0, intruder=None, interval=0.1):
        ports = [port + i for i in range(5)]; keys = K + _keys(1)
        gen = [(k[0], 1000 * PEB, W) for k in keys]
        async def go(d):
            cvs = []
            for i, k in enumerate(keys):
                n = Node(os.path.join(d, f"{i}"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                n.genesis(gen, admission=self.PL)
                if i == 4 and fault == "slow":
                    cls, kw = SlowValidator, {}
                else: cls, kw = (AdversaryValidator, {"mode": fault}) if i == 4 and fault else (ConsensusValidator, {})
                cvs.append(cls(n, *k, n.validator_set_at(1), "127.0.0.1", ports[i],
                               [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=interval, **kw))
            extra = [intruder(ports, keys)] if intruder else []
            await asyncio.gather(*(cv.serve(dur) for cv in cvs), *extra)
            self.slow = cvs[4]
            return cvs, keys[4][0]
        with tempfile.TemporaryDirectory() as d:
            cvs, f = asyncio.run(go(d)); good = cvs[:4]
            self.assertEqual(sum(cv.stats.get("apply_fail", 0) for cv in good), 0)
            hs = [cv.node.height() for cv in good]
            self.assertLessEqual(max(hs) - min(hs), 2); tip = min(hs)
            self.assertEqual(len({cv.finalized[tip - 1][0] for cv in good}), 1)
            self.assertEqual(len({cv.node.stored_root() for cv in good if cv.node.height() == max(hs)}), 1)
            for k in keys[:4]: self.assertEqual(adm.jail_info(good[0].node.state, k[0]), (0, 0), "healthy one jailed")
            self.assertEqual(sum(cv.stats.get("prop_invalid", 0) for cv in good), 0)
            print(f"    [{fault or 'healthy'}] height {tip}, burned {adm.burned(good[0].node.state)}, "
                  f"faulty: {adm.jail_info(good[0].node.state, f)}, sets {[[h, len(s)] for h, s in good[0].node._meta('vset_transitions')]}, "
                  f"liveness {adm.liveness(good[0].node.state).get(f)}")
            return good, f, tip

    def test_double_signer(self):
        good, f, tip = self._run(7930, "equivocate"); st = good[0].node.state
        # 5 % at inclusion; RC8 (S-1): once the record settles (inclusion + evidence_max_age + epoch +
        # delay blocks, which this run may reach), 3 x S/T = 3 x 1/5 of the weight in total
        self.assertEqual(adm.jail_info(st, f)[1], 1); self.assertIn(adm.burned(st), (W * 5 // 100, W * 3 // 5))
        self.assertNotIn(f, good[0].node.validators); self.assertGreater(tip, 40)

    def test_offline(self):
        good, f, tip = self._run(7940, "silent", dur=40.0); st = good[0].node.state
        self.assertEqual(adm.jail_info(st, f)[1], 0); self.assertGreater(adm.jail_info(st, f)[0], 0)
        self.assertNotIn(f, good[0].node.validators); self.assertEqual(adm.burned(st), 0)

    def test_healthy_at_full_speed(self):
        """No pacing: a block is proposed the moment the last one commits, so the slowest validator's
        precommit always arrives after the quorum. Nobody may be jailed for that."""
        good, f, tip = self._run(7950, None, interval=0.0)
        self.assertEqual(len(good[0].node.validators), 5); self.assertGreater(tip, 60)

    def test_slow_but_online_is_not_jailed(self):
        """One validator hears everything 150 ms late, so the other four always decide without it. Its
        precommits miss the next block; they are credited because the record is taken commit_lag blocks later."""
        good, f, tip = self._run(7980, "slow", dur=25.0, interval=0.0)
        st = good[0].node.state
        self.assertGreater(tip, 60); self.assertEqual(adm.jail_info(st, f), (0, 0))
        self.assertGreater(self.slow.stats["precommits"], 30)

    def test_V053_intruder_cannot_split_the_chain(self):
        """A keyless peer re-sends every proposal with the same id and another body to half the nodes.
        On the code before this change the same attack forked a live network within a few blocks."""
        hits = []
        async def intruder(ports, keys):
            await asyncio.sleep(1.5)
            conns = [await asyncio.open_connection("127.0.0.1", p) for p in ports]
            async def rd(r):
                try:
                    while True:
                        m = json.loads(await r.readexactly(int.from_bytes(await r.readexactly(4), "big")))
                        if m.get("t") != "prop" or m["bid"] in hits: continue
                        hits.append(m["bid"])
                        x = dict(m, blk=dict(m["blk"], proposer=next(k[0] for k in keys if k[0] != m["blk"]["proposer"])))
                        raw = json.dumps(x).encode()
                        for _, w in conns[:2]: w.write(len(raw).to_bytes(4, "big") + raw)
                except Exception: pass
            ts = [asyncio.create_task(rd(r)) for r, _ in conns]
            await asyncio.sleep(9)
            for t in ts: t.cancel()
            for _, w in conns: w.close()
        good, f, tip = self._run(7960, None, dur=12.0, intruder=intruder)
        self.assertGreater(len(hits), 5); self.assertGreater(sum(cv.stats.get("prop_bad_id", 0) for cv in good), 5)
        self.assertGreater(tip, 20)

    def test_commit_record_recovered_after_total_power_loss(self):
        """Every node restarts having lost its certificate store, just before a block that needs a commit
        record. Only the signing logs survive. The chain must continue."""
        async def phase(d, keys, gen, ports, dur):
            cvs = []
            for i, k in enumerate(keys):
                n = Node(os.path.join(d, f"{i}"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                n.genesis(gen, admission=self.PL)
                cvs.append(ConsensusValidator(n, *k, n.validator_set_at(n.height() + 1), "127.0.0.1", ports[i],
                                              [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=0.2))
            async def stop_at_odd():
                while dur is None:
                    await asyncio.sleep(0.005)
                    if cvs[0].node.height() >= 7 and cvs[0].node.height() % 2 == 1:
                        for cv in cvs: cv._stop_evt.set()
                        return
            await asyncio.gather(stop_at_odd(), *(cv.serve(dur or 20) for cv in cvs))
            return cvs
        with tempfile.TemporaryDirectory() as d:
            gen = [(k[0], 1000 * PEB, W) for k in K]; ports = [7970 + i for i in range(4)]
            cvs = asyncio.run(phase(d, K, gen, ports, None)); h0 = max(cv.node.height() for cv in cvs)
            for cv in cvs: cv.node.close(); cv.certstore.close()
            for f in os.listdir(d):
                if ".certs" in f: os.remove(os.path.join(d, f))
            cvs = asyncio.run(phase(d, K, gen, ports, 20.0))
            self.assertGreater(min(cv.node.height() for cv in cvs), h0 + 4, "chain stuck without a commit record")
            print(f"    [power loss] stopped at {h0}, no certificate store, continued to {min(cv.node.height() for cv in cvs)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
