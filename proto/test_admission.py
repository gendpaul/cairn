"""
proto.test_admission — V-052 (block validity before voting) and V-031 (on-chain validator admission).
Run: python -m proto.test_admission

V-052  A finalized block that cannot execute used to halt every node forever, and a block that failed
       halfway left the in-memory state partially mutated. Validators now prevote only blocks that
       execute (Tendermint's valid(v)); proposers only include txs that apply; apply is trial-first.
V-031  The validator set is a deterministic function of committed state (bond/unbond txs, epoch
       boundaries, ranking, entry cap), scheduled in the state trie and mirrored atomically into the
       height-indexed history used for certificate verification. No harness, operator or founder
       input decides it.
"""
import asyncio, os, tempfile, unittest
from . import codec
from . import admission as adm
from .admission import AdmissionParams
from .bft import Engine, Proposal, PREVOTE, PRECOMMIT, NIL
from .bft_net import ConsensusValidator, SUITE, vote_bytes, block_id
from .consensus_min import Block, Tx, sign_tx, verify_tx
from .crypto_core import SuiteRegistry, address
from .finality import incremental_sync, verify_finality_cert
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import tx_to_dict, tx_from_dict, block_to_dict
from .txmodel import StateError

reg = SuiteRegistry()
# commit_every is out of reach: these tests build blocks by hand, and commit records (V-030) have their
# own suite, test_slashing. TestLiveAdmission runs with the default records.
P = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=8, evidence_max_age=2,
                    commit_every=10**6)


def _keys(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk, sk))
    return out

VALS = _keys(4)
USERS = _keys(3)
GENESIS = [(v[0], 1_000 * PEB, 100) for v in VALS] + [(u[0], 1_000 * PEB, 0) for u in USERS]
GSUP = sum(b + s for _, b, s in GENESIS)


CHAIN = {}          # params -> chain id. Every node in these tests shares GENESIS, so the id depends
                    # only on the parameters; _node records it, and _tx signs for it.

def _tx(k, amount, nonce, kind="transfer", to=None, fee=0, chain="auto"):
    if chain == "auto": chain = CHAIN.get("cur")
    return sign_tx(reg, Tx(k[0], to or k[0], amount, nonce, fee, SUITE, k[1], kind=kind), k[2], chain)


def _node(d, name, admission=P):
    n = Node(os.path.join(d, name), {v[0]: 100 for v in VALS}, reg, policy=ScheduleGPolicy(GSUP))
    n.genesis(GENESIS, admission=admission)
    CHAIN["cur"] = n.chain_id
    return n


def _block(n, txs=()):
    h = n.height() + 1
    return Block(h, n.stored_root(), sorted(n.validator_set_at(h))[0], n.policy.permitted_reward(h), list(txs))


def _advance(n, k=1, txs=()):
    for i in range(k):
        n.apply_block(_block(n, txs if i == 0 else ()))


def _held(n):
    """Every pebble accounted: balances + stake + unbonding queue == supply."""
    from .txmodel import ACCT
    tot = 0
    for key, v in n.state.t.leaves().items():
        if key.startswith(ACCT):
            a = codec.decode(v); tot += a["bal"] + a["stake"]
    return tot + adm.unbonding_total(n.state)


class TestV052BlockValidity(unittest.TestCase):
    def test_overspend_block_rejected_and_state_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db", admission=None)
            u = USERS[0]
            good = _tx(u, 5 * PEB, 1, to=USERS[1][0])
            bad = _tx(u, 10_000 * PEB, 2, to=USERS[1][0])        # signed correctly, overspends
            root0, h0 = n.state.root(), n.height()
            blk = _block(n, [good, bad])
            self.assertIsNotNone(n.block_error(blk))
            with self.assertRaises(StateError):
                n.apply_block(blk)
            self.assertEqual(n.state.root(), root0, "in-memory state untouched by the failed block")
            self.assertEqual(n.height(), h0)
            n.apply_block(_block(n, [good]))                     # the chain continues normally
            self.assertEqual(n.height(), h0 + 1)
            self.assertTrue(n.recover_and_verify())

    def test_engine_prevotes_nil_on_invalid_proposal(self):
        st = {v[0]: 100 for v in VALS}
        me = sorted(st)[2]
        prop = sorted(st)[(1 + 0) % 4]                          # proposer of height 1, round 0
        e = Engine(me, 1, st); e.start_round(0)
        e.on_proposal(Proposal(1, 0, "bad", prop, -1, None), None, valid=False)
        pv = [m for m in e.outbox if getattr(m, "step", None) == PREVOTE]
        self.assertEqual(len(pv), 1); self.assertIs(pv[0].block_hash, NIL)
        e2 = Engine(me, 1, st); e2.start_round(0)
        e2.on_proposal(Proposal(1, 0, "good", prop, -1, None), None, valid=True)
        self.assertEqual([m.block_hash for m in e2.outbox if getattr(m, "step", None) == PREVOTE], ["good"])

    def test_deferred_proposal_keeps_its_validity(self):
        """A proposal that arrives while the engine is still in an earlier round is prevoted when the
        engine reaches that round (V-035). It must keep its validity verdict."""
        st = {v[0]: 100 for v in VALS}
        me = sorted(st)[0]
        e = Engine(me, 1, st); e.start_round(0)
        p1 = sorted(st)[(1 + 1) % 4]
        e.on_proposal(Proposal(1, 1, "bad1", p1, -1, None), None, valid=False)   # round 1, stored
        e.outbox.clear(); e.start_round(1)
        pv = [m for m in e.outbox if getattr(m, "step", None) == PREVOTE]
        self.assertTrue(pv and pv[0].block_hash is NIL)

    def test_proposer_skips_failing_txs(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db", admission=None)
            v = VALS[0]
            cv = ConsensusValidator(n, v[0], v[1], v[2], {x[0]: 100 for x in VALS}, "127.0.0.1", 0, [], reg)
            u0, u1 = USERS[0], USERS[1]
            for t in [_tx(u0, 1 * PEB, 1, to=u1[0]), _tx(u0, 50_000 * PEB, 2, to=u1[0]),   # 2 overspends
                      _tx(u0, 1 * PEB, 3, to=u1[0]),                                      # depends on 2
                      _tx(u1, 2 * PEB, 1, to=u0[0]),
                      _tx(u1, 100, 2, kind="bond")]:                                    # kind disabled
                cv.mempool[(t.frm, t.nonce)] = t
            sel = cv._select_txs()
            self.assertEqual(sorted((t.frm, t.nonce) for t in sel), sorted([(u0[0], 1), (u1[0], 1)]))
            blk = Block(1, n.stored_root(), v[0], n.policy.permitted_reward(1), sel)
            self.assertIsNone(n.block_error(blk))

    def test_bond_rejected_when_admission_disabled(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db", admission=None)
            self.assertIsNotNone(n.block_error(_block(n, [_tx(USERS[0], 500, 1, kind="bond")])))


class TestTxFormat(unittest.TestCase):
    def test_transfer_preimage_and_wire_unchanged(self):
        t = _tx(USERS[0], 7, 1, to=USERS[1][0], chain=None)
        self.assertEqual(t.signing_bytes(), codec.encode({"frm": t.frm, "to": t.to, "amount": 7, "nonce": 1, "fee": 0}))
        self.assertNotIn("kind", tx_to_dict(t))
        self.assertEqual(tx_from_dict(tx_to_dict(t)), t)

    def test_no_cross_kind_replay(self):
        t = _tx(USERS[0], 500, 1, to=USERS[0][0], chain=None)               # a signed transfer-to-self
        forged = Tx(t.frm, t.to, t.amount, t.nonce, t.fee, t.suite_id, t.pubkey, t.sig, kind="bond")
        self.assertTrue(verify_tx(reg, t))
        self.assertFalse(verify_tx(reg, forged))
        self.assertFalse(verify_tx(reg, Tx(t.frm, t.to, 1, 1, 0, SUITE, t.pubkey, t.sig, kind="mint")))
        b = _tx(USERS[0], 500, 1, kind="bond", chain=None)
        self.assertEqual(tx_from_dict(tx_to_dict(b)), b)


class TestAdmissionRules(unittest.TestCase):
    def test_params_validated(self):
        for bad in [dict(epoch=1), dict(delay=0), dict(delay=4), dict(min_bond=0),
                    dict(max_validators=0), dict(unbond_delay=5)]:
            with self.assertRaises(ValueError):
                AdmissionParams(**{**P.to_dict(), **bad}).validate()

    def test_genesis_set_is_computed_not_supplied(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db")
            self.assertEqual(n.validator_set_at(1), {v[0]: 100 for v in VALS})
            self.assertEqual(sorted(adm.candidates(n.state)), sorted(v[0] for v in VALS))
            self.assertEqual(_held(n), n.state.supply())

    def test_bond_joins_at_next_boundary_plus_delay(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db"); u = USERS[0]
            _advance(n, 1, [_tx(u, 120, 1, kind="bond")])         # h=1
            self.assertEqual(n.state.stake(u[0]), 120)
            _advance(n, 3)                                        # h=4: boundary, scheduled for 6
            self.assertNotIn(u[0], n.validator_set_at(5))
            self.assertEqual(n.validator_set_at(6)[u[0]], 120)
            self.assertEqual(_held(n), n.state.supply())
            _advance(n, 2)                                        # h=6 proposed under the new set
            self.assertIn(u[0], n.validators)

    def test_entry_cap_defers_a_blocking_newcomer(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db"); u = USERS[0]
            _advance(n, 1, [_tx(u, 500 * PEB, 1, kind="bond")])   # would be > 1/3 of the new total
            _advance(n, 3)
            self.assertNotIn(u[0], n.validator_set_at(6), "newcomer alone may not hold a blocking third")
            # incumbents bond more over time; once the newcomer is < 1/3 of the total it is admitted
            for i, v in enumerate(VALS):
                _advance(n, 1, [_tx(v, 400 * PEB, 1, kind="bond")])
            while n.height() % P.epoch != 0: _advance(n)
            self.assertIn(u[0], n.validator_set_at(n.height() + P.delay))

    def test_min_bond_and_dust(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db")
            self.assertIsNotNone(n.block_error(_block(n, [_tx(USERS[0], 99, 1, kind="bond")])))
            self.assertIsNotNone(n.block_error(_block(n, [_tx(VALS[0], 50, 1, kind="unbond")])))  # leaves 50
            self.assertIsNotNone(n.block_error(_block(n, [_tx(VALS[0], 101, 1, kind="unbond")])))
            self.assertIsNotNone(n.block_error(_block(n, [_tx(USERS[0], 200, 1, kind="bond", to=VALS[0][0])])))
            self.assertIsNone(n.block_error(_block(n, [_tx(VALS[0], 100, 1, kind="unbond")])))

    def test_unbond_leaves_set_and_releases_after_delay(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db"); v = max(VALS, key=lambda k: k[0])   # never the test proposer
            bal0 = n.state.balance(v[0])
            _advance(n, 1, [_tx(v, 100, 1, kind="unbond")])       # h=1, release at 1+8=9
            self.assertEqual(n.state.stake(v[0]), 0)
            self.assertEqual(adm.unbonding_total(n.state), 100)
            self.assertEqual(_held(n), n.state.supply())
            _advance(n, 3)                                        # h=4 boundary
            self.assertNotIn(v[0], n.validator_set_at(6))
            self.assertIn(v[0], n.validator_set_at(5), "voting power ends only at the transition")
            _advance(n, 4)                                        # h=8: not yet released
            self.assertEqual(n.state.balance(v[0]), bal0)
            _advance(n, 1)                                        # h=9: released
            self.assertEqual(n.state.balance(v[0]), bal0 + 100)
            self.assertEqual(adm.unbonding_total(n.state), 0)
            self.assertEqual(_held(n), n.state.supply())

    def test_selection_never_empties_the_set(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db")
            for v in VALS:
                _advance(n, 1, [_tx(v, 100, 1, kind="unbond")])
            while n.height() % P.epoch != 0: _advance(n)
            _advance(n, P.delay + 1)
            self.assertEqual(set(n.validators), {v[0] for v in VALS})

    def test_max_validators_ranking_is_deterministic(self):
        p = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=5, unbond_delay=8, evidence_max_age=2)
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db", admission=p)
            _advance(n, 1, [_tx(USERS[0], 110, 1, kind="bond")])
            _advance(n, 1, [_tx(USERS[1], 120, 1, kind="bond")])
            _advance(n, 2)
            s = n.validator_set_at(6)
            # ranked top 5: u1 (120), u0 (110), then the three lowest-address genesis validators
            # (stake ties broken by address). Entry cap: u1 enters (360 < 420); u0 would make the
            # entering stake 230 of 530 (>= 1/3), so u0 waits for a later epoch.
            vs = sorted(v[0] for v in VALS)
            self.assertEqual(s, {vs[0]: 100, vs[1]: 100, vs[2]: 100, USERS[1][0]: 120})

    def test_two_nodes_agree_and_restart_keeps_history(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = _node(d, "a.db"), _node(d, "b.db")
            plan = {1: [_tx(USERS[0], 120, 1, kind="bond")], 2: [_tx(VALS[3], 100, 1, kind="unbond")]}
            for h in range(1, 14):
                blk = _block(a, plan.get(h, []))
                a.apply_block(blk)
                b.apply_block(Block(blk.height, blk.parent_root, blk.proposer, blk.reward, blk.txs))
                self.assertEqual(a.state.root(), b.state.root())
            self.assertEqual(a._meta("vset_transitions"), b._meta("vset_transitions"))
            hist = a._meta("vset_transitions"); a.db.close()
            r = Node(os.path.join(d, "a.db"), {}, reg)                # restart: params + history persist
            self.assertEqual(r.admission, P)
            self.assertEqual(r._meta("vset_transitions"), hist)
            self.assertEqual(r.validators, r.validator_set_at(r.height() + 1))
            self.assertTrue(r.recover_and_verify())


class TestSyncAcrossOnChainTransition(unittest.TestCase):
    """A fresh node learns the set changes FROM THE CHAIN as it syncs, and verifies each certificate
    against the set in force at that height; a certificate from the outgoing set is refused."""
    KEYS = {k[0]: k for k in VALS + USERS}

    def _cert(self, h, bid, signers, chain):
        out = []
        for a in signers:
            k = self.KEYS[a]
            out.append({"h": h, "r": 0, "s": PRECOMMIT, "b": bid, "v": a, "pk": k[1].hex(),
                        "sig": reg.sign(SUITE, "vote", k[2], vote_bytes(h, 0, PRECOMMIT, bid, chain)).hex()})
        return out

    def test_sync(self):
        with tempfile.TemporaryDirectory() as d:
            src = _node(d, "src.db")
            plan = {1: [_tx(USERS[0], 120, 1, kind="bond")], 2: [_tx(VALS[3], 100, 1, kind="unbond")]}
            items = []
            for h in range(1, 11):
                blk = _block(src, plan.get(h, []))
                pre = Block(blk.height, blk.parent_root, blk.proposer, blk.reward, blk.txs)
                bid = block_id(pre)
                items.append((pre, self._cert(h, bid, list(src.validator_set_at(h)), src.chain_id)))
                src.apply_block(blk)
            self.assertIn(USERS[0][0], src.validator_set_at(6)); self.assertNotIn(VALS[3][0], src.validator_set_at(6))
            dst = _node(d, "dst.db")
            n = incremental_sync(dst, iter(items), dst.validator_set_at, reg)
            self.assertEqual(n, 10)
            self.assertEqual(dst.state.root(), src.state.root())
            # an outgoing-set certificate for a post-transition height is refused
            blk7 = items[6][0]
            signers = [VALS[1][0], VALS[2][0], VALS[3][0]]            # >2/3 of the OLD set only
            old = self._cert(7, block_id(blk7), signers, dst.chain_id)
            self.assertTrue(verify_finality_cert(7, block_id(blk7), old, dst.validator_set_at(5), reg, dst.chain_id))
            self.assertFalse(verify_finality_cert(7, block_id(blk7), old, dst.validator_set_at(7), reg, dst.chain_id))


class TestLiveAdmission(unittest.TestCase):
    """4 genesis validators + 1 full node over the real network stack. The full node bonds and is
    admitted by the chain; genesis validator v3 unbonds and is removed by the chain. Nothing outside
    the chain tells any node about either change."""
    def test_live(self):
        p = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60, evidence_max_age=30)
        keys = VALS + [USERS[2]]
        ports = [7860 + i for i in range(5)]

        async def go(d):
            cvs = []
            for i, k in enumerate(keys):
                n = _node(d, f"n{i}.db", admission=p)
                boot = [("127.0.0.1", ports[j]) for j in range(i)]
                cvs.append(ConsensusValidator(n, k[0], k[1], k[2], n.validator_set_at(1),
                                              "127.0.0.1", ports[i], boot, reg))
            joiner, leaver = keys[4], keys[3]
            CHAIN["cur"] = cvs[0].node.chain_id
            bond = _tx(joiner, 120, 1, kind="bond"); unb = _tx(leaver, 100, 1, kind="unbond")
            for cv in cvs:
                cv.mempool[(bond.frm, bond.nonce)] = bond; cv.mempool[(unb.frm, unb.nonce)] = unb
            await asyncio.gather(*(cv.serve(25.0) for cv in cvs))
            return cvs

        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d))
            hs = [cv.node.height() for cv in cvs]
            tip = min(hs)
            self.assertGreater(tip, 60, f"chain kept finalizing across the transition: {hs}")
            roots = {cv.node.state.root() for cv in cvs if cv.node.height() == max(hs)}
            self.assertEqual(len(roots), 1)
            hist = cvs[0].node._meta("vset_transitions")
            self.assertTrue(all(cv.node._meta("vset_transitions")[:2] == hist[:2] for cv in cvs))
            after = cvs[0].node.validator_set_at(tip)
            self.assertIn(keys[4][0], after, "joiner admitted by the chain")
            self.assertNotIn(keys[3][0], after, "leaver removed by the chain")
            self.assertGreater(cvs[4].stats.get("precommits", 0), 0, "joiner votes in consensus")
            for cv in cvs:
                self.assertEqual(cv.stats.get("apply_fail", 0), 0)
                self.assertEqual(cv.stats.get("prop_invalid", 0), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
