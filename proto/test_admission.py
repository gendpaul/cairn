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
    return Block(h, n.stored_root(), sorted(n.validator_set_at(h))[0], n.policy.permitted_reward(h), list(txs),
                 time=n.next_block_time())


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
                    dict(max_validators=0), dict(unbond_delay=5), dict(max_unbonding=0),
                    dict(max_candidates=9), dict(max_candidates=10)]:   # must exceed max_validators (10)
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
            # incumbents bond more over time; once the newcomer is < 1/3 of the total it is admitted.
            # Changed with V-103: the incumbents' increases now count toward the same entry cap, so
            # their weight grows by less than half the total per boundary, and the newcomer is
            # admitted only after several boundaries (it used to be admitted at the first one).
            for i, v in enumerate(VALS):
                _advance(n, 1, [_tx(v, 400 * PEB, 1, kind="bond")])
            boundaries = 0
            while u[0] not in n.validator_set_at(n.height() + P.delay):
                _advance(n); boundaries += n.height() % P.epoch == 0
                self.assertLess(boundaries, 200)
                if n.height() % P.epoch == 0:
                    s = n.validator_set_at(n.height() + P.delay)
                    self.assertTrue(all(w <= n.state.stake(a) for a, w in s.items()), "weight never above stake")
            self.assertGreater(boundaries, 3, "the incumbents' 1,600 CRN could not all count at once")
            s = n.validator_set_at(n.height() + P.delay)
            self.assertEqual(s[u[0]], 500 * PEB)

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
            sched = adm.schedule(n.state)
            adm.end_block(n.state, 1, P, removed=set(n.validators))  # every member removed at once
            self.assertEqual(adm.schedule(n.state), sched, "an empty set never replaces one")

    def test_exit_limit(self):                                      # V-085
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db"); vs = sorted(VALS, key=lambda k: k[0]); u = USERS[0]
            # h=1: 100 of the set's 400 leaves (below a third); vs0 also bonds 200 above its weight
            _advance(n, 1, [_tx(vs[3], 100, 1, kind="unbond"), _tx(vs[0], 200, 1, kind="bond")])
            err = n.block_error(_block(n, [_tx(vs[2], 100, 1, kind="unbond")]))
            self.assertIn("exit limit", err); self.assertIn("33 can still leave before height 5", err)
            self.assertIn("this unbond takes 100 out of the set", err)
            # stake bonded above the set weight since the boundary leaves freely; below it, it does not
            self.assertIsNone(n.block_error(_block(n, [_tx(vs[0], 200, 2, kind="unbond")])))
            _advance(n, 1, [_tx(vs[0], 200, 2, kind="unbond")])
            self.assertIn("exit limit", n.block_error(_block(n, [_tx(vs[0], 100, 3, kind="unbond")])))
            while n.height() % P.epoch != 0: _advance(n)            # h=4: the set without vs3 is scheduled
            self.assertEqual(set(n.validator_set_at(n.height() + P.delay)), {v[0] for v in vs[:3]})
            # a new window, but three equal validators: none may take a third of the set with it
            self.assertIn("exit limit", n.block_error(_block(n, [_tx(vs[2], 100, 1, kind="unbond")])))
            # a newcomer makes room: the next set has 400 again, so one more may leave in the next window
            _advance(n, 1, [_tx(u, 100, 1, kind="bond")])
            while n.height() % P.epoch != 0: _advance(n)            # h=8
            self.assertIn(u[0], n.validator_set_at(n.height() + P.delay))
            self.assertIsNone(n.block_error(_block(n, [_tx(vs[2], 100, 1, kind="unbond")])))
            self.assertEqual(_held(n), n.state.supply())

    def test_last_stake_cannot_leave(self):                         # V-085
        with tempfile.TemporaryDirectory() as d:
            v = VALS[0]; gen = [(v[0], 1_000 * PEB, 1_000)]
            n = Node(os.path.join(d, "s.db"), {v[0]: 1_000}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
            n.genesis(gen, admission=P); CHAIN["cur"] = n.chain_id
            self.assertIn("exit limit", n.block_error(_block(n, [_tx(v, 1_000, 1, kind="unbond")])))
            self.assertIn("exit limit", n.block_error(_block(n, [_tx(v, 334, 1, kind="unbond")])))
            _advance(n, 1, [_tx(v, 333, 1, kind="unbond")])          # just under a third
            self.assertIn("0 can still leave", n.block_error(_block(n, [_tx(v, 100, 2, kind="unbond")])))
            for _ in range(6):                                       # later windows: a third of what is left
                while n.height() % P.epoch != 0: _advance(n)
                _advance(n, 1)
                room = adm.exit_room(n.state, n.height() + 1, P)[0]
                if n.state.stake(v[0]) - room < P.min_bond: room = n.state.stake(v[0]) - P.min_bond
                if room < P.min_bond: break
                _advance(n, 1, [_tx(v, room, n.state._get_acct(v[0])["nonce"] + 1, kind="unbond")])
            left = n.state.stake(v[0])
            self.assertGreaterEqual(left, P.min_bond, "the sole validator never withdraws everything")
            self.assertIn("exit limit", n.block_error(_block(n, [_tx(v, left, n.state._get_acct(v[0])["nonce"] + 1, kind="unbond")])))
            self.assertEqual(set(n.validators), {v[0]})

    def test_full_set_is_not_taken_over_at_once(self):              # V-085
        p = AdmissionParams(**{**P.to_dict(), "max_validators": 4})
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "f.db", admission=p); vs = sorted(v[0] for v in VALS)
            _advance(n, 1, [_tx(u, 120, 1, kind="bond") for u in USERS])   # each outranks every validator
            while n.height() % p.epoch != 0: _advance(n)
            s = n.validator_set_at(n.height() + p.delay)
            # one newcomer takes the lowest member's place (360 < 420); a second would make the entering
            # stake 240 of 440. Before V-085 the three outbidders displaced three members, were then
            # refused by the cap, and the set fell to vs0 alone.
            first = min(u[0] for u in USERS)
            self.assertEqual(s, {vs[0]: 100, vs[1]: 100, vs[2]: 100, first: 120})

    def test_max_validators_ranking_is_deterministic(self):
        p = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=5, unbond_delay=8, evidence_max_age=2)
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "a.db", admission=p)
            _advance(n, 1, [_tx(USERS[0], 110, 1, kind="bond")])
            _advance(n, 1, [_tx(USERS[1], 120, 1, kind="bond")])
            _advance(n, 2)
            s = n.validator_set_at(6)
            # u1 (120) fills the fifth place (entering 360 < 420). u0 (110) outranks the lowest member
            # (the highest-address genesis validator), but taking its place would make the entering stake
            # 230 of 530 (>= 1/3), so u0 waits and that member stays (V-085: it used to be dropped anyway).
            vs = sorted(v[0] for v in VALS)
            self.assertEqual(s, {vs[0]: 100, vs[1]: 100, vs[2]: 100, vs[3]: 100, USERS[1][0]: 120})

    def test_two_nodes_agree_and_restart_keeps_history(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = _node(d, "a.db"), _node(d, "b.db")
            plan = {1: [_tx(USERS[0], 120, 1, kind="bond")], 2: [_tx(VALS[3], 100, 1, kind="unbond")]}
            for h in range(1, 14):
                blk = _block(a, plan.get(h, []))
                a.apply_block(blk)
                b.apply_block(Block(blk.height, blk.parent_root, blk.proposer, blk.reward, blk.txs, time=blk.time))
                self.assertEqual(a.state.root(), b.state.root())
            self.assertEqual(a._meta("vset_transitions"), b._meta("vset_transitions"))
            hist = a._meta("vset_transitions"); a.db.close()
            r = Node(os.path.join(d, "a.db"), {}, reg)                # restart: params + history persist
            self.assertEqual(r.admission, P)
            self.assertEqual(r._meta("vset_transitions"), hist)
            self.assertEqual(r.validators, r.validator_set_at(r.height() + 1))
            self.assertTrue(r.recover_and_verify())


class TestWithdrawalQueue(unittest.TestCase):
    """The withdrawal queue costs bounded work per block, whatever its size, and keeps its meaning."""
    def _rich(self, d, n_users=0, p=P):
        """A chain where USERS[0] and `n_users` extra accounts each have 10,000 bonded."""
        extra = [(address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(n_users))]
        gen = GENESIS + [(e[0], 1000 * PEB, 0) for e in extra]
        n = Node(os.path.join(d, "q.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
        n.genesis(gen, admission=p); CHAIN["cur"] = n.chain_id
        _advance(n, 1, [_tx(u, 10_000, 1, kind="bond") for u in [USERS[0]] + extra])
        return n, extra

    def test_minimum_size_and_per_account_cap(self):
        with tempfile.TemporaryDirectory() as d:
            n, _ = self._rich(d); u = USERS[0]; nonce = 2
            self.assertIn("unbond below min_bond", n.block_error(_block(n, [_tx(u, 99, nonce, kind="unbond")])))
            for i in range(6):                                   # h=2..7: six entries
                _advance(n, 1, [_tx(u, 100, nonce, kind="unbond")]); nonce += 1
            # h=8: two unbonds in ONE block merge into the 7th entry (the second is not refused by the cap)
            _advance(n, 1, [_tx(u, 100, nonce, kind="unbond"), _tx(u, 200, nonce + 1, kind="unbond")]); nonce += 2
            mine = adm.unbonding_of(n.state, u[0])
            self.assertEqual(len(mine), 7); self.assertEqual(mine[-1], [8 + P.unbond_delay, 300])
            err = n.block_error(_block(n, [_tx(u, 100, nonce, kind="unbond")]))   # h=9: an 8th is refused
            self.assertIn("too many pending withdrawals (7); wait for one to be released (next at height 10)", err)
            _advance(n, 1); _advance(n, 1)                      # h=10 releases the oldest
            self.assertEqual(len(adm.unbonding_of(n.state, u[0])), 6)
            self.assertIsNone(n.block_error(_block(n, [_tx(u, 100, nonce, kind="unbond")])))
            # withdrawing everything is allowed even when it is below min_bond
            p2 = AdmissionParams(**{**P.to_dict(), "min_bond": 100})
            left = n.state.stake(u[0]); self.assertGreaterEqual(left, p2.min_bond)
            self.assertIsNone(n.block_error(_block(n, [_tx(u, left, nonce, kind="unbond")])))
            self.assertEqual(_held(n), n.state.supply())

    def test_work_per_block_is_bounded(self):
        with tempfile.TemporaryDirectory() as d:
            n, extra = self._rich(d, n_users=40)
            n.state.drain_dirty()
            _advance(n, 1, [_tx(e, 10_000, 2, kind="unbond") for e in extra])
            self.assertEqual(adm.unbonding_total(n.state), 40 * 10_000)
            touched = []
            for _ in range(5):                                   # ordinary blocks: the queue is not read
                blk = _block(n); n.check_block(blk)
                from .consensus_min import execute_block, overlay
                t = overlay(n.state); execute_block(reg, t, blk, set(n.validator_set_at(blk.height)), n.policy, n.admission)
                touched.append(len(t.t._w)); _advance(n, 1)
            self.assertLessEqual(max(touched), 6, touched)
            rel = adm.unbonding_of(n.state, extra[0][0])[0][0]
            while n.height() < rel - 1: _advance(n)
            bal = n.state.balance(extra[0][0]); _advance(n)      # the release block
            self.assertEqual(n.state.balance(extra[0][0]), bal + 10_000)
            self.assertEqual(adm.unbonding_total(n.state), 0)
            self.assertEqual(_held(n), n.state.supply())

    def test_no_leftover_keys(self):
        with tempfile.TemporaryDirectory() as d:
            n, _ = self._rich(d); u = USERS[0]; nonce = 2
            for i in range(60):
                _advance(n, 1, [_tx(u, 100, nonce, kind="unbond")] if i % 3 == 0 else []); nonce += i % 3 == 0
            # V-104: the queue is a ring of per-block batches (2 * unbond_delay slots) instead of a ring
            # of unbond_delay release-height slots; the bound is what this test keeps checking
            slots = [k for k in n.state.t.leaves() if k.startswith(adm.K_UNB_B)]
            self.assertLessEqual(len(slots), 2 * P.unbond_delay, "ring slots are reused")
            self.assertEqual(adm.unbonding_total(n.state), sum(a for _r, a in adm.unbonding_of(n.state, u[0])))

    def test_matches_a_simple_model(self):
        """Random bonds, unbonds and slashes over 150 blocks, against a plain list with the old meaning."""
        import random
        rnd = random.Random(7)
        with tempfile.TemporaryDirectory() as d:
            n, extra = self._rich(d, n_users=5); accts = [USERS[0]] + extra
            nonce = {a[0]: 2 for a in accts}
            gv = {v[0] for v in VALS}
            def blockof(txs):                                    # proposer: always a genesis validator, so
                h = n.height() + 1                               # rewards and fees never reach the model's accounts
                prop = min(a for a in n.validator_set_at(h) if a in gv)
                return Block(h, n.stored_root(), prop, n.policy.permitted_reward(h), list(txs),
                             time=n.next_block_time())
            model_q = []; model_stake = {a[0]: 10_000 for a in accts}; model_bal = {a[0]: n.state.balance(a[0]) for a in accts}
            for _ in range(150):
                h = n.height() + 1; txs = []
                for a in rnd.sample(accts, 2):
                    k = rnd.choice(["bond", "unbond", "unbond"])
                    amt = rnd.choice([100, 150, 400, model_stake[a[0]]])
                    tx = _tx(a, amt, nonce[a[0]], kind=k)
                    if n.block_error(blockof(txs + [tx])) is None:
                        txs.append(tx); nonce[a[0]] += 1
                        if k == "bond": model_stake[a[0]] += amt; model_bal[a[0]] -= amt
                        else:
                            model_stake[a[0]] -= amt
                            for e in model_q:
                                if e[0] == h + P.unbond_delay and e[1] == a[0]: e[2] += amt; break
                            else: model_q.append([h + P.unbond_delay, a[0], amt])
                n.apply_block(blockof(txs))
                if rnd.random() < 0.1:                           # slash someone directly (the rule itself is tested elsewhere)
                    v = rnd.choice(accts)[0]; amt = rnd.randint(1, 3000)
                    left = amt - min(amt, model_stake[v]); model_stake[v] -= min(amt, model_stake[v])
                    for e in sorted([e for e in model_q if e[1] == v], key=lambda e: -e[0]):
                        t = min(left, e[2]); e[2] -= t; left -= t
                    model_q = [e for e in model_q if e[2] > 0]
                    adm.burn_bonded(n.state, v, amt, P); n._commit_block(n.height(), n.state.root())
                for e in [e for e in model_q if e[0] <= n.height()]:
                    model_bal[e[1]] += e[2]
                model_q = [e for e in model_q if e[0] > n.height()]
                for a in accts:
                    self.assertEqual((n.state.stake(a[0]), n.state.balance(a[0])), (model_stake[a[0]], model_bal[a[0]]))
                    self.assertEqual(adm.unbonding_of(n.state, a[0]),
                                     sorted([[r, x] for r, v, x in model_q if v == a[0]]))
                self.assertEqual(_held(n), n.state.supply())

    def test_candidate_list_is_bounded(self):
        # Changed with the candidate-list fix (fuzz finding): this test used to expect a bond of 150 to
        # push the genesis validator with the highest address (100) out of the list. Members of the
        # scheduled set are no longer pushed out; the smallest candidate OUTSIDE the set is.
        p = AdmissionParams(**{**P.to_dict(), "max_validators": 4, "max_candidates": 5})
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "c.db", admission=p)                    # 4 genesis validators, 100 each
            _advance(n, 1, [_tx(USERS[0], 300, 1, kind="bond")])  # 5th: list now full
            self.assertIn("candidate list full (5): need more than 300",
                          n.block_error(_block(n, [_tx(USERS[1], 150, 1, kind="bond")])))
            _advance(n, 1, [_tx(USERS[1], 400, 1, kind="bond")])  # outbids the smallest non-member
            c = adm.candidates(n.state); self.assertEqual(len(c), 5); self.assertIn(USERS[1][0], c)
            self.assertEqual(set(c), {v[0] for v in VALS} | {USERS[1][0]})
            gone = USERS[0]
            self.assertEqual(n.state.stake(gone[0]), 300, "it keeps its stake")
            self.assertIsNone(n.block_error(_block(n, [_tx(gone, 300, 2, kind="unbond")])), "and can withdraw it")
            self.assertEqual(_held(n), n.state.supply())

    def test_bonds_cannot_push_the_set_out_of_the_candidate_list(self):
        # Fuzz finding (proto.fuzz_stateful, AdmissionMachine): newcomers outbid the validators in a
        # full candidate list, pushed every one of them out, and at the next boundary select() found no
        # incumbent and took the newcomers as the whole set, bypassing the entry cap (V-085).
        p = AdmissionParams(**{**P.to_dict(), "max_validators": 4, "max_candidates": 5})
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "p.db", admission=p)                    # 4 genesis validators, 100 each
            _advance(n, 1, [_tx(USERS[0], 300, 1, kind="bond")])  # list full
            _advance(n, 1, [_tx(USERS[1], 400, 1, kind="bond")])
            _advance(n, 1, [_tx(USERS[2], 500, 1, kind="bond")])
            vals = {v[0] for v in VALS}
            self.assertTrue(vals <= set(adm.candidates(n.state)), "no validator was pushed out")
            while n.height() % p.epoch != 0: _advance(n)
            s = n.validator_set_at(n.height() + p.delay)
            self.assertEqual(s, {v: 100 for v in vals}, "500 entering a set of 400 is over the cap: deferred")
            self.assertEqual(_held(n), n.state.supply())

    def test_genesis_respects_the_cap(self):
        p = AdmissionParams(**{**P.to_dict(), "max_validators": 2, "max_candidates": 3})
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "g.db", admission=p)
            self.assertEqual(len(adm.candidates(n.state)), 3)


class TestCandidateListUnit(unittest.TestCase):
    """The candidate-list rule on a bare State (deterministic regressions of fuzz findings)."""
    U = [k[0] for k in USERS]

    def _state(self, p, stakes):
        from .txmodel import State
        s = State()
        for a, st in stakes: s.credit_genesis(a, 10_000, st)
        adm.genesis_set(s, p, "cairn-test", "candidate list unit test")
        return s

    def _run_to(self, s, p, h0, h1):
        for h in range(h0, h1 + 1): adm.end_block(s, h, p)

    def test_sole_validator_is_not_replaced_at_once(self):
        # the shrunk fuzz case: one validator; a newcomer that outbids it used to push it out of the
        # full list, and the next boundary scheduled the newcomer alone (1000 of 1000 entering)
        p = AdmissionParams(epoch=2, delay=1, min_bond=100, max_validators=1, max_candidates=2,
                            unbond_delay=6, evidence_max_age=2, commit_every=10**6).validate()
        v = VALS[0][0]; a, b = self.U[0], self.U[1]
        s = self._state(p, [(v, 100), (a, 0), (b, 0)])
        adm.apply_bond(s, a, 150, 1, 0, v, p)                   # list full: [v, a]
        adm.apply_bond(s, b, 1000, 1, 0, v, p)                  # takes a's place, not v's
        self.assertEqual(adm.candidates(s), sorted([v, b]))
        self._run_to(s, p, 1, 2)
        self.assertEqual(adm.schedule(s)[-1][1], {v: 100}, "1000 entering a set of 100 is deferred")
        with self.assertRaises(adm.AdmissionError):              # a then cannot outbid b
            adm.apply_bond(s, a, 1, 2, 0, v, p)

    def test_tombstoned_candidate_gives_way_first(self):
        # the second shrunk fuzz case: a tombstoned validator kept its place in a full list and the bond
        # pushed out the other validator instead (then the whole set was replaced)
        p = AdmissionParams(epoch=3, delay=1, min_bond=100, max_validators=2, max_candidates=3,
                            unbond_delay=6, evidence_max_age=1, commit_every=10**6).validate()
        x, y = VALS[0][0], VALS[1][0]; c, d = self.U[0], self.U[1]
        s = self._state(p, [(x, 150), (y, 120), (c, 100), (d, 0)])
        self.assertEqual(adm.schedule(s), [[1, {x: 150, y: 120}]])
        self.assertEqual(len(adm.candidates(s)), 3)
        adm._set_jail(s, x, 2, 1)                                # x double-signed: tombstoned
        adm.end_block(s, 2, p, removed={x})
        adm.apply_bond(s, d, 100, 1, 0, x, p)                    # outbids nobody, but x is dead
        self.assertEqual(adm.candidates(s), sorted([y, c, d]))
        adm.end_block(s, 3, p)
        new = adm.schedule(s)[-1][1]
        self.assertIn(y, new, "the incumbent stays")
        self.assertLess(sum(w for k, w in new.items() if k != y) * 3, sum(new.values()))

    def test_list_full_of_validators_is_impossible(self):
        with self.assertRaises(ValueError):
            AdmissionParams(max_validators=4, max_candidates=4).validate()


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
                pre = Block(blk.height, blk.parent_root, blk.proposer, blk.reward, blk.txs, time=blk.time)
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
