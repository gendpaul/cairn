"""
proto.test_vset_history — validator-set history storage for mainnet-length windows (residual of V-080).
Run: python -m proto.test_vset_history

The state used to keep the validator-set history (and the V-094 consensus-key maps) as ONE trie value
each, rewritten whole at every set change, and the node mirrored it into one meta value holding the
whole history since genesis. With a 21-day evidence window that value passed the trie's 1 MiB value
limit after about 80 epochs (a chain halt), and every change rewrote megabytes. Now each scheduled
set is written once, in a ring of slots (proto.admission, "validator-set history"), and the node keeps
one table row per change.

Covers: identical answers to the old storage (kept here as the model) on random histories, including
ring wrap-around; bytes written per set change that do not grow with the history; restart, snapshot
(from_snapshot), migration of an old node database, refusal of an old-format state; the wallet's
read-only view; and a live 4-validator chain with a 21-day unbonding delay (ports 9700-9704).
"""
import asyncio, hashlib, json, os, random, sqlite3, tempfile, unittest
from . import admission as adm
from . import codec
from .admission import AdmissionParams
from .bft_net import ConsensusValidator
from .consensus_min import Block, Tx, sign_tx
from .crypto_core import SuiteRegistry, address, address_from_hash
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .p2p import tx_to_dict
from .txmodel import State

reg = SuiteRegistry()


def _addr(i, salt=b"a"):
    return address_from_hash(SUITE, hashlib.sha384(salt + str(i).encode()).digest()[:32])


class OldHistory:
    """The storage before this change, as a model: one list per history, pruned to the horizon and
    rewritten whole at every change (proto.admission.end_block before)."""
    def __init__(self, first_set, first_keys):
        self.sched = [[1, first_set]]; self.ks = [[1, first_keys]] if first_keys else []

    @staticmethod
    def at(lst, h):
        hit = None
        for eff, s in lst:
            if eff <= h: hit = s
        return hit

    def end_block(self, new, keys, height, p):
        horizon = height - max(p.evidence_max_age, p.commit_lag)
        if new != self.sched[-1][1]:
            first = max([i for i, e in enumerate(self.sched) if e[0] <= horizon], default=0)
            self.sched = self.sched[first:] + [[height + p.delay, new]]
        if keys != (self.ks[-1][1] if self.ks else {}):
            first = max([i for i, e in enumerate(self.ks) if e[0] <= horizon], default=0)
            self.ks = self.ks[first:] + [[height + p.delay, keys]]


def _genesis_state(p, holders, rnd):
    st = State()
    for a in holders: st.credit_genesis(a, 0, rnd.randrange(p.min_bond, 4 * p.min_bond))
    return st


class TestModelEquivalence(unittest.TestCase):
    """Random histories: the ring answers set_at / keys_at / schedule exactly as the old list did, for
    every height around the window, while the ring wraps many times (small windows)."""
    def _run(self, seed):
        rnd = random.Random(seed)
        epoch = rnd.randint(2, 6); delay = rnd.randint(1, epoch - 1); ema = rnd.randint(1, 15)
        lag = rnd.randint(1, 3); mv = rnd.randint(3, 6)
        p = AdmissionParams(epoch=epoch, delay=delay, min_bond=100, max_validators=mv, max_candidates=mv + 6,
                            unbond_delay=epoch + delay + ema, evidence_max_age=ema, commit_lag=lag).validate()
        holders = [_addr(i, b"m%d" % seed) for i in range(mv + 5)]
        keys = [_addr(i, b"k%d" % seed) for i in range(40)]
        st = _genesis_state(p, holders, rnd)
        for a in holders[:2]: adm.set_genesis_key(st, a, rnd.choice(keys))
        first = adm.genesis_set(st, p, "cairn-dev", "model test")
        model = OldHistory(first, adm._set_keys(st, first))
        wraps = 0
        for h in range(1, 520):                                     # RC8: longer (fewer set changes without W-1)
            for _ in range(rnd.randint(0, 2)):                      # stake changes (incl. leaving the race)
                a = rnd.choice(holders); acct = st._get_acct(a)
                acct["stake"] = rnd.choice([0, rnd.randrange(p.min_bond, 5 * p.min_bond)]); st._put_acct(a, acct)
            if rnd.random() < 0.3:                                  # a key registration or rotation
                a = rnd.choice(holders); st._w(adm.K_CKEY + a.encode(), codec.encode(rnd.choice(keys + [a])))
            cur = model.sched[-1][1]
            removed = set(rnd.sample(sorted(cur), 1)) if h % epoch and rnd.random() < 0.25 and len(cur) > 1 else set()
            rest = sorted(a for a in cur if a not in removed)
            if (h % epoch == 0 or removed) and not any(st._get_acct(a)["stake"] >= p.min_bond for a in rest):
                # RC8 (W-1): no eligible member left would halt the chain; this test is about storage,
                # so one member gets stake back and the history goes on (same random draws as before)
                acct = st._get_acct(rest[0]); acct["stake"] = (1 + h % 4) * p.min_bond; st._put_acct(rest[0], acct)
            if h % epoch == 0 or removed:
                new = adm.select(st, cur, p) if h % epoch == 0 else {a: w for a, w in cur.items() if a not in removed}
                if new: model.end_block(new, adm._set_keys(st, new), h, p)
            adm.end_block(st, h, p, removed)
            self.assertIsNone(adm.halted(st))
            self.assertEqual(adm.schedule(st), model.sched, f"seed {seed} h {h}")
            self.assertEqual(adm.key_schedule(st), model.ks, f"seed {seed} h {h}")
            self.assertEqual(adm.latest_set(st), model.sched[-1][1])
            for q in range(h - ema - lag - 3, h + delay + 3):
                want = OldHistory.at(model.sched, q)
                if want is None:
                    with self.assertRaises(adm.AdmissionError): adm.set_at(st, q)
                else:
                    self.assertEqual(adm.set_at(st, q), want, f"seed {seed} h {h} q {q}")
                self.assertEqual(adm.keys_at(st, q), OldHistory.at(model.ks, q) or {}, f"seed {seed} h {h} q {q}")
            nxt, lo, R = adm._hist_head(st, adm.H_VSET)
            self.assertEqual(R, max(ema, lag) + delay + 1)
            self.assertLessEqual(nxt - lo, R)
            wraps = nxt // R
        return wraps

    def test_random_histories(self):
        wraps = [self._run(seed) for seed in range(12)]
        self.assertGreater(min(wraps), 3, f"the ring wrapped in every run: {wraps}")

    def test_entries_must_rise(self):
        st = State(); p = AdmissionParams()
        adm._hist_append(st, adm.H_VSET, 5, {"a": 1}, 0, p)
        with self.assertRaises(adm.AdmissionError): adm._hist_append(st, adm.H_VSET, 5, {"a": 2}, 0, p)


class TestBoundedWrites(unittest.TestCase):
    """With a mainnet-length window (nothing ever leaves it here), the bytes written by an end_block
    that schedules a new set and key map stay the same however long the history grows."""
    def test_bytes_per_change_do_not_grow(self):
        p = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=50, max_candidates=60,
                            unbond_delay=1_000_000, evidence_max_age=1_000_000 - 12).validate()
        rnd = random.Random(5)
        vals = [_addr(i, b"bw") for i in range(50)]
        st = _genesis_state(p, vals, rnd)
        for i, v in enumerate(vals): adm.set_genesis_key(st, v, _addr(i, b"bwk"))
        first = adm.genesis_set(st, p, "cairn-dev", "bounded writes")
        model = OldHistory(first, adm._set_keys(st, first))
        sizes, old_sizes = [], []
        for e in range(1, 301):
            v = rnd.choice(vals); a = st._get_acct(v); a["stake"] += 1; st._put_acct(v, a)
            k = rnd.choice(vals); st._w(adm.K_CKEY + k.encode(), codec.encode(_addr(e, k.encode())))
            st.drain_dirty()
            cur = model.sched[-1][1]; new = adm.select(st, cur, p)
            model.end_block(new, adm._set_keys(st, new), e * p.epoch, p)
            adm.end_block(st, e * p.epoch, p)
            d = st.drain_dirty()
            self.assertIn(adm.H_VSET + b":head", d); self.assertIn(adm.H_VKEYS + b":head", d)
            sizes.append(sum(len(x) + len(y) for x, y in d.items()))
            old_sizes.append(len(codec.encode(model.sched)) + len(codec.encode(model.ks)))
        self.assertEqual(len(adm.schedule(st)), 301, "the whole history is inside the window")
        self.assertLessEqual(max(sizes[10:]), max(sizes[:10]) + 64,
                             f"bytes per change: first {sizes[:3]}, last {sizes[-3:]}")
        self.assertGreater(old_sizes[-1], 100 * old_sizes[0], "the old storage grew with the history")
        print(f"    bytes written per set change: new {sizes[0]} -> {sizes[-1]}; "
              f"old {old_sizes[0]} -> {old_sizes[-1]} (300 epochs, 50 validators)")


# ---- node level ----
P = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=4 + 2 + 6,
                    evidence_max_age=6, commit_every=10**6)


def _keys(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk, sk))
    return out

VALS = _keys(4); USERS = _keys(3); CKS = _keys(8)
GEN = [(v[0], 1_000 * PEB, 100) for v in VALS] + [(u[0], 1_000 * PEB, 0) for u in USERS]
GSUP = sum(b + s for _, b, s in GEN)


def _node(path, p=P):
    n = Node(path, {}, reg, policy=ScheduleGPolicy(GSUP))
    n.genesis(GEN, admission=p, keys={VALS[0][0]: CKS[0][0]})
    return n


def _tx(n, k, kind, amount, nonce, to=None):
    return sign_tx(reg, Tx(k[0], to or k[0], amount, nonce, 0, SUITE, k[1], kind=kind), k[2], n.chain_id)


def _block(n, txs=()):
    h = n.height() + 1
    return Block(h, n.stored_root(), sorted(n.validator_set_at(h))[0], n.policy.permitted_reward(h), list(txs),
                 time=n.next_block_time())


class TestNodeHistory(unittest.TestCase):
    """A chain with set changes and key rotations well past the window (the ring wraps): the node's
    full history, restart, snapshot, the wallet view, migration and old-state refusal."""
    def _plan(self, n):
        """Block h -> transactions: a bond or a key rotation every third block, for 70 blocks."""
        nonce = {}
        plan = {}
        for i, h in enumerate(range(2, 70, 3)):
            k = (VALS + USERS)[i % 7]
            nonce[k[0]] = nonce.get(k[0], 0) + 1
            plan[h] = [_tx(n, k, "setkey", 0, nonce[k[0]], CKS[1 + i % 7][0]) if i % 4 == 3
                       else _tx(n, k, "bond", 100 + i, nonce[k[0]])]
        return plan

    def test_history_restart_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(os.path.join(d, "a.db")); plan = self._plan(n)
            seen = {}                                   # every entry the state ever scheduled
            for h in range(1, 71):
                n.apply_block(_block(n, plan.get(h, ())))
                self.assertEqual(n._mirror_history(), (None, None), "mirrored in the block's transaction")
                for e, s in adm.schedule(n.state): seen[e] = s
            hist = n.set_history()
            self.assertEqual(hist, sorted([e, s] for e, s in seen.items()), "the node keeps every set")
            self.assertGreater(len(hist), 8, f"several set changes: {[e for e, _ in hist]}")
            nxt, lo, R = adm._hist_head(n.state, adm.H_VSET)
            self.assertGreater(nxt, R, "the ring wrapped"); self.assertGreater(lo, 0, "old entries left the window")
            self.assertTrue(len(n.key_history()) >= 3, n.key_history())
            def answers(x, hs):
                return [(x.validator_set_at(h), x.consensus_keys_at(h)) for h in hs]
            allh = range(1, 75)
            want = answers(n, allh)
            for h in range(n.height() - P.evidence_max_age, n.height() + P.delay + 1):
                self.assertEqual(adm.set_at(n.state, h), n.validator_set_at(h))
                self.assertEqual(adm.keys_at(n.state, h), n.consensus_keys_at(h))
            self.assertEqual(n._meta("vset_transitions"), hist, "the old meta name still reads the history")
            snap, height, root = n.snapshot(), n.height(), n.stored_root()
            n.close()

            n = Node(os.path.join(d, "a.db"), {}, reg)                   # restart
            self.assertEqual(n.set_history(), hist)
            self.assertEqual(answers(n, allh), want)

            from .wallet_core import ChainView                         # the wallet's read-only view
            cvw = ChainView(os.path.join(d, "a.db"))
            try:
                self.assertEqual([cvw.validator_set_at(h) for h in allh], [w[0] for w in want])
            finally:
                cvw.close()

            m = Node.from_snapshot(os.path.join(d, "s.db"), {}, snap, height, root, reg)
            self.assertTrue(m.recover_and_verify())
            self.assertEqual(adm.schedule(m.state), adm.schedule(n.state))
            self.assertEqual(m.set_history(), adm.schedule(n.state), "a snapshot brings the window's sets")
            win = range(height - P.evidence_max_age, height + P.delay + 1)
            self.assertEqual(answers(m, win), answers(n, win))
            u = USERS[2]                                                 # both continue identically
            for i in range(12):
                b = _block(n, [_tx(n, u, "bond", 150, n.state.nonce(u[0]) + 1)] if i == 0 else ())
                n.apply_block(b)
                m.apply_block(Block(b.height, b.parent_root, b.proposer, b.reward, b.txs, time=b.time))
                self.assertEqual(m.stored_root(), n.stored_root())
            self.assertGreater(len(n.set_history()), len(hist), "a set change after the snapshot")
            self.assertEqual(m.set_history(), [e for e in n.set_history() if e[0] >= m.set_history()[0][0]])
            later = range(height + 1, n.height() + P.delay + 1)
            want = answers(n, later)
            m.close(); n.close()
            m = Node(os.path.join(d, "s.db"), {}, reg)
            self.assertEqual(answers(m, later), want)
            m.close()

    def test_old_meta_history_is_migrated(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.db")
            n = _node(path); n.apply_block(_block(n)); hist = n.set_history(); n.close()
            db = sqlite3.connect(path)                    # how older software stored it
            db.execute("DELETE FROM vsets")
            db.execute("INSERT INTO meta(k,v) VALUES('vset_transitions',?)", (codec.encode(hist),))
            db.commit(); db.close()
            n = Node(path, {}, reg)
            self.assertEqual(n.set_history(), hist)
            self.assertIsNone(n.db.execute("SELECT 1 FROM meta WHERE k='vset_transitions'").fetchone())
            self.assertEqual(n.validator_set_at(5), hist[-1][1])
            n.close()

    def test_old_format_state_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.db")
            n = _node(path); n.close()
            db = sqlite3.connect(path)
            db.execute("INSERT INTO leaves(key,value) VALUES(?,?)", (adm.K_VSET, codec.encode([[1, {"x": 1}]])))
            db.commit(); db.close()
            with self.assertRaisesRegex(ValueError, "older software"):
                Node(path, {}, reg)

    def test_set_validator_set_without_admission(self):
        """Chains without admission (tests, soak tools) schedule sets on the node directly."""
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "a.db"), {"a": 1}, reg)
            self.assertFalse(n.has_set_history())
            self.assertEqual(n.validator_set_at(7), {"a": 1})
            n.set_validator_set(10, {"b": 2}); n.set_validator_set(5, {"c": 3}); n.set_validator_set(10, {"d": 4})
            self.assertTrue(n.has_set_history())
            self.assertEqual([n.validator_set_at(h) for h in (4, 5, 9, 10, 99)],
                             [{"a": 1}, {"c": 3}, {"c": 3}, {"d": 4}, {"d": 4}])
            self.assertEqual(n._meta("vset_transitions"), [[5, {"c": 3}], [10, {"d": 4}]])
            n.close()


class TestMainnetProposal(unittest.TestCase):
    """The values proposed in docs/MAINNET_PARAMETERS.md are valid, keep the evidence window as long
    as the unbonding delay allows, match the issuance schedule's block time, and make the node's
    weak-subjectivity guard refuse in its default ("auto") mode."""
    def test_documented_values(self):
        import re
        from . import cairn_node as CN, monetary
        doc = open(os.path.join(os.path.dirname(__file__), "..", "docs", "MAINNET_PARAMETERS.md"), encoding="utf-8").read()
        net = json.loads(re.search(r"```json\n(.*?)```", doc, re.S).group(1))
        p = AdmissionParams.from_dict(net["admission"])
        self.assertEqual(set(net["admission"]), set(AdmissionParams().to_dict()), "every field is proposed")
        self.assertEqual(p.min_bond, 1_000 * PEB, "owner decision")
        self.assertEqual(p.unbond_delay, p.epoch + p.delay + p.evidence_max_age)
        day = 86_400 / net["block_interval"]
        self.assertEqual(p.unbond_delay, 21 * day)
        self.assertEqual(monetary.BPY, round(365.25 * day), "the issuance schedule assumes this block time")
        self.assertEqual(CN.ws_mode_setting({}, net, p.unbond_delay), "refuse")
        self.assertEqual(CN.ws_mode_setting({}, net, AdmissionParams().unbond_delay), "warn", "code default")
        # V-104: the same periods in time; the release clock starts after the set change, so the time
        # rule is unbond_time > evidence_max_age_time
        self.assertEqual(p.unbond_time, 21 * 86_400)
        self.assertEqual(p.jail_time, 3_600)
        self.assertEqual(p.evidence_max_age_time, 21 * 86_400 - 3_600)
        self.assertEqual(adm.network_params(net["admission"], net["block_interval"]), p, "stated, not derived")
        # V-107: Ethereum's multiplier
        self.assertEqual(p.corr_mult, 3)
        # Changed with V-104: the history ring also spans the time window at the fastest pace the
        # chain rules allow (6 blocks per second of median time past); it is a modulus, not storage
        self.assertEqual(adm._ring_size(p), (adm._mark_ring(p) + 1) * p.epoch + p.delay + 1)
        self.assertGreater(adm._ring_size(p), p.evidence_max_age + p.delay + 1)


class TestLiveMainnetWindows(unittest.TestCase):
    """Four validators over the real network stack with a 21-day unbonding delay at 5 s blocks
    (362,880 blocks) and the evidence window just inside it, short epochs and a short block interval.
    Stake changes every few seconds, so the set changes at several epoch boundaries. Ports 9700-9703."""
    UD = 21 * 86_400 // 5
    PL = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=UD,
                         evidence_max_age=UD - 12)

    def test_live(self):
        ports = [9700 + i for i in range(4)]
        async def go(d):
            cvs = []
            for i, k in enumerate(VALS):
                n = Node(os.path.join(d, f"n{i}.db"), {}, reg, policy=ScheduleGPolicy(GSUP))
                n.genesis(GEN, admission=self.PL)
                cvs.append(ConsensusValidator(n, k[0], k[1], k[2], n.validator_set_at(1), "127.0.0.1", ports[i],
                                              [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=0.1))
            async def stake_changes():
                for i in range(8):
                    await asyncio.sleep(2.5)
                    k = VALS[i % 4]
                    tx = _tx(cvs[0].node, k, "bond", 10 + i, 1 + i // 4)
                    m = {"t": "tx", "d": tx_to_dict(tx)}
                    await cvs[(i + 1) % 4]._on_msg(json.dumps(m).encode(), m)
            await asyncio.gather(stake_changes(), *(cv.serve(30.0) for cv in cvs))
            return cvs
        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d))
            hs = [cv.node.height() for cv in cvs]; tip = min(hs); n = cvs[0].node
            hist = n.set_history()
            print(f"    heights {hs}, set changes at {[e for e, _ in hist]}")
            self.assertGreater(tip, 60, f"the chain kept finalizing: {hs}")
            self.assertEqual(sum(cv.stats.get("apply_fail", 0) for cv in cvs), 0)
            self.assertEqual(len({cv.finalized[tip - 1][0] for cv in cvs}), 1, "one chain")
            self.assertGreaterEqual(len(hist), 4, "genesis and at least three set changes")
            for cv in cvs:
                h2 = cv.node.set_history()
                self.assertEqual(h2[:len(hist)], hist[:len(h2)], "every node recorded the same sets")
            self.assertEqual(adm.schedule(n.state), hist, "nothing has left a 21-day window")
            nxt, lo, R = adm._hist_head(n.state, adm.H_VSET)
            self.assertEqual((lo, R), (0, self.PL.evidence_max_age + self.PL.delay + 1))
            self.assertEqual(sum(hist[-1][1].values()), sum(n.state.stake(k[0]) for k in VALS),
                             "the last set weighs the bonded stake")


if __name__ == "__main__":
    unittest.main(verbosity=2)
