"""
proto.test_rc7_rules — consensus rules changed for RC7:
V-103  an incumbent's voting-weight increase counts toward the entry cap, like a newcomer's weight
       (it used to take its whole new stake as weight one epoch later);
V-104  the security periods (unbonding, evidence age, jailing) also have a length in seconds of
       median time past, so blocks faster than planned cannot shorten them;
V-107  correlated double-sign penalty (Ethereum-style): one small validator's accident costs the base
       fraction, a third of the stake double-signing together loses all of its weight.
Unit level only (no sockets). Run: python -m proto.test_rc7_rules
"""
import json, os, random, tempfile, unittest
from . import admission as adm
from . import blocktime as bt
from . import cairn_node as CN
from .admission import AdmissionParams, AdmissionError
from .bft import PRECOMMIT
from .consensus_min import Block, Tx, sign_tx
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, vote_bytes, block_id, make_evidence, strict_vote
from .monetary import ScheduleGPolicy, PEB
from .node import Node, DEV_GENESIS_TIME
from .p2p import block_to_dict, block_from_dict
from .txmodel import ACCT
from . import codec

reg = SuiteRegistry()
W = 1_000_000
C0 = DEV_GENESIS_TIME + 10_000          # the injected clock's start


def _keys(n):
    ks = [reg.get(SUITE).keygen() for _ in range(n)]
    return sorted((address(SUITE, pk), pk, sk) for pk, sk in ks)

K8 = _keys(8)
OUT = _keys(2)


def _vote(k, h, r, s, b, chain):
    return {"t": "vote", "h": h, "r": r, "s": s, "b": b, "v": k[0], "pk": k[1].hex(),
            "sig": reg.sign(SUITE, "vote", k[2], vote_bytes(h, r, s, b, chain)).hex()}

def _ev(k, h, chain, b1="aa", b2="bb"):
    return make_evidence(_vote(k, h, 0, PRECOMMIT, b1, chain), _vote(k, h, 0, PRECOMMIT, b2, chain))


class Net:
    """A node driven by hand: commit records signed by `up`, block times from an injected clock that
    advances `dt` seconds per block (dt=0: a burst, each block at the median time past + 1)."""
    def __init__(self, d, keys, stakes, p, name="a.db", extra=()):
        self.keys = list(keys) + list(extra); self.by = {k[0]: k for k in self.keys}
        self.gen = [(k[0], 1000 * PEB, s) for k, s in zip(keys, stakes)] + [(k[0], 1000 * PEB, 0) for k in extra]
        self.sup = sum(b + s for _, b, s in self.gen); self.p = p
        self.n = self._fresh(os.path.join(d, name))
        self.up = [k[0] for k in keys]; self.ids = {}; self.items = []
        self.t = C0; self.n.clock = lambda: self.t

    def _fresh(self, path):
        n = Node(path, {}, reg, policy=ScheduleGPolicy(self.sup))
        n.genesis(self.gen, admission=self.p); return n

    def tx(self, k, kind, amount, nonce):
        return sign_tx(reg, Tx(k[0], k[0], amount, nonce, 0, SUITE, k[1], kind=kind), k[2], self.n.chain_id)

    def commit(self, h):
        t = adm.commit_target(h, self.n.admission)
        if not t: return []
        vs = self.n.validator_set_at(t)
        return [strict_vote(_vote(self.by[a], t, 0, PRECOMMIT, self.ids[t], self.n.chain_id))
                for a in sorted(self.up) if a in vs]

    def block(self, txs=(), ev=()):
        h = self.n.height() + 1
        prop = next(a for a in sorted(self.n.validator_set_at(h)) if a in self.up)
        return Block(h, self.n.stored_root(), prop, self.n.policy.permitted_reward(h), list(txs),
                     commit=self.commit(h), evidence=list(ev), time=self.n.next_block_time())

    def error(self, txs=(), ev=(), dt=5):
        self.t += dt
        try: return self.n.block_error(self.block(txs, ev))
        finally: self.t -= dt

    def step(self, txs=(), ev=(), dt=5):
        self.t += dt
        b = self.block(txs, ev); self.ids[b.height] = block_id(b)
        self.items.append(block_to_dict(b)); self.n.apply_block(b)

    def to(self, h, dt=5):
        while self.n.height() < h: self.step(dt=dt)

    def mtp(self): return bt.median_time_past(self.n.state)

    def held(self):
        tot = adm.unbonding_total(self.n.state)
        for key, v in self.n.state.t.leaves().items():
            if key.startswith(ACCT): a = codec.decode(v); tot += a["bal"] + a["stake"]
        return tot

    def minted(self): return sum(self.n.policy.permitted_reward(h) for h in range(1, self.n.height() + 1))

    def replay(self, d):
        """Every block again into a fresh node: the same state root at every height."""
        m = self._fresh(os.path.join(d, "replay.db")); m.clock = lambda: 10**10
        roots = []
        for i, bd in enumerate(self.items):
            m.apply_block(block_from_dict(bd)); roots.append(m.state.root())
        return m, roots


# ------------------------------------------------------------------------------------------ V-103
PA = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=8, evidence_max_age=2,
                     commit_every=10**6, corr_mult=0)


def _entering(prev, new):
    return sum(w if a not in prev else max(0, w - prev[a]) for a, w in new.items())


class TestIncumbentEntryCap(unittest.TestCase):
    def _boundaries(self, net, k):
        """Run k more epoch boundaries; check the rules at each. Returns the sets."""
        out = []
        for _ in range(k):
            prev = adm.latest_set(net.n.state)
            net.step()
            while net.n.height() % PA.epoch: net.step()
            new = adm.latest_set(net.n.state)
            st = net.n.state
            for a, w in new.items():
                self.assertLessEqual(w, st.stake(a), "weight never above stake")
                if a in prev: self.assertGreaterEqual(w, min(st.stake(a), prev[a]))
                else: self.assertEqual(w, st.stake(a), "a newcomer enters whole")
            if new != prev:
                self.assertLess(_entering(prev, new) * 3, sum(new.values()), (prev, new))
            out.append(new)
        return out

    def test_top_up_beyond_cap_is_deferred(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PA); big = K8[0]
            net.step([net.tx(big, "bond", 10 * W, 1)])                     # h=1: stake 11 W
            sets = self._boundaries(net, 6)
            ws = [s[big[0]] for s in sets]
            # 4 W total: the increase x must satisfy x * 3 < 4 W + x, so x < 2 W
            self.assertEqual(ws[0], W + (4 * W - 1) // 2)
            self.assertLess(ws[0], 11 * W)
            self.assertEqual(ws, sorted(ws), "the rest joins over later boundaries")
            self.assertEqual(ws[-1], 11 * W, "all of it, in the end")
            self.assertGreaterEqual(sum(1 for w in ws if w < 11 * W), 2, "deferred across epochs")
            self.assertEqual(net.held(), net.n.state.supply())
            # the wallet reports the waiting part (V-103)
            from .wallet import stake_status
            self.assertEqual(stake_status(net.n, big[0])["weight_scheduled"], 11 * W)

    def test_newcomers_and_increases_share_the_cap(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PA, extra=OUT[:1]); big, new = K8[0], OUT[0]
            net.step([net.tx(big, "bond", 10 * W, 1), net.tx(new, "bond", W, 1)])
            sets = self._boundaries(net, 1)
            s = sets[0]
            # rank order: the incumbent (11 W) first takes almost the whole room; the newcomer (W) waits
            self.assertEqual(s[big[0]], W + (4 * W - 1) // 2)
            self.assertNotIn(new[0], s)
            sets = self._boundaries(net, 8)
            self.assertIn(new[0], sets[-1], "admitted once the room allows")

    def test_before_the_fix_this_set_was_possible(self):
        """The case the review found: with 4 equal validators, one bonds 10x the set. The old rule gave
        it 11/14 of the weight at the next boundary; now it holds less than half."""
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PA); big = K8[0]
            net.step([net.tx(big, "bond", 10 * W, 1)])
            s = self._boundaries(net, 1)[0]
            self.assertLess(s[big[0]] * 2, sum(s.values()))

    def test_weight_never_above_stake_after_unbond_or_burn(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PA); big, other = K8[0], K8[1]
            net.step([net.tx(big, "bond", 10 * W, 1)])
            s = self._boundaries(net, 1)[0]; w = s[big[0]]
            # stake bonded above the weight leaves freely (it does not count against the exit limit)
            room, _cur, _u = adm.exit_room(net.n.state, net.n.height() + 1, PA)
            self.assertLess(room, 11 * W - w)
            net.step([net.tx(big, "unbond", 11 * W - w, 2)])
            self.assertEqual(net.n.state.stake(big[0]), w)
            # a burn below the weight: the next boundary lowers the weight to the stake
            adm.burn_bonded(net.n.state, other[0], W // 2, PA); net.n._commit_block(net.n.height(), net.n.state.root())
            s = self._boundaries(net, 1)[0]
            self.assertEqual(s[other[0]], W // 2)
            self.assertEqual(s[big[0]], w)
            # an unbond below the weight, within the exit limit
            net.step([net.tx(big, "unbond", W, 3)])
            s = self._boundaries(net, 1)[0]
            self.assertEqual(s[big[0]], w - W)
            self.assertEqual(net.held(), net.n.state.supply())

    def test_selection_is_deterministic(self):
        rnd = random.Random(5)
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:6], [W] * 6, PA, extra=OUT); keys = K8[:6] + OUT
            nonce = {k[0]: 1 for k in keys}
            for _ in range(40):
                txs = []
                for k in rnd.sample(keys, 2):
                    tx = net.tx(k, "bond", rnd.choice([100, W, 5 * W]), nonce[k[0]])
                    if net.error([tx]) is None and net.error(txs + [tx]) is None:
                        txs.append(tx); nonce[k[0]] += 1
                net.step(txs)
                cur = adm.latest_set(net.n.state)
                self.assertEqual(adm.select(net.n.state, cur, PA), adm.select(net.n.state, dict(reversed(cur.items())), PA))
            m, roots = net.replay(d)
            self.assertEqual(roots[-1], net.n.state.root())
            self.assertEqual(m.set_history(), net.n.set_history())


# ------------------------------------------------------------------------------------------ V-104
# epoch 10, delay 2: blocks at 5 s would make unbond_delay 20 blocks = 100 s, evidence 8 blocks = 40 s
PT = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20, evidence_max_age=8,
                     double_sign_bps=500, commit_every=2, commit_lag=2, live_window=5, min_signed_bps=4000,
                     jail_blocks=12, unbond_time=1_000, evidence_max_age_time=900, jail_time=500, corr_mult=0)


class TestTimePeriods(unittest.TestCase):
    def test_parameters(self):
        ok = PT.validate()
        for bad in (dict(unbond_time=900), dict(unbond_time=899), dict(unbond_time=0), dict(jail_time=-1),
                    dict(evidence_max_age_time=-5), dict(unbond_time=1.5), dict(corr_mult=-1)):
            with self.assertRaises(ValueError, msg=repr(bad)):
                AdmissionParams(**{**ok.to_dict(), **bad}).validate()
        AdmissionParams(**{**ok.to_dict(), "evidence_max_age_time": 0}).validate()     # time evidence off
        AdmissionParams(**{**ok.to_dict(), "evidence_max_age_time": 0, "unbond_time": 0}).validate()
        # network files: derived from blocks x block_interval when left out (or 0), stated otherwise
        mn = {"epoch": 720, "delay": 2, "unbond_delay": 362_880, "evidence_max_age": 362_158, "jail_blocks": 720}
        p = adm.network_params(mn, 5.0)
        self.assertEqual((p.unbond_time, p.evidence_max_age_time, p.jail_time), (1_814_400, 1_810_790, 3_600))
        self.assertEqual(adm.network_params({**mn, "unbond_time": 0}, 5.0), p, "0 is derived too")
        p = adm.network_params({"epoch": 20, "delay": 2, "unbond_delay": 60, "evidence_max_age": 30}, 0.3)
        self.assertEqual((p.unbond_time, p.evidence_max_age_time, p.jail_time), (18, 9, 180))
        p = adm.network_params({"epoch": 4, "delay": 2, "unbond_delay": 7, "evidence_max_age": 1}, 0.1)
        self.assertGreater(p.unbond_time, p.evidence_max_age_time)
        p = adm.network_params({**mn, "unbond_time": 2_000_000, "jail_time": 60}, 5.0)
        self.assertEqual((p.unbond_time, p.jail_time), (2_000_000, 60))
        for bad in ({**mn, "unbond_time": "1d"}, {**mn, "unbond_time": 1_000_000}, {**mn, "jail_time": True}):
            with self.assertRaises(ValueError, msg=repr(bad)): adm.network_params(bad, 5.0)
        with self.assertRaises(ValueError): adm.network_params(mn, 0)
        adm.network_params({**mn, "unbond_time": 2_000_000, "evidence_max_age_time": 1, "jail_time": 1}, 0)

    def test_chain_id_commits_to_the_times(self):
        with tempfile.TemporaryDirectory() as d:
            base = {"network": "rc7-test", "genesis_message": "rc7 time test", "genesis_time": 1_767_225_600,
                    "block_interval": 5.0, "alloc": [[k[0], 1000 * PEB, W] for k in K8[:4]],
                    "admission": {"epoch": 10, "delay": 2, "min_bond": 100, "unbond_delay": 20, "evidence_max_age": 8}}
            def load(**adm_kw):
                p = os.path.join(d, "net.json")
                with open(p, "w") as f: json.dump({**base, "admission": {**base["admission"], **adm_kw}}, f)
                return CN.load_network(p)
            a = load()
            self.assertEqual((a["admission"]["unbond_time"], a["admission"]["evidence_max_age_time"]), (100, 40))
            self.assertEqual(CN.chain_id_of(a), CN.chain_id_of(load(unbond_time=100)), "derived = stated")
            self.assertNotEqual(CN.chain_id_of(a), CN.chain_id_of(load(unbond_time=101)))
            self.assertNotEqual(CN.chain_id_of(a), CN.chain_id_of(load(jail_time=7)))
            with self.assertRaises(CN.NodeError): load(unbond_time=40)

    def _unbonded(self, d):
        net = Net(d, K8[:4], [W] * 4, PT); v = K8[1]
        net.to(12)
        net.step([net.tx(v, "unbond", W // 10, 1)])                       # u = 13: mark ceil(13/10) = 2 (h 22)
        u = net.n.height(); self.assertEqual(adm.unbond_mark(u, PT), 2)
        return net, v, u

    def test_burst_of_fast_blocks_does_not_release_early(self):
        with tempfile.TemporaryDirectory() as d:
            net, v, u = self._unbonded(d)
            bal = net.n.state.balance(v[0])
            net.to(u + 200, dt=0)                                           # 200 blocks at MTP + 1
            self.assertEqual(adm.unbonding_of(net.n.state, v[0]), [[u + 20, W // 10]])
            self.assertEqual(net.n.state.balance(v[0]), bal, "20 blocks have passed, 1,000 s have not")
            mark = adm.mark_upper(net.n.state, 2, PT, net.mtp())
            self.assertLess(net.mtp(), mark + PT.unbond_time)
            det = adm.unbonding_detail(net.n.state, v[0], PT)[0]
            self.assertEqual(det["not_before"], mark + PT.unbond_time)
            released = None
            for _ in range(100):
                before = net.mtp(); net.step(dt=60)
                if net.n.state.balance(v[0]) > bal: released = before; break
            self.assertIsNotNone(released, "released once the time has passed")
            self.assertGreaterEqual(released, mark + PT.unbond_time, "never before")
            self.assertEqual(net.held(), net.n.state.supply())

    def test_normal_pace_releases_by_blocks_and_time(self):
        with tempfile.TemporaryDirectory() as d:
            net, v, u = self._unbonded(d)
            bal = net.n.state.balance(v[0])
            net.to(u + 20, dt=200)                                          # slow blocks: time is no limit
            self.assertEqual(net.n.state.balance(v[0]), bal + W // 10, "released at u + unbond_delay")

    def test_burst_does_not_expire_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PT); bad = K8[3]
            net.to(5); e = _ev(bad, 5, net.n.chain_id)
            net.to(5 + 300, dt=0)                                           # far past 8 blocks, a few seconds
            self.assertGreater(net.n.height() - 5, PT.evidence_max_age)
            self.assertTrue(adm.evidence_fresh(net.n.state, 5, net.n.height() + 1, PT))
            self.assertIsNone(net.error(ev=[e], dt=0), "still accepted: 900 s have not passed")
            # once both 8 blocks and 900 s have passed, it is refused
            while adm.evidence_fresh(net.n.state, 5, net.n.height() + 1, PT): net.step(dt=60)
            self.assertIn("outside the accepted age", net.error(ev=[e], dt=0))

    def test_slow_blocks_do_not_expire_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PT); bad = K8[3]
            net.to(5); e = _ev(bad, 5, net.n.chain_id)
            net.to(5 + PT.evidence_max_age - 1, dt=5_000)                   # days, but only 7 blocks
            self.assertGreater(net.mtp() - C0, PT.evidence_max_age_time)
            self.assertIsNone(net.error(ev=[e], dt=5_000), "within 8 blocks")
            net.step(ev=[e], dt=5_000)
            self.assertEqual(adm.burned(net.n.state), W * 5 // 100)

    def test_worst_case_release_after_evidence_expires(self):
        """Unbond right after a boundary, double-sign at the last height the weight votes, at random
        paces (bursts, normal, slow): whenever the unbonded amount is released, evidence of that
        infraction can no longer be included; until then it can."""
        for seed in range(4):
            rnd = random.Random(seed)
            with tempfile.TemporaryDirectory() as d:
                net = Net(d, K8[:4], [W] * 4, PT); bad = K8[3]
                net.to(10); net.step([net.tx(bad, "unbond", W // 2, 1)])     # u = 11
                last = 20 + PT.delay - 1                                     # boundary 20, effective 22
                # slow between the unbond and the end of its voting, then fast: the case where a
                # release clock started at the unbond would let the stake out before evidence expires
                # (the median trails the tip by about six blocks, so the slow part ends early)
                net.to(15, dt=[0, 5, 400, 400][seed]); net.to(20, dt=[0, 5, 0, 5][seed])
                self.assertEqual(net.n.validator_set_at(last)[bad[0]], W)
                self.assertEqual(net.n.validator_set_at(last + 1)[bad[0]], W - W // 2)
                while adm.unbonding_of(net.n.state, bad[0]):
                    net.step(dt=rnd.choice([0, 0, 1, 5, 5, 60, 400] if seed != 2 else [0, 0, 0, 0, 30]))
                    if not adm.unbonding_of(net.n.state, bad[0]):
                        self.assertFalse(adm.evidence_fresh(net.n.state, last, net.n.height() + 1, PT),
                                         f"seed {seed}: released at {net.n.height()} while evidence for {last} is acceptable")
                    self.assertLess(net.n.height(), 3000)

    def test_unjail_needs_blocks_and_time(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PT); off = K8[3]
            net.up = [k[0] for k in K8[:3]]
            for _ in range(60):
                net.step()
                if adm.is_jailed(net.n.state, off[0]): break
            until = adm.jail_info(net.n.state, off[0])[0]; until_t = adm.jail_until_time(net.n.state, off[0])
            self.assertTrue(until and until_t)
            self.assertGreater(until_t, net.mtp())
            net.to(until + 5, dt=0)                                          # jail_blocks passed in a burst
            self.assertIn("jailed until chain time", net.error([net.tx(off, "unjail", 0, 1)], dt=0))
            while net.mtp() < until_t: net.step(dt=60)
            self.assertIsNone(net.error([net.tx(off, "unjail", 0, 1)]))
            from .wallet import stake_status
            self.assertEqual(stake_status(net.n, off[0])["jailed_until_time"], until_t)

    def test_history_kept_for_time_window(self):
        """In a burst the set history is kept back to the time horizon, beyond evidence_max_age blocks,
        and the state stays bounded by the rings."""
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PT); v = K8[0]
            for i in range(40):                                              # a set change every epoch
                net.step([net.tx(v, "bond", 100, i + 1)], dt=0); net.to(net.n.height() + 9, dt=0)
            hz = adm.evidence_horizon(net.n.state, net.n.height() + 1, PT)
            self.assertLess(hz, net.n.height() + 1 - PT.evidence_max_age)
            adm.set_at(net.n.state, hz)
            # every set since the start is still live (the burst lasted less than 900 s of median time)
            self.assertGreaterEqual(len(adm.schedule(net.n.state)), 40)
            self.assertIsNone(net.error(ev=[_ev(K8[3], 15, net.n.chain_id)], dt=0), "385 blocks back")
            marks = [k for k in net.n.state.t.leaves() if k.startswith(adm.K_TMARK + b"@")]
            self.assertLessEqual(len(marks), adm._mark_ring(PT))

    def test_older_database_refused(self):
        """A chain made before these rules (its stored parameters lack the new fields) is refused."""
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PT); n = net.n; net.to(3)
            old = {k: v for k, v in n._meta("admission").items() if k not in adm.RC7_FIELDS}
            n._set_meta("admission", old); path = n.path; n.close()
            with self.assertRaises(ValueError) as cm: Node(path, {}, reg)
            self.assertIn("Upgrading: security periods in time, entry cap and correlated penalty", str(cm.exception))

    def test_replay(self):
        with tempfile.TemporaryDirectory() as d:
            net, v, u = self._unbonded(d)
            net.to(u + 60, dt=0); net.to(u + 120, dt=40)
            m, roots = net.replay(d)
            self.assertEqual(roots[-1], net.n.state.root())
            self.assertEqual(m.state.balance(v[0]), net.n.state.balance(v[0]))


# ------------------------------------------------------------------------------------------ V-107
# RC8 (review S-1, S-3): offences correlate by the height their evidence is INCLUDED at, over a window of
# evidence_max_age + epoch + delay blocks (here 8 + 10 + 2 = 20), and T counts correlated offenders that
# had already left the set. These tests were rewritten for that rule (RC7 correlated by infraction height
# over corr_window blocks, a parameter that no longer exists).
PC = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20, evidence_max_age=8,
                     double_sign_bps=500, commit_every=2, commit_lag=2, live_window=50, min_signed_bps=1000,
                     jail_blocks=12, corr_mult=3)
XC = adm.correlation_window(PC)[0]


class TestCorrelatedPenalty(unittest.TestCase):
    def _settle_height(self, x): return x + XC + 1        # x: the block that included the evidence

    def test_single_small_offender_pays_the_base(self):
        with tempfile.TemporaryDirectory() as d:
            stakes = [W] * 7 + [W // 10]                                    # the offender: 1/71 of the stake
            net = Net(d, K8, stakes, PC); bad = K8[7]
            net.to(3); net.step(ev=[_ev(bad, 3, net.n.chain_id)])           # x = 4
            base = (W // 10) * 5 // 100
            self.assertEqual(adm.burned(net.n.state), base)
            self.assertIn("held", net.error([net.tx(bad, "unbond", 100, 1)]))
            self.assertTrue(adm.slash_pending(net.n.state, bad[0]))
            net.to(self._settle_height(4) - 1)
            self.assertTrue(adm.slash_pending(net.n.state, bad[0]), "open until x + X + 1")
            net.to(self._settle_height(4))
            self.assertEqual(adm.burned(net.n.state), base, "3 x 1/71 is below the base: nothing more")
            self.assertIsNone(adm.slash_pending(net.n.state, bad[0]))
            self.assertIsNone(net.error([net.tx(bad, "unbond", W // 10 - base, 1)]))

    def test_a_third_together_loses_everything(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [2 * W, W, W, 2 * W], PC); b1, b2 = K8[1], K8[2]   # 2 W of 6 W: a third
            net.to(5)
            sup0 = net.n.state.supply()
            net.step(ev=[_ev(b1, 3, net.n.chain_id)])                      # x = 6
            net.step(ev=[_ev(b2, 5, net.n.chain_id)])                      # x = 7
            self.assertEqual(adm.burned(net.n.state), 2 * (W * 5 // 100))
            net.to(self._settle_height(6))
            self.assertEqual(net.n.state.stake(b1[0]), 0, "3 x 1/3 = 100 %")
            self.assertGreater(net.n.state.stake(b2[0]), 0, "b2's record settles a block later")
            net.to(self._settle_height(7))
            self.assertEqual(net.n.state.stake(b2[0]), 0)
            self.assertEqual(adm.burned(net.n.state), 2 * W)
            # supply falls by exactly what was burned (and rises by the block rewards)
            minted_since = sum(net.n.policy.permitted_reward(h) for h in range(6, net.n.height() + 1))
            self.assertEqual(net.n.state.supply(), sup0 + minted_since - 2 * W)
            self.assertEqual(net.held(), net.n.state.supply())
            self.assertEqual(net.n.state.supply() + adm.burned(net.n.state), net.sup + net.minted())

    def test_different_windows_do_not_correlate(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8, [W] * 8, PC); a, b = K8[6], K8[7]
            net.to(3); net.step(ev=[_ev(a, 3, net.n.chain_id)])             # x = 4
            h_b = 4 + XC                                                    # included at 4 + X + 1
            net.to(h_b); net.step(ev=[_ev(b, h_b, net.n.chain_id)])
            net.to(self._settle_height(h_b + 1))
            self.assertEqual(W - net.n.state.stake(a[0]), W * 3 * W // (8 * W), "alone: 3/8")
            self.assertEqual(W - net.n.state.stake(b[0]), W * 3 * W // (7 * W), "alone in a set of 7: 3/7")
            self.assertEqual(adm.correlation_records(net.n.state), [], "settled records are dropped")

    def test_same_window_correlates_and_late_evidence_counts(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8, [W] * 8, PC); a, b = K8[6], K8[7]
            net.to(3); net.step(ev=[_ev(a, 3, net.n.chain_id)])             # included at once: x = 4
            net.to(10)
            e = _ev(b, 10, net.n.chain_id)
            net.to(10 + PC.evidence_max_age - 1)                            # b's evidence, at the last moment
            net.step(ev=[e])                                                # x = 18
            net.to(self._settle_height(18))
            # S = 2 W for both. T: a left the set at 6, before b's infraction, but is correlated with b
            # and so counts in b's T as well (S-3): 8 W for both (RC7: 7 W for b)
            self.assertEqual(W - net.n.state.stake(a[0]), W * 3 * 2 * W // (8 * W), "together: 3 x 2/8")
            self.assertEqual(W - net.n.state.stake(b[0]), W * 3 * 2 * W // (8 * W), "together: 3 x 2/8")

    def test_unbonding_first_cannot_escape_the_delayed_part(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, PC); bad = K8[3]
            net.to(3); net.step([net.tx(bad, "unbond", W // 2, 1)])        # h=4, release at 24
            net.step(ev=[_ev(bad, 3, net.n.chain_id)])                     # x = 5
            self.assertEqual(adm.unbonding_of(net.n.state, bad[0]), [], "the queue returns to the held stake")
            self.assertEqual(net.n.state.stake(bad[0]), W - W * 5 // 100, "5 % of its peak weight W")
            bal = net.n.state.balance(bad[0])
            net.to(25)
            self.assertEqual(net.n.state.balance(bad[0]), bal, "nothing released at 24")
            self.assertIn("held", net.error([net.tx(bad, "unbond", W // 2, 2)]))
            net.to(self._settle_height(5))
            self.assertEqual(net.n.state.stake(bad[0]), W - W * 3 // 4, "3 x 1/4")
            self.assertEqual(net.held(), net.n.state.supply())

    def test_replay_and_restart(self):
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8, [W] * 8, PC)
            net.to(3); net.step(ev=[_ev(K8[5], 3, net.n.chain_id), _ev(K8[6], 2, net.n.chain_id)])
            net.to(self._settle_height(4) + 2)
            m, roots = net.replay(d)
            self.assertEqual(roots[-1], net.n.state.root())
            self.assertEqual(adm.burned(m.state), adm.burned(net.n.state))
            self.assertTrue(net.n.recover_and_verify())

    def test_off(self):
        p = AdmissionParams(**{**PC.to_dict(), "corr_mult": 0})
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8[:4], [W] * 4, p); bad = K8[3]
            net.to(3); net.step(ev=[_ev(bad, 3, net.n.chain_id)])
            self.assertIsNone(net.error([net.tx(bad, "unbond", W - W * 5 // 100, 1)]), "base only, nothing held")
            self.assertEqual(adm.correlation_records(net.n.state), [])

    def test_target(self):
        p = PC                                       # X = 20 blocks, no time half
        # [addr, h, x, t, tau, w, c, tot_h, tot_x, burned, settled]
        rec = lambda v, x, w, c=0: [v, x - 1, x, 0, [], w, c, 10_000, 10_000, 0, 0]   # c = 0: not counted back
        a = rec("a", 10, 100)
        self.assertEqual(adm.correlated_target(a, [a], p), 5, "base 5 % beats 3 %")
        b = rec("b", 30, 3_300); c = rec("c", 31, 100)
        self.assertEqual(adm.correlated_target(a, [a, b, c], p), 100, "3 x 34 % caps at 100 %")
        self.assertEqual(adm.correlated_target(c, [a, b, c], p), 100)
        d_ = rec("d", 51, 100)
        self.assertEqual(adm.correlated_target(d_, [a, b, c, d_], p), 6, "b is 21 away: S = 200, 3 x 2 %")
        # T: the smaller of the totals at the infraction and at the inclusion, with correlated
        # offenders that had already left the set added back (S-3)
        e = [*rec("e", 40, 1_000)[:7], 5_000, 9_000, 0, 0]
        self.assertEqual(adm.correlated_target(e, [e], p), 1_000 * 3 * 1_000 // 5_000)
        f = [*rec("f", 37, 1_000, 1_000)[:7], 20_000, 9_000, 0, 0]        # f left the set at 39 < 40
        g = [*rec("g", 40, 1_000)[:7], 20_000, 9_000, 0, 0]
        self.assertEqual(adm.correlated_target(g, [f, g], p), 1_000 * 3 * 2_000 // 10_000)
        # the time half: more than X blocks apart, but the later one within evidence_max_age_time of the
        # earlier one's mark
        pt = AdmissionParams(**{**PC.to_dict(), "evidence_max_age_time": 100, "unbond_time": 200})
        h1 = [*rec("h1", 10, 1_000)[:3], 1_000, [1_050], *rec("h1", 10, 1_000)[5:]]
        h2 = [*rec("h2", 60, 1_000)[:3], 1_150, [], *rec("h2", 60, 1_000)[5:]]
        self.assertTrue(adm.correlated(h1, h2, pt), "1150 - 1050 <= 100")
        self.assertFalse(adm.correlated(h1, h2, PC), "blocks only: 50 > 20")
        h2[adm.R_T] = 1_151
        self.assertFalse(adm.correlated(h1, h2, pt))


if __name__ == "__main__":
    unittest.main(verbosity=2)
