"""
proto.test_review_slash — RC7 pre-publication review, workstream 1: correlated double-sign penalty
(V-107). Property-based tests and adversarial simulations of proto.admission's correlated slashing.

Findings demonstrated here (S- ids from the review report):
  S-1  one evidence per offender, chosen by whoever includes it first: a coalition that double-signs
       together can have each member punished at a decoy height of its own, outside every other
       member's window, and pay a small fraction of the documented 100 %.
  S-2  the node's evidence pool keeps the first evidence per validator: a decoy that expires before
       it can be included takes the slot, the real evidence is refused, and nothing is punished.
  S-3  the denominator T (the set in force at the infraction) shrinks when an earlier offender's
       evidence was included and removed it before the infraction: the same infractions give
       different burns depending on when the evidence was included.
Tests that showed a bug assert the intended behaviour; they were marked @unittest.expectedFailure
until RC8 fixed it (S-1: correlation by inclusion height, peak weight; S-2: the pool keeps the newest
evidence; S-3: correlated offenders that already left the set still count in T). The "measured" tests
now assert the RC8 outcome, and the properties check the RC8 specification (proto/admission.py,
"correlated double-sign penalty").

Two harnesses:
  * Model: proto.txmodel.State driven through admission.process_accountability and end_block, with
    the signature check of evidence stubbed (fast; used by the Hypothesis properties).
  * Net (proto.test_rc7_rules): a real Node, real ML-DSA-44 signatures, commit records, block times.
Unit level only (no sockets). Run: python -m proto.test_review_slash
"""
import asyncio, json, os, tempfile, unittest
from types import SimpleNamespace
from unittest import mock

from hypothesis import given, settings, strategies as st, HealthCheck

from . import admission as adm
from . import blocktime as bt
from . import codec
from .admission import AdmissionParams, AdmissionError
from .bft import PRECOMMIT, PREVOTE
from .crypto_core import address
from .evidence import SUITE, vote_bytes, make_evidence, strict_vote
from .txmodel import State, ACCT
from .test_rc7_rules import Net, _keys, _vote, _ev, reg, W, K8

# ---------------------------------------------------------------------------------------- model
ADDRS = sorted(address(SUITE, bytes([i + 1]) * 32) for i in range(40))
T0 = 1_900_000_000


def _fake_check(reg_, ev, chain, keys=None):
    return ev["a"]["v"], ev["a"]["h"]


def fev(v, h):
    """Evidence shape for the model (signatures are not modelled)."""
    return {"a": {"h": h, "v": v}, "b": {"h": h, "v": v}}


def spec_burns(m, p, addrs, w0):
    """The RC8 specification (docs/VALIDATOR.md, penalties), written independently of admission.py
    from what the model observed: each offender's infraction h and inclusion block x, the set and the
    median time past seen by every block, and the time marks (the median time past seen by each block
    k * epoch + delay). w0: the offenders' peak weights (their genesis weights in these scenarios,
    where weights only fall). Returns ({v: total penalty}, {v: offenders counted with v})."""
    X = p.evidence_max_age + p.epoch + p.delay; emt = p.evidence_max_age_time
    inc = {v: m.inc[v] for v in addrs}
    def mark(x):                                   # the mark at or after x + delay - 1
        k = max(0, -(-(x - 1) // p.epoch))
        return m.mtp_at.get(k * p.epoch + p.delay)
    def corr(a, b):
        e, l = (a, b) if inc[a][1] <= inc[b][1] else (b, a)
        if inc[l][1] - inc[e][1] <= X: return True
        te, tl = mark(inc[e][1]), m.mtp_at[inc[l][1]]
        return bool(emt) and te is not None and tl is not None and tl - te <= emt
    out, groups = {}, {}
    for v in addrs:
        g = [u for u in addrs if corr(u, v)]; groups[v] = g
        S = sum(w0[u] for u in g)
        back = lambda y: sum(m.sets[inc[u][1]].get(u, 0) for u in g if inc[u][1] + p.delay <= y)
        h, x = inc[v]
        T = min(m.tot[h] + back(h), m.tot[x] + back(x))
        w = w0[v]
        out[v] = min(w, max(w * p.double_sign_bps // 10_000, w * p.corr_mult * S // T))
    return out, groups


def held(state) -> int:
    tot = adm.unbonding_total(state)
    for k, v in state.t.leaves().items():
        if k.startswith(ACCT):
            a = codec.decode(v); tot += a["bal"] + a["stake"]
    return tot


class Model:
    def __init__(self, p, stakes, times=False, locks=()):
        self.p = p; self.st = State(); self.addrs = ADDRS[:len(stakes)]
        for a, s in zip(self.addrs, stakes): self.st.credit_genesis(a, bal=1000, stake=s)
        self.t = None
        if times:
            bt.set_genesis_time(self.st, T0); self.t = T0
        for a, amt, cliff, end in locks: adm.set_genesis_lock(self.st, a, amt, cliff, end)
        adm.genesis_set(self.st, p, "cairn-review", "correlated slashing review model")
        self.h = 0; self.seen = {}          # v -> its correlation record as written at inclusion
        self.inc = {}                       # v -> (infraction h, inclusion block x)
        self.tot = {}; self.sets = {}; self.mtp_at = {}     # per block: the set in force, the MTP it saw

    def mtp(self): return bt.median_time_past(self.st)

    def block(self, ev=(), txs=(), dt=5):
        h = self.h + 1
        s = adm.set_at(self.st, h); self.sets[h] = dict(s); self.tot[h] = sum(s.values())
        self.mtp_at[h] = bt.median_time_past(self.st)
        for f in txs: f(self.st, h)
        blk = SimpleNamespace(height=h, evidence=list(ev), commit=[])
        with mock.patch.object(adm.evd, "check_evidence", _fake_check):
            removed = adm.process_accountability(None, self.st, blk, "id%d" % h, self.p)
        adm.end_block(self.st, h, self.p, removed)
        if self.t is not None:
            self.t = max(bt.median_time_past(self.st) + 1, self.t + dt)
            bt.record_time(self.st, self.t)
        self.h = h
        for r in adm.correlation_records(self.st):
            self.seen.setdefault(r[adm.R_ADDR], list(r))
            self.inc.setdefault(r[adm.R_ADDR], (r[adm.R_H], r[adm.R_X]))
        assert self.st.supply() == held(self.st), "supply != balances + stake + queue"

    def error(self, ev):
        """Why evidence would be refused in the next block (None: accepted)."""
        with mock.patch.object(adm.evd, "check_evidence", _fake_check):
            return adm.evidence_error(None, self.st, fev(*ev) if isinstance(ev, tuple) else ev,
                                      self.h + 1, self.p)

    def to(self, h, dt=5):
        while self.h < h: self.block(dt=dt)

    def settle_all(self, limit=20_000, dt=5):
        n = 0
        while any(not r[adm.R_SETTLED] for r in adm.correlation_records(self.st)):
            self.block(dt=dt); n += 1
            assert n < limit, "never settled"


def unbond(state, a, amt, h, p):
    adm.apply_unbond(state, a, amt, state.nonce(a) + 1, 0, a, h, p)


# ---------------------------------------------------------------------------------------- properties
@st.composite
def scenario(draw, interleave=False):
    n = draw(st.integers(3, 8), "validators")
    stakes = draw(st.lists(st.sampled_from([100, 150, 300, 1000, 5000, 77_777]), min_size=n, max_size=n), "stakes")
    epoch = draw(st.integers(2, 8), "epoch"); delay = draw(st.integers(1, epoch - 1), "delay")
    W_ = draw(st.integers(0, 6), "corr_window")        # RC7's window; now only a lower bound for the age
    ema = draw(st.integers(max(2, W_), 30), "evidence_max_age")
    times = draw(st.booleans(), "times")
    emt = draw(st.integers(1, 200), "evidence_max_age_time") if times else 0
    p = AdmissionParams(epoch=epoch, delay=delay, min_bond=100, max_validators=10, max_candidates=20,
                        unbond_delay=epoch + delay + ema + draw(st.integers(0, 5), "extra"),
                        evidence_max_age=ema, commit_every=10**6, max_unbonding=3,
                        double_sign_bps=draw(st.sampled_from([0, 1, 500, 3333, 10_000]), "bps"),
                        corr_mult=draw(st.sampled_from([1, 2, 3, 7]), "corr_mult"),
                        unbond_time=emt + draw(st.integers(1, 50), "ut") if times else 0,
                        evidence_max_age_time=emt).validate()
    k = draw(st.integers(1, n), "offenders")
    offenders = draw(st.permutations(range(n)), "who")[:k]
    hi = draw(st.integers(1, ema), "last infraction height")
    hs = [draw(st.integers(1, hi), "h") for _ in offenders]
    if interleave:
        # inclusion anywhere after the infraction, while it is still fresh by blocks
        incl = [draw(st.integers(h + 1, h + ema), "incl") for h in hs]
    else:
        # inclusion after every infraction (removals then never change a set in force at one)
        incl = [draw(st.integers(hi + 1, min(hs) + ema), "incl") for _ in hs]
    unb = [draw(st.sampled_from([0, 0, 1, 2]), "unbond") for _ in offenders]   # 0: none; 1: half; 2: all
    dts = draw(st.lists(st.integers(0, 12), min_size=1, max_size=5), "block time steps")
    return dict(stakes=stakes, p=p, times=times, off=offenders, hs=hs, incl=incl, unb=unb, dts=dts, hi=hi)


def run(sc, incl, order_seed=0):
    """Drive the model with inclusions at heights `incl`; returns the model after every settlement."""
    p = sc["p"]; m = Model(p, sc["stakes"], times=sc["times"])
    addrs = [m.addrs[i] for i in sc["off"]]
    by_block = {}
    for i, x in enumerate(incl): by_block.setdefault(x, []).append(i)
    last = max(incl); step = 0
    while m.h < last:
        h = m.h + 1; idx = by_block.get(h, [])
        idx = sorted(idx, key=lambda i: (i * 7919 + order_seed) % 104729)     # another order in the block
        txs = []
        if h == sc["hi"] + 1:          # offenders try to unbond before their evidence arrives
            for i, how in enumerate(sc["unb"]):
                if not how: continue
                a = addrs[i]
                def f(s, hh, a=a, how=how):
                    amt = s.stake(a) if how == 2 else s.stake(a) // 2
                    try:
                        if amt: unbond(s, a, amt, hh, p)
                    except AdmissionError: pass
                txs.append(f)
        evs = [fev(addrs[i], sc["hs"][i]) for i in idx]
        for e in evs: assert m.error(e) is None, (m.error(e), e)
        m.block(ev=evs, txs=txs, dt=sc["dts"][step % len(sc["dts"])]); step += 1
    m.settle_all(dt=max(1, max(sc["dts"])))
    return m, addrs


def check_spec(tc, m, sc, addrs, genesis_holdings):
    p = sc["p"]; total = 0
    spec, groups = spec_burns(m, p, addrs, genesis_holdings)
    for v in addrs:
        w = genesis_holdings[v]; h, x = m.inc[v]
        tc.assertEqual(m.seen[v][adm.R_W], w, "peak weight: weights only fall in these scenarios")
        want = spec[v]
        got = genesis_holdings[v] - (m.st.stake(v) + sum(a for _r, a in adm.unbonding_of(m.st, v)))
        tc.assertEqual(got, want, (v, h, x, w, groups[v]))
        tc.assertLessEqual(got, w)
        tc.assertIsNone(adm.slash_pending(m.st, v))
        tc.assertEqual(adm.jail_info(m.st, v)[1], 1)
        total += got
    tc.assertEqual(adm.burned(m.st), total)
    tc.assertEqual(m.st.supply() + total, sum(sc["stakes"]) + 1000 * len(sc["stakes"]))
    tc.assertEqual(m.st.supply(), held(m.st))


class TestProperties(unittest.TestCase):
    """Hypothesis: random sets, weights, infraction heights, inclusion blocks and orders."""

    @given(sc=scenario(), data=st.data())
    @settings(max_examples=int(os.environ.get("CAIRN_REVIEW_EXAMPLES", "150")), deadline=None,
              suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
    def test_order_independent_and_matches_spec(self, sc, data):
        """Inclusions after the last infraction, while all are fresh: every offender counts with every
        other (RC8, S-1), the burns equal the specification, and the supply falls by exactly them. The
        order within a block never matters. Changed for RC8: burns now depend on the inclusion blocks
        only through T, the total at the inclusion; while no weight changes (no offender unbonds), any
        two schedules give the same burns (the correlated offenders already removed count in T: S-3)."""
        hold0 = dict(zip(ADDRS, sc["stakes"]))
        m1, addrs = run(sc, sc["incl"], 0)
        m1b, _ = run(sc, sc["incl"], 777)                  # the same blocks, other orders within them
        incl2 = [data.draw(st.integers(sc["hi"] + 1, min(sc["hs"]) + sc["p"].evidence_max_age), "incl2")
                 for _ in sc["hs"]]
        m2, _ = run(sc, incl2, 12345)
        same = [(m1b, True), (m2, not any(sc["unb"]))]
        for m, eq in same:
            if not eq: continue
            for v in addrs:
                self.assertEqual(m1.st.stake(v), m.st.stake(v), v)
                self.assertEqual(adm.unbonding_of(m1.st, v), adm.unbonding_of(m.st, v), v)
            self.assertEqual(adm.burned(m1.st), adm.burned(m.st))
        for m in (m1, m2):
            check_spec(self, m, sc, addrs, hold0)
            _spec, groups = spec_burns(m, sc["p"], addrs, hold0)
            for v in addrs: self.assertEqual(sorted(groups[v]), sorted(addrs), "one window for all")
            for v in addrs:
                self.assertEqual(m.seen[v][adm.R_TOTH], sum(sc["stakes"]), "the set at the infraction")
        self.assertEqual(adm.correlation_records(m1.st), [], "settled records are pruned at the end")

    @given(sc=scenario(interleave=True))
    @settings(max_examples=int(os.environ.get("CAIRN_REVIEW_EXAMPLES", "150")), deadline=None,
              suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
    def test_any_schedule_matches_spec_with_recorded_T(self, sc):
        """Inclusions interleaved with infractions: the burns still follow the specification, never
        exceed the weight, and the supply identity holds at every block (checked inside Model.block)."""
        hold0 = dict(zip(ADDRS, sc["stakes"]))
        m, addrs = run(sc, sc["incl"])
        check_spec(self, m, sc, addrs, hold0)


# ---------------------------------------------------------------------------------------- window
PM = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=40, evidence_max_age=20,
                     commit_every=10**6, corr_mult=3, double_sign_bps=500)
XM = adm.correlation_window(PM)[0]          # RC8: 20 + 10 + 2 = 32 blocks, by inclusion height


class TestWindowAndSettlement(unittest.TestCase):
    """Rewritten for RC8: the window is by inclusion height (it was by infraction height)."""
    def test_window_is_inclusive(self):
        m = Model(PM, [1000] * 10); a, b, c = m.addrs[:3]
        m.to(3); m.block(ev=[fev(a, 3)])                                   # x = 4
        m.to(4 + XM - 1); m.block(ev=[fev(b, 4 + XM - 1)])                # x = 4 + X: with a
        m.block(ev=[fev(c, 4 + XM)])                                        # x = 5 + X: not with a
        m.settle_all()
        self.assertEqual(1000 - m.st.stake(a), 1000 * 3 * 2000 // 10_000, "a with b only: S = 2")
        # b: S = 3; a left the set at 6 but counts in T (S-3): T = 9000 + 1000
        self.assertEqual(1000 - m.st.stake(b), 1000 * 3 * 3000 // 10_000, "b with a and c: S = 3")
        # c: with b only; a is not correlated with c, so T is the set without a: 9000
        self.assertEqual(1000 - m.st.stake(c), 1000 * 3 * 2000 // 9_000, "c with b only")

    def test_settles_exactly_when_the_window_can_no_longer_grow(self):
        m = Model(PM, [1000] * 10); a = m.addrs[0]; h = 3
        m.to(3); m.block(ev=[fev(a, h)]); x = m.h
        m.to(x + XM - 1)
        self.assertIsNone(m.error((m.addrs[1], x + XM - 1)), "evidence includable in block x + X")
        m.block()
        self.assertTrue(adm.slash_pending(m.st, a), "still open after block x + X")
        m.block()
        self.assertIsNone(adm.slash_pending(m.st, a), "settled in block x + X + 1")

    def test_time_keeps_it_open_when_blocks_are_fast(self):
        p = AdmissionParams(**{**PM.to_dict(), "evidence_max_age_time": 400, "unbond_time": 500})
        m = Model(p, [1000] * 10, times=True); a = m.addrs[0]
        m.to(4, dt=1); m.block(ev=[fev(a, 3)], dt=1); x = m.h
        m.to(x + XM + 30, dt=1)                                     # the block count has passed
        r = adm.slash_pending(m.st, a)
        self.assertTrue(r, "the time half still correlates: not settled")
        tau = r[adm.R_TAU][0]                                       # the mark after x + delay - 1
        self.assertLessEqual(m.mtp() - tau, 400)
        m.settle_all(dt=1)
        self.assertGreater(m.mtp() - tau, 400)
        self.assertEqual(adm.correlation_records(m.st), [], "settled and pruned")

    def test_record_pruning_keeps_what_a_neighbour_needs(self):
        m = Model(PM, [1000] * 10); a, b = m.addrs[:2]
        m.to(3); m.block(ev=[fev(a, 3)])                          # x = 4
        m.to(8); m.block(ev=[fev(b, 8)])                          # x = 9: they count together
        m.to(4 + XM + 1)                                          # a settles; b is still open
        self.assertEqual([r[0] for r in adm.correlation_records(m.st)], [a, b], "a kept for b's S")
        m.settle_all()
        # S = 2 for b although a settled first. Changed for RC8 (S-3): a left the set at 6, before b's
        # infraction, but still counts in T: 3 x 2000 / 10000 (it was / 9000)
        self.assertEqual(1000 - m.st.stake(b), 1000 * 3 * 2000 // 10_000)
        self.assertEqual(adm.correlation_records(m.st), [])


# ---------------------------------------------------------------------------------------- unbonding, locks
class TestHoldingsAndLocks(unittest.TestCase):
    def test_full_withdrawal_queue_is_held_then_free_again(self):
        p = AdmissionParams(**{**PM.to_dict(), "max_unbonding": 3, "min_bond": 100})
        m = Model(p, [1000] * 10); a = m.addrs[0]
        for _ in range(3):
            m.block(txs=[lambda s, h: unbond(s, a, 100, h, p)])
        self.assertEqual(len(adm.unbonding_of(m.st, a)), 3)
        m.block(ev=[fev(a, 1)])
        self.assertEqual(adm.unbonding_of(m.st, a), [], "the whole queue returns to the held stake")
        self.assertEqual(m.st.stake(a), 1000 - 50)
        with self.assertRaises(AdmissionError) as cm: unbond(m.st, a, 100, m.h + 1, p)
        self.assertIn("held", str(cm.exception))
        m.settle_all()
        self.assertEqual(m.st.stake(a), 700, "3 x 1/10 of its weight burned in all")
        m.block(txs=[lambda s, h: unbond(s, a, m.st.stake(a), h, p)])
        self.assertEqual(m.st.stake(a), 0)
        self.assertEqual(sum(x for _r, x in adm.unbonding_of(m.st, a)), 700)
        self.assertEqual(adm.exit_room(m.st, m.h + 1, p)[2], 0, "a tombstoned offender's exit uses no exit room")

    def test_lock_and_slash_never_negative_and_no_escape(self):
        cliff, end = T0 + 1_000, T0 + 11_000
        m = Model(PM, [1000] * 10, times=True, locks=[(ADDRS[0], 1000, cliff, end)])
        a = m.addrs[0]
        m.to(3); m.block(ev=[fev(a, 2)])
        m.settle_all()
        self.assertEqual(m.st.stake(a), 700, "3 x 1/10 burned, from locked stake")
        need = adm.locked_at(adm.lock_of(m.st, a), m.mtp())
        self.assertGreater(need, m.st.stake(a), "the lock now exceeds the stake")
        with self.assertRaises(AdmissionError) as cm: unbond(m.st, a, 100, m.h + 1, PM)
        self.assertIn("locked", str(cm.exception))
        # as the lock decays, exactly max(0, stake - locked) becomes unbondable, never more
        while True:
            now = m.mtp(); need = adm.locked_at(adm.lock_of(m.st, a), now)
            free = max(0, m.st.stake(a) - need)
            if free >= 100: break
            m.block(dt=200)
        with self.assertRaises(AdmissionError): unbond(m.st, a, free + 1, m.h + 1, PM)
        m.block(txs=[lambda s, h: unbond(s, a, free, h, PM)])
        self.assertEqual(m.st.stake(a), 700 - free)

    def test_lock_with_stake_below_min_bond_waits_for_the_lock_end(self):
        """Info: after a large burn the stake may be below min_bond while part of it is still locked.
        Nothing can be unbonded (a partial unbond must leave min_bond or nothing) until the lock ends."""
        p = AdmissionParams(**{**PM.to_dict(), "min_bond": 100, "double_sign_bps": 9_500, "corr_mult": 0})
        cliff, end = T0 + 100, T0 + 100_000
        m = Model(p, [1000] * 4, times=True, locks=[(ADDRS[0], 1000, cliff, end)])
        a = m.addrs[0]
        m.to(3); m.block(ev=[fev(a, 2)])
        self.assertEqual(m.st.stake(a), 50)
        m.to(m.h + 5, dt=20_000)                       # part of the lock released, more than 50 still locked
        need = adm.locked_at(adm.lock_of(m.st, a), m.mtp())
        self.assertLess(0, need)
        for amt in range(1, 51):
            with self.assertRaises(AdmissionError): unbond(m.st, a, amt, m.h + 1, p)
        m.to(m.h + 12, dt=100_000)                     # past the lock's end
        self.assertEqual(adm.locked_at(adm.lock_of(m.st, a), m.mtp()), 0)
        m.block(txs=[lambda s, h: unbond(s, a, 50, h, p)])
        self.assertEqual(m.st.stake(a), 0)


# ---------------------------------------------------------------------------------------- simultaneous slashing
class TestMassSlashing(unittest.TestCase):
    def test_everyone_double_signs_set_is_kept_with_zero_stake(self):
        """A shared software defect makes every validator double-sign at one height. Each loses all of
        its weight (3 x 100 % capped). The chain does not halt: an empty set never replaces a set, so
        the tombstoned validators keep voting, now with no stake behind their weight, until another
        candidate bonds; that candidate then takes the whole set at the next boundary (no entry cap)."""
        p = AdmissionParams(**{**PM.to_dict(), "max_validators": 4, "max_candidates": 5})
        m = Model(p, [1000, 1000, 1000, 1000, 500]); vs = m.addrs[:4]; out = m.addrs[4]
        self.assertEqual(set(adm.latest_set(m.st)), set(vs))
        m.to(3); m.block(ev=[fev(v, 3) for v in vs])
        m.to(m.h + p.delay)
        self.assertEqual(set(adm.set_at(m.st, m.h + 1)), set(vs), "the tombstoned set stays in force")
        m.settle_all()
        self.assertEqual([m.st.stake(v) for v in vs], [0] * 4)
        self.assertEqual(adm.burned(m.st), 4000)
        nb = -(-(m.h + 1) // p.epoch) * p.epoch
        m.to(nb + p.delay)
        self.assertEqual(adm.set_at(m.st, m.h + 1), {out: 500}, "a candidate takes the whole set at once")

    def test_two_thirds_removed_at_once_the_rest_continue(self):
        m = Model(PM, [1000] * 9); bad = m.addrs[:6]
        m.to(3); m.block(ev=[fev(v, 3) for v in bad])
        m.to(m.h + PM.delay)
        self.assertEqual(set(adm.set_at(m.st, m.h + 1)), set(m.addrs[6:]))
        m.settle_all()
        self.assertEqual(adm.burned(m.st), 6000, "S/T = 2/3: 3 x 2/3 caps at 100 %")

    def test_expected_loss_table(self):
        """Burn per offender when k of 10 equal validators double-sign together."""
        rows = {}
        for k in (1, 2, 3, 5, 10):
            m = Model(PM, [1000] * 10)
            m.to(3); m.block(ev=[fev(v, 3) for v in m.addrs[:min(k, 8)]])
            if k > 8: m.block(ev=[fev(v, 3) for v in m.addrs[8:k]])
            m.settle_all(); rows[k] = adm.burned(m.st) // k
        self.assertEqual(rows[1], 300)          # 1 of 10: 3 x 10 % = 30 %
        self.assertEqual(rows[2], 600)
        self.assertEqual(rows[3], 900)
        self.assertEqual(rows[5], 1000)
        self.assertEqual(rows[10], 1000)


# ---------------------------------------------------------------------------------------- real signatures
PS = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=20, max_candidates=30, unbond_delay=80,
                     evidence_max_age=60, double_sign_bps=500, commit_every=2, commit_lag=2, live_window=400,
                     min_signed_bps=1000, jail_blocks=12, corr_mult=3)
K12 = _keys(12)


class TestDecoyEvidence(unittest.TestCase):
    """S-1: a coalition of a third of the weight double-signs at one height. Honest evidence costs
    each member everything. Self-incriminating evidence at decoy heights (each member alone in its
    window) is accepted first and the real evidence is then refused as 'already tombstoned'."""
    H = 68

    def _run(self, d, decoy: bool):
        net = Net(d, K12, [W] * 12, PS); bad = K12[8:]
        net.to(self.H + 2)
        real = [_ev(k, self.H, net.n.chain_id, "aa", "bb") for k in bad]
        if decoy:
            ev = [_ev(k, self.H - 6 * (i + 1), net.n.chain_id, "cc", "dd") for i, k in enumerate(bad)]
            net.step(ev=ev)
            for e in real: self.assertIn("already tombstoned", net.error(ev=[e]))
        else:
            net.step(ev=real)
        net.to(self.H + 3 + adm.correlation_window(PS)[0] + 1)          # included at H + 3
        self.assertEqual(adm.correlation_records(net.n.state), [])
        self.assertEqual(net.held(), net.n.state.supply())
        return sum(W - net.n.state.stake(k[0]) for k in bad)

    def test_S1_measured(self):
        """RC7 measured 25 % each with decoys. RC8: the same as with the real evidence."""
        with tempfile.TemporaryDirectory() as d:
            honest = self._run(d, False)
        with tempfile.TemporaryDirectory() as d:
            dec = self._run(d, True)
        self.assertEqual(honest, 4 * W, "real evidence: 3 x 4/12 = 100 % each")
        self.assertEqual(dec, 4 * W, "decoys: included together, so 3 x 4/12 = 100 % each too")

    def test_S1_coalition_cannot_escape_by_decoys(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._run(d, True), 4 * W)


class TestEvidencePoolDecoy(unittest.TestCase):
    """S-2: the pool keeps one evidence per validator, the first. A decoy that expires before it can
    be included occupies the slot while the real double-sign is observed; the real evidence is
    dropped, never relayed, and lost when the decoy is pruned."""

    def test_S2_real_evidence_survives_an_expiring_decoy(self):
        from .test_slashing import _node, Chain, K, _vote as v2, _ev as ev2, P
        from .bft_net import ConsensusValidator

        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d, "cv")
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
                c = Chain(cv.node); c.to(10); cv._start_height()             # deciding height 11
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]
                decoy = ev2(bad, 11 - P.evidence_max_age, cv.chain, "cc", "dd")   # fresh at 11 only
                await send({"t": "evid", "e": decoy})
                self.assertEqual(list(cv._evpool), [bad[0]])
                await send(v2(bad, 10, 0, PRECOMMIT, "aa", cv.chain))          # the real double-sign
                await send(v2(bad, 10, 0, PRECOMMIT, "bb", cv.chain))
                real = ev2(bad, 10, cv.chain, "aa", "bb")
                c.step(); cv._start_height()                                   # 11 committed without it
                self.assertIsNone(adm.evidence_error(reg, cv.node.state, real, 12, P), "real is still valid")
                self.assertIn(bad[0], cv._evpool, "the real evidence must still be held")
        asyncio.run(go())

    def test_S2_measured(self):
        """The same sequence. RC7: only the decoy was pooled, and the pool ended empty. RC8: the real
        evidence replaces the decoy, survives the block, and the next block punishes the offender."""
        from .test_slashing import _node, Chain, K, _vote as v2, _ev as ev2, P
        from .bft_net import ConsensusValidator

        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d, "cv")
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
                c = Chain(cv.node); c.to(10); cv._start_height()
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]
                await send({"t": "evid", "e": ev2(bad, 11 - P.evidence_max_age, cv.chain, "cc", "dd")})
                await send(v2(bad, 10, 0, PRECOMMIT, "aa", cv.chain))
                await send(v2(bad, 10, 0, PRECOMMIT, "bb", cv.chain))
                self.assertEqual(cv.stats.get("ev_pooled"), 2, "the decoy, then the real evidence")
                self.assertEqual(cv.stats.get("ev_replaced"), 1)
                c.step(); cv._start_height()
                self.assertEqual(cv._evpool[bad[0]]["a"]["h"], 10, "the real evidence is kept")
                c.step(ev=cv._select_evidence(12)); cv._start_height()
                self.assertEqual(adm.jail_info(cv.node.state, bad[0])[1], 1, "punished")
                self.assertEqual(cv._evpool, {})
        asyncio.run(go())


class TestInclusionTimingChangesT(unittest.TestCase):
    """S-3: a (infraction 3) and b (infraction 10) in one window. If a's evidence is included at 4,
    a leaves the set at 6 and b's T is 7 W; included at 11, b's T is 8 W."""

    def _b_burn(self, d, early: bool):
        from .test_rc7_rules import PC
        net = Net(d, K8, [W] * 8, PC); a, b = K8[6], K8[7]
        net.to(3)
        if early: net.step(ev=[_ev(a, 3, net.n.chain_id)])
        net.to(10)
        evs = [_ev(b, 10, net.n.chain_id)] + ([] if early else [_ev(a, 3, net.n.chain_id)])
        net.step(ev=evs)                                                  # block 11
        net.to(11 + adm.correlation_window(PC)[0] + 1)                    # both settled
        self.assertEqual(adm.correlation_records(net.n.state), [])
        return W - net.n.state.stake(b[0]), W - net.n.state.stake(a[0])

    def test_S3_measured(self):
        """RC7: b paid 6/7 or 6/8 depending on when a's evidence was included. RC8: 6/8 both ways."""
        with tempfile.TemporaryDirectory() as d: early = self._b_burn(d, True)
        with tempfile.TemporaryDirectory() as d: late = self._b_burn(d, False)
        self.assertEqual(early, (W * 6 // 8, W * 6 // 8))
        self.assertEqual(late, (W * 6 // 8, W * 6 // 8))

    def test_S3_burn_does_not_depend_on_inclusion_time(self):
        with tempfile.TemporaryDirectory() as d: early = self._b_burn(d, True)
        with tempfile.TemporaryDirectory() as d: late = self._b_burn(d, False)
        self.assertEqual(early, late)


class TestDecoyScale(unittest.TestCase):
    """S-1 at scale (model): 30 equal validators, a coalition of 10 (a third). Under RC7 the evidence
    window held about G = evidence_max_age // (W + 1) disjoint correlation windows (by infraction
    height) before the attack height, and the coalition spread its decoys over them: with the RC7
    mainnet values a third paid 5 %. RC8 correlates by inclusion: the decoys are included together, and
    the coalition pays 100 % as with the real evidence."""

    def _coalition_loss(self, decoy: bool, W_=5, ema=63):
        p = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=40, max_candidates=50,
                            unbond_delay=10 + 2 + ema, evidence_max_age=ema, commit_every=10**6,
                            corr_mult=3, double_sign_bps=500)
        m = Model(p, [1000] * 30); bad = m.addrs[20:]; H = ema + 2
        m.to(H + 1)
        G = (ema - 3) // (W_ + 1)           # decoys must stay fresh until the second evidence block
        if decoy:
            evs = [fev(v, H - (W_ + 1) * (1 + i % G)) for i, v in enumerate(bad)]
        else:
            evs = [fev(v, H) for v in bad]
        for e in evs: self.assertIsNone(m.error(e), e)
        while evs: m.block(ev=evs[:8]); evs = evs[8:]
        m.settle_all()
        return adm.burned(m.st), G

    def test_S1_scale(self):
        honest, _ = self._coalition_loss(False)
        dec, G = self._coalition_loss(True)
        self.assertEqual(G, 10)
        self.assertEqual(honest, 10 * 1000, "a third together: 100 % each")
        self.assertEqual(dec, 10 * 1000, "decoys at ten heights, included together: still 100 % each")
        mn = adm.network_params({"epoch": 720, "delay": 2, "unbond_delay": 362_880,
                                 "evidence_max_age": 362_158, "jail_blocks": 720}, 5.0)
        self.assertEqual(adm.correlation_window(mn), (362_880, 1_810_790),
                         "mainnet: the window spans the whole evidence window (about 21 days)")


class TestDuplicates(unittest.TestCase):
    def test_duplicate_forms(self):
        from .test_rc7_rules import PC
        with tempfile.TemporaryDirectory() as d:
            net = Net(d, K8, [W] * 8, PC); bad, oth = K8[7], K8[6]; c = None
            net.to(5); c = net.n.chain_id
            e = _ev(bad, 3, c)
            self.assertIsNotNone(net.error(ev=[e, e]), "the same pair twice in one block")
            mirrored = {"a": e["b"], "b": e["a"]}
            self.assertIn("canonical order", net.error(ev=[mirrored]))
            third = _ev(bad, 3, c, "aa", "cc")                             # another conflicting pair
            self.assertIsNotNone(net.error(ev=[e, third]), "two pairs, one validator, one block")
            pv = make_evidence(_vote(oth, 4, 1, PREVOTE, "aa", c), _vote(oth, 4, 1, PREVOTE, "", c))
            self.assertIsNone(net.error(ev=[pv]), "prevote equivocation (block vs NIL) is evidence too")
            net.step(ev=[e])
            for later in (third, _ev(bad, 4, c), _ev(bad, 3, c, "bb", "cc")):
                self.assertIn("already tombstoned", net.error(ev=[later]))
            self.assertEqual(len(adm.correlation_records(net.n.state)), 1)
            self.assertEqual(adm.burned(net.n.state), W * 5 // 100, "punished once")


class TestKeyRotation(unittest.TestCase):
    def test_old_key_evidence_still_punishable_and_rotation_does_not_evade(self):
        from .test_rc7_rules import PC
        with tempfile.TemporaryDirectory() as d:
            new = _keys(1)[0]
            net = Net(d, K8, [W] * 8, PC); v = K8[7]; c = None
            net.up = [k[0] for k in K8[:7]]                                # v's node is not signing commits
            net.to(2); c = net.n.chain_id
            net.step([sign_setkey(net, v, new[0])])                         # h=3; in force at 12
            net.to(13)
            self.assertEqual(adm.keys_at(net.n.state, 13), {v[0]: new[0]})
            old = _ev(v, 9, c)                                             # height 9: the account key signed
            self.assertIsNone(net.error(ev=[old]), "old-key evidence for an old height is accepted")
            self.assertIsNotNone(net.error(ev=[_ev(v, 12, c)]), "the old key cannot sign for height 12")
            nv = lambda b: {"t": "vote", "h": 12, "r": 0, "s": PRECOMMIT, "b": b, "v": v[0], "pk": new[1].hex(),
                            "sig": reg.sign(SUITE, "vote", new[2], vote_bytes(12, 0, PRECOMMIT, b, c, v[0])).hex()}
            ne = make_evidence(nv("aa"), nv("bb"))
            self.assertIsNone(net.error(ev=[ne]), "new-key evidence for a later height is accepted")
            net.step(ev=[old])
            self.assertIn("already tombstoned", net.error(ev=[ne]))
            self.assertEqual(adm.correlation_records(net.n.state)[0][:2], [v[0], 9], "record is by account")


def sign_setkey(net, k, key_addr):
    from .consensus_min import Tx, sign_tx
    return sign_tx(reg, Tx(k[0], key_addr, 0, net.n.state.nonce(k[0]) + 1, 0, SUITE, k[1], kind="setkey"),
                   k[2], net.n.chain_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
