"""
proto.test_review_time: RC7 pre-publication review, workstream 2 (time-based security guarantees).
Finding ids T-n (see the review report). Run: python -m proto.test_review_time
(unit classes need no network; TestLiveClockSkew binds 127.0.0.1 ports 9220-9227 only).
Written against RC7, whose future limit (MAX_FUTURE) was two hours; RC8 lowered it to 600 s. The tests
use MAX_FUTURE, so where a comment below says "two hours" or "2 h", read MAX_FUTURE.

What is checked, and how:
- MTP arithmetic (property-based, on a bare State with the real proto.blocktime functions): the
  median time past never falls; once any block is applied it rises at least one second per six
  blocks whatever valid times proposers choose (the bound admission._mark_ring relies on), and five
  is the longest run with no rise; with the two-hour node rule it never passes the accepting clocks
  by more than MAX_FUTURE.
- Adversarial proposer-time simulation with the real stake-weighted proposer (bft.weighted_proposer):
  how far an adversary holding a fraction f of the stake can push the MTP ahead of honest clocks, or
  hold it back, with and without withholding votes and with honest round failures.
- Deterministic execution under different node clocks: the same block sequence (future-dated
  blocks, a burst, a 30-day halt, unbonding, evidence) replayed by nodes whose clocks are skewed by
  -2 h .. +30 days gives identical state roots at every height; a node more than two hours slow
  defers and then reaches the same roots; a restart with another clock changes nothing.
- Halts and epoch boundaries: unbond release needs blocks AND time from the set change; evidence of
  an infraction before a long halt stays includable; property-based: whenever an unbonded amount
  is released, evidence of the last height it voted can no longer be included, and every time mark
  equals the MTP its block saw (random paces: bursts, normal, slow, jumps across boundaries).
- Worst-case early release of a genesis stake lock by adversary class (< 1/3, 1/3 .. 2/3, > 2/3).
- V-106 weak-subjectivity clock check margins (T-1), a network whose genesis_time lies more than
  the window before launch (T-2), and a block time beyond MAX_TIME judged early instead of invalid
  (T-6): kept as expected failures in the RC7 review. RC8 fixes T-1 and T-6 (ordinary tests now);
  T-2 stays an expected failure by design (see its docstring).
- T-3 (a minority plus honest round failures reaches the two-hour push) and T-4 (a third of the
  stake with slow clocks drags chain time and throughput) are shown by TestAdversarialMtp and
  TestLiveClockSkew.
- Validators with skewed clocks: the validity matrix (block_error) and a live 4-validator network
  with one validator three hours fast, and with half of the stake three hours slow.
"""
import asyncio, os, random, tempfile, time, types, unittest
from hypothesis import HealthCheck, given, settings, strategies as st
from . import admission as adm
from . import blocktime as bt
from . import checkpoints as CP
from .admission import AdmissionParams
from .bft import weighted_proposer
from .bft_net import ConsensusValidator
from .blocktime import MAX_FUTURE, BlockFromFuture
from .monetary import PEB, ScheduleGPolicy
from .node import Node, DEV_GENESIS_TIME
from .p2p import block_from_dict, block_to_dict
from .txmodel import State
from . import test_rc7_rules as R7
from . import test_locks as TL

reg = R7.reg
K8, W, C0 = R7.K8, R7.W, R7.C0
DAY = 86_400


# ------------------------------------------------------------------------------------- MTP arithmetic
def _state(g=1_000_000):
    s = State(); bt.set_genesis_time(s, g); return s


def _apply(s, h, t):
    bt.check_mtp(s, h, t); bt.record_time(s, t)


class TestMtpArithmetic(unittest.TestCase):
    @settings(max_examples=300, deadline=None)
    @given(st.lists(st.one_of(st.just(0), st.integers(0, 3), st.integers(0, 10**6)), min_size=1, max_size=80))
    def test_monotone_and_one_second_per_six_blocks(self, offs):
        """Any valid times (each block at MTP + 1 + offset, so times need not increase): the MTP never
        falls, and it is strictly higher after any six blocks (admission.MAX_BLOCKS_PER_MTP_SECOND)."""
        s = _state(); hist = [bt.median_time_past(s)]
        for i, o in enumerate(offs):
            _apply(s, i + 1, hist[-1] + 1 + o); hist.append(bt.median_time_past(s))
        for a, b in zip(hist, hist[1:]): self.assertLessEqual(a, b)
        for i in range(len(hist) - 6): self.assertLess(hist[i], hist[i + 6], (i, offs))
        self.assertEqual(adm.MAX_BLOCKS_PER_MTP_SECOND, 6)

    def test_five_is_the_longest_flat_run(self):
        """The bound is tight: an exhaustive search over small time choices finds runs of five blocks
        that leave the MTP unchanged, and none of six."""
        def med(w): return sorted(w)[len(w) // 2]
        best = 0
        def dfs(w, m, depth):
            nonlocal best
            best = max(best, depth)
            if depth > 7: return
            for t in (m + 1, m + 2, 10**9):
                w2 = w[1:] + (t,)
                if med(w2) == m: dfs(w2, m, depth + 1)
        for init in ((100, 100, 100, 100, 100, 5, 0, 1, 2, 3, 4), (5,) * 6 + (0,) * 5, tuple(range(11))):
            dfs(init, med(init), 0)
        self.assertEqual(best, 5)

    @settings(max_examples=200, deadline=None)
    @given(st.lists(st.tuples(st.integers(0, 600), st.integers(-3 * MAX_FUTURE, MAX_FUTURE)), min_size=1, max_size=60))
    def test_never_more_than_two_hours_past_the_accepting_clocks(self, steps):
        """Each block is accepted by a node whose (non-decreasing) clock is `c`: t <= c + MAX_FUTURE.
        Then the MTP never exceeds the latest accepting clock + MAX_FUTURE."""
        s = _state(); c = 1_000_000.0
        for i, (dc, want) in enumerate(steps):
            c += dc
            t = max(bt.median_time_past(s) + 1, int(c) + want)
            if t > c + MAX_FUTURE: continue                       # not accepted: no block
            _apply(s, i + 1, t)
            self.assertLessEqual(bt.median_time_past(s), c + MAX_FUTURE)


# ------------------------------------------------------------------- adversarial proposer-time simulation
def simulate(f, blocks=4000, strategy="push", withhold=False, p_fail=0.0, interval=5.0, adv_interval=None,
             timeout=2.0, n_honest=12, seed=1):
    """Proposer slots from bft.weighted_proposer (slot = height + round, as bft.Engine). One adversary
    validator holds fraction f; honest validators' clocks are exact (= real). A block is finalized iff
    MTP < t <= real + MAX_FUTURE (what honest validators prevote) and, when withhold is set (f >= 1/3),
    only if the adversary proposed it. Honest proposers use node.next_block_time: max(clock, MTP + 1).
    strategy "push": adversary blocks at real + MAX_FUTURE; "stall": at MTP + 1.
    Returns (max MTP - real, final MTP - real, blocks per real second)."""
    rng = random.Random(seed); tot = 10**9; a = int(f * tot)
    stakes = {f"h{i:03d}": (tot - a) // n_honest for i in range(n_honest)}; stakes["a"] = a
    g = 1_700_000_000; real = float(g + 3600); s = _state(g)
    h, r, lead = 1, 0, float("-inf"); start = real
    adv_interval = interval if adv_interval is None else adv_interval
    while h <= blocks:
        prop = weighted_proposer(stakes, h + r); m = bt.median_time_past(s)
        if prop == "a":
            t = int(real) + MAX_FUTURE if strategy == "push" else m + 1
            t = max(t, m + 1)
        else:
            t = max(int(real), m + 1)
        ok = m < t <= real + MAX_FUTURE
        if prop != "a" and (withhold or rng.random() < p_fail): ok = False
        if not ok:
            r += 1; real += timeout; continue
        _apply(s, h, t); h += 1; r = 0
        real += adv_interval if prop == "a" else interval
        lead = max(lead, bt.median_time_past(s) - real)
    return lead, bt.median_time_past(s) - real, blocks / (real - start)


class TestAdversarialMtp(unittest.TestCase):
    def test_below_a_third_cannot_move_the_mtp_ahead(self):
        """With f < 1/3 the golden-ratio slots give the adversary at most 5 of any 11 consecutive
        blocks, so its future-dated blocks never form the median: the MTP stays behind honest clocks."""
        for f in (0.05, 0.2, 0.3, 0.33):
            lead, _end, _bps = simulate(f, blocks=3000)
            self.assertLessEqual(lead, 0, f)

    def test_a_third_or_more_reaches_two_hours_never_more(self):
        """f >= 1/3 can block honest proposals (withholding its votes), so every finalized block is its
        own: the MTP is pushed to ~ real + 2 h and held there, never past it."""
        for f in (0.34, 0.5, 0.66):
            lead, end, _bps = simulate(f, blocks=2000, withhold=True)
            self.assertGreater(lead, MAX_FUTURE - 60, f); self.assertLessEqual(lead, MAX_FUTURE, f)

    def test_honest_round_failures_let_a_minority_push(self):
        """Below a third, honest rounds that fail (network faults, DoS of honest proposers) hand later
        slots to the next proposer (slot = height + round, reused by the next height), so the adversary
        can reach 6 of 11 and lift the MTP; the two-hour bound still holds (T-3)."""
        worst = max(simulate(0.2, blocks=6000, p_fail=0.1, seed=s)[0] for s in range(3))
        self.assertGreater(worst, MAX_FUTURE - 600); self.assertLessEqual(worst, MAX_FUTURE)
        print(f"    f=0.20, 10 % of honest rounds failing: MTP up to {worst:.0f} s ahead of honest clocks")

    def test_stall_needs_a_third_and_drags_chain_time(self):
        """Holding the MTP back (blocks at MTP + 1) needs the median too: below a third it fails;
        withholding votes it works, and chain time falls behind the clock without limit (time-based
        releases wait; nothing is released early)."""
        _l, end_minor, _ = simulate(0.3, blocks=3000, strategy="stall")
        self.assertGreater(end_minor, -120, "a minority cannot hold the MTP back")
        _l, end_major, _ = simulate(0.4, blocks=3000, strategy="stall", withhold=True)
        self.assertLess(end_major, -3600, "with withheld votes chain time lags by hours")

    def test_issuance_pace_without_pacing(self):
        """Pacing is node policy: an adversary proposing at once (no block_interval wait) raises the
        block rate (and so issuance per real second, which counts blocks) by about 1 / (1 - f)."""
        _l, _e, bps = simulate(0.3, blocks=3000, adv_interval=0.05)
        self.assertGreater(bps * 5.0, 1.3)


# -------------------------------------------------------------------------- determinism across clocks
PT = R7.PT


class Chain:
    """A Net (test_rc7_rules) driven with explicit block times and a separate 'real' clock. Every block
    satisfies t <= real + MAX_FUTURE: honest validators with exact clocks would prevote it."""
    def __init__(self, d, p=PT, name="ref.db"):
        self.net = R7.Net(d, K8[:4], [W] * 4, p, name=name); self.real = C0; self.reals = []

    @property
    def n(self): return self.net.n

    def step(self, t=None, txs=(), ev=(), dreal=5.0):
        self.real += dreal
        tt = int(self.real) if t is None else t
        tt = max(tt, bt.median_time_past(self.n.state) + 1)
        if tt > self.real + MAX_FUTURE: self.real = tt - MAX_FUTURE   # no honest prevote before: wait
        self.net.t = tt; self.net.step(txs, ev, dt=0); self.reals.append(self.real)

    def mtp(self): return bt.median_time_past(self.n.state)


def _replay(d, ch, name, skew, restart_at=None, restart_skew=None):
    """Apply ch's blocks to a fresh node whose clock is the real time of each block + skew. A block
    from the future is deferred (BlockFromFuture) and applied once the clock reaches time - 7200, as
    bft_net does. Returns (roots by height, number of deferrals)."""
    m = ch.net._fresh(os.path.join(d, name)); roots = []; waits = 0
    clock = {"t": 0.0}; m.clock = lambda: clock["t"]
    for i, bd in enumerate(ch.net.items):
        if restart_at is not None and i == restart_at:
            path = m.path; m.close(); m = Node(path, {}, reg); m.clock = lambda: clock["t"]
            skew = restart_skew
        b = block_from_dict(bd); clock["t"] = max(clock["t"], ch.reals[i] + skew)
        try:
            m.apply_block(b)
        except BlockFromFuture as e:
            waits += 1
            assert b.time > clock["t"] + MAX_FUTURE and e.wait > 0
            clock["t"] = b.time - MAX_FUTURE                       # the node waits for its clock
            m.apply_block(b)
        roots.append(m.state.root())
    m.close()
    return roots, waits


class TestDeterminismAcrossClocks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(); d = cls.tmp.name
        ch = cls.ch = Chain(d); v, bad = K8[1], K8[3]; roots = cls.roots = []
        def rec(): roots.append(ch.n.state.root())
        for _ in range(12): ch.step(); rec()
        ch.step(txs=[ch.net.tx(v, "unbond", W // 10, 1)]); rec()           # u = 13
        for _ in range(7): ch.step(t=int(ch.real) + MAX_FUTURE - 1); rec()  # future-dated by a proposer
        for _ in range(40): ch.step(dreal=0.2); rec()                       # a burst at MTP + 1
        ch.step(dreal=30 * DAY); rec()                                      # a 30-day halt
        ch.step(ev=[R7._ev(bad, 58, ch.n.chain_id)]); rec()                 # evidence after the halt
        for _ in range(40): ch.step(dreal=60); rec()
        cls.final = ch.n.state.root()
        assert adm.jail_info(ch.n.state, bad[0])[1] == 1, "the evidence applied"
        assert not adm.unbonding_of(ch.n.state, v[0]), "the unbond was released"

    @classmethod
    def tearDownClass(cls): cls.ch.n.close(); cls.tmp.cleanup()

    def test_same_roots_for_any_clock_skew(self):
        for i, skew in enumerate((-MAX_FUTURE + 1, -3600, -60, 0, 60, 3600, MAX_FUTURE, 30 * DAY)):
            roots, waits = _replay(self.tmp.name, self.ch, f"skew{i}.db", skew)
            self.assertEqual(roots, self.roots, skew)
            if skew >= 0: self.assertEqual(waits, 0, skew)     # slower clocks may wait for future-dated blocks

    def test_slow_node_defers_then_converges(self):
        roots, waits = _replay(self.tmp.name, self.ch, "slow.db", -3 * 3600)
        self.assertGreater(waits, 0)
        self.assertEqual(roots, self.roots)

    def test_restart_with_another_clock(self):
        roots, _w = _replay(self.tmp.name, self.ch, "restart.db", 0, restart_at=30, restart_skew=-5000)
        self.assertEqual(roots, self.roots)
        roots, _w = _replay(self.tmp.name, self.ch, "restart2.db", -9000, restart_at=61, restart_skew=DAY)
        self.assertEqual(roots, self.roots)


# --------------------------------------------------------------------------- halts and epoch boundaries
class TestHaltAndBoundaries(unittest.TestCase):
    def test_halt_after_the_set_change(self):
        """A 30-day halt after the set change: time is satisfied, so the release waits for blocks
        (u + unbond_delay); evidence of an infraction before the halt is still includable after it."""
        with tempfile.TemporaryDirectory() as d:
            ch = Chain(d); v, bad = K8[1], K8[3]
            for _ in range(12): ch.step()
            ch.step(txs=[ch.net.tx(v, "unbond", W // 10, 1)]); u = ch.n.height()
            while ch.n.height() < 25: ch.step()
            e = R7._ev(bad, 24, ch.n.chain_id)
            ch.step(dreal=30 * DAY)                                         # height 26
            while ch.n.height() < u + PT.unbond_delay - 1:
                ch.step(); self.assertTrue(adm.unbonding_of(ch.n.state, v[0]), ch.n.height())
            ch.step(); self.assertFalse(adm.unbonding_of(ch.n.state, v[0]), "released at u + unbond_delay")
            # 24 is 9 blocks back: outside evidence_max_age (8) but its mark (3, height 32) lies after
            # the halt, so the time window keeps it includable
            self.assertGreater(ch.n.height() + 1 - 24, PT.evidence_max_age)
            self.assertIsNone(ch.net.error(ev=[e], dt=0))

    def test_halt_before_the_set_change_does_not_count(self):
        """The release clock starts at the mark after the set change: a halt between the unbond and
        that change does not shorten the wait."""
        with tempfile.TemporaryDirectory() as d:
            ch = Chain(d); v = K8[1]
            for _ in range(12): ch.step()
            ch.step(txs=[ch.net.tx(v, "unbond", W // 10, 1)]); u = ch.n.height()
            ch.step(dreal=30 * DAY)                                         # height 14, before boundary 20
            while ch.n.height() < u + PT.unbond_delay + 5: ch.step()
            self.assertTrue(adm.unbonding_of(ch.n.state, v[0]), "blocks passed, the 1,000 s have not")
            mark = adm.mark_upper(ch.n.state, adm.unbond_mark(u, PT), PT, ch.mtp())
            while adm.unbonding_of(ch.n.state, v[0]):
                before = ch.mtp(); ch.step(dreal=60)
            self.assertGreaterEqual(before, mark + PT.unbond_time)

    @settings(max_examples=12, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(u=st.integers(11, 30),
           pace=st.lists(st.tuples(st.integers(1, 15), st.sampled_from([0.0, 0.2, 1.0, 5.0, 60.0, 400.0, 7200.0, 86400.0])),
                         min_size=1, max_size=8),
           push=st.booleans())
    def test_release_never_before_evidence_expires(self, u, pace, push):
        """Unbond at any height, then random paces (bursts, normal, slow, jumps across epoch boundaries,
        optionally future-dated blocks): (1) every time mark equals the MTP its block saw; (2) marks never
        fall; (3) when the amount is released, evidence of the last height it voted is refused from
        the next block on; (4) until then, release has not happened (the period is in blocks AND time)."""
        with tempfile.TemporaryDirectory() as d:
            ch = Chain(d); v = K8[1]
            while ch.n.height() < u - 1: ch.step()
            ch.step(txs=[ch.net.tx(v, "unbond", W // 2, 1)])
            k = adm.unbond_mark(u, PT); last = k * PT.epoch + PT.delay - 1
            marks = {}; segs = list(pace) + [(400, 60.0)]
            done = False
            for cnt, dr in segs:
                for _ in range(cnt):
                    seen = ch.mtp(); h = ch.n.height() + 1
                    ch.step(t=(int(ch.real + dr) + MAX_FUTURE - 1) if push and dr >= 60 else None, dreal=dr)
                    if h >= PT.delay and (h - PT.delay) % PT.epoch == 0:
                        j = (h - PT.delay) // PT.epoch; marks[j] = adm._mark(ch.n.state, j, PT)
                        self.assertEqual(marks[j], seen, "mark = the MTP its block saw")
                        if j - 1 in marks: self.assertLessEqual(marks[j - 1], marks[j])
                    if not adm.unbonding_of(ch.n.state, v[0]):
                        self.assertGreaterEqual(ch.n.height(), u + PT.unbond_delay)
                        self.assertFalse(adm.evidence_fresh(ch.n.state, last, ch.n.height() + 1, PT),
                                         f"released at {ch.n.height()} while evidence for {last} is acceptable")
                        done = True; break
                    if ch.n.height() > 1500: break
                if done: break
            self.assertTrue(done)


# ---------------------------------------------------------------- lock early release by adversary class
class TestLockEarlyRelease(unittest.TestCase):
    """A lock with cliff == end: all locked through the cliff, free after it. 'early' = cliff minus
    the real (honest) clock at the first block that can carry the founder's unbond."""
    def _node(self, d, cliff, name="l.db"):
        return TL.node(d, name, locks=[(TL.F[0], 10_000, cliff, cliff)])

    def _first_release(self, n, real, gen_time, step_real):
        """Blocks with times from gen_time(real, mtp); returns the real clock at the first block whose
        unbond is valid for nodes with exact clocks."""
        while True:
            n.clock = lambda: real
            t = max(gen_time(real), n.median_time_past() + 1)
            if t <= real + MAX_FUTURE:
                b = TL.block(n, [TL.tx(n, TL.F, "unbond", 10_000)], t=t)
                if n.block_error(b) is None: return real
                n.apply_block(TL.block(n, t=t))
            real += step_real

    def test_minority_none_third_two_hours_majority_two_hours_per_observer(self):
        with tempfile.TemporaryDirectory() as d:
            cliff = TL.GT + 50_000
            # < 1/3, no honest round failures: at most 5 of 11 blocks future-dated -> no early release
            n = self._node(d, cliff, "a.db"); i = [0]
            def minority(real):
                i[0] += 1; return int(real) + (MAX_FUTURE if i[0] % 11 < 5 else 0)
            early = cliff - self._first_release(n, TL.GT + 40_000, minority, 5.0)
            self.assertLessEqual(early, 0); n.close()
            # 1/3 .. 2/3 (votes withheld on honest proposals): every block at real + 7200, 5 s apart
            n = self._node(d, cliff, "b.db")
            early = cliff - self._first_release(n, TL.GT + 40_000, lambda r: int(r) + MAX_FUTURE, 5.0)
            self.assertGreater(early, MAX_FUTURE - 60); self.assertLessEqual(early, MAX_FUTURE); n.close()
            print(f"    lock released {early:.0f} s before its date by a 1/3..2/3 coalition")
            # > 2/3: the coalition finalizes any times; an honest observer applies a block only when its
            # clock reaches time - 7200, so it sees the release no earlier than 2 h before the date
            src = self._node(d, cliff, "c.db"); src.clock = lambda: 10**10; items = []
            for j in range(6):
                b = TL.block(src, t=cliff + 1 + j); items.append(block_to_dict(b)); src.apply_block(b)
            rel = TL.block(src, [TL.tx(src, TL.F, "unbond", 10_000)], t=cliff + 10)
            self.assertIsNone(src.block_error(rel)); items.append(block_to_dict(rel)); src.apply_block(rel)
            obs = self._node(d, cliff, "o.db"); clk = {"t": cliff - 3 * DAY}; obs.clock = lambda: clk["t"]
            waits = 0
            for bd in items:
                b = block_from_dict(bd)
                try: obs.apply_block(b)
                except BlockFromFuture:
                    waits += 1; clk["t"] = b.time - MAX_FUTURE; obs.apply_block(b)
            self.assertEqual(obs.state.root(), src.state.root())
            self.assertEqual(obs.state._get_acct(TL.F[0])["stake"], 0, "released on this chain")
            self.assertGreater(waits, 0)
            self.assertGreaterEqual(clk["t"], cliff - MAX_FUTURE, "never seen more than 2 h early")
            src.close(); obs.close()


# ------------------------------------------------------------------------- V-106 clock-check margins
PW = AdmissionParams(epoch=10, delay=2, min_bond=100, max_validators=10, unbond_delay=20, evidence_max_age=8,
                     double_sign_bps=500, commit_every=2, commit_lag=2, live_window=50, min_signed_bps=1000,
                     jail_blocks=12, unbond_time=50_000, evidence_max_age_time=40_000, jail_time=500, corr_mult=0)


def _judge(anchor_time, window_s, clock):
    """Run the real ConsensusValidator._ws_clock_judge on a stub; returns "ok" or "stale"."""
    cv = types.SimpleNamespace(_ws_clock="pending", ws=None, _ws_anchor_time=anchor_time, ws_window_s=window_s,
                               node=types.SimpleNamespace(clock=lambda: clock))
    cv._ws_capture = lambda *a: None
    def stale(now, why): cv.ws = "stale"
    cv._ws_stale = stale
    ConsensusValidator._ws_clock_judge(cv)
    return cv._ws_clock


class TestWeakSubjectivityMargins(unittest.TestCase):
    def test_T1_anchor_stake_released_while_clock_check_says_fresh(self):
        """T-1. In RC7 the clock check called an anchor fresh until clock - (anchor BLOCK time) >
        unbond_time + 2 h. The anchor block's time is one proposer's choice (up to MAX_FUTURE ahead), the
        release is judged by the MTP (up to MAX_FUTURE ahead of honest clocks at release), and the
        tolerance itself was on the unsafe side: stake that voted at the anchor could be released about
        6 h before the check fired. Expected (safe) behaviour: stale before any stake of the anchor's
        set can be free. RC8 fix: the window is the unbonding period LESS a margin (ws_window_seconds)
        and the judge compares the clock with the anchor's median time past (here, the stub is given
        the anchor block's own time, the less favourable value): it says stale before the release."""
        with tempfile.TemporaryDirectory() as d:
            ch = Chain(d, PW); v = K8[1]
            for _ in range(9): ch.step(dreal=600)
            ch.step(t=int(ch.real + 600) + MAX_FUTURE - 1, txs=[ch.net.tx(v, "unbond", W // 10, 1)], dreal=600)
            A, t_A = ch.n.height(), ch.n.block_time()                      # the anchor: V votes with W here
            self.assertEqual(ch.n.validator_set_at(A)[v[0]], W)
            while ch.n.height() < A + 2: ch.step(dreal=600)
            mark = adm._mark(ch.n.state, adm.unbond_mark(A, PW), PW)
            target = mark + PW.unbond_time - (MAX_FUTURE - 1)              # real time of the earliest release
            while ch.real + 600 < target: ch.step(dreal=600)
            ch.step(dreal=target - ch.real)
            for _ in range(6): ch.step(t=int(ch.real) + MAX_FUTURE - 1, dreal=0)   # a burst, future-dated
            bal = ch.n.state.balance(v[0]); ch.step(dreal=0)
            self.assertEqual(ch.n.state.balance(v[0]) - bal, W // 10, "released")
            R = ch.real
            ws = CP.ws_window_seconds(PW, 600)
            gap = t_A + ws - R                    # RC8 judge: fresh until clock - anchor time > ws
            print(f"    T-1: stake of anchor {A} free at real {R - C0:.0f}; clock check says fresh for "
                  f"another {gap:.0f} s ({gap / 3600:.1f} h)")
            # (the RC7 review asserted here that the gap was hours long, showing the finding; RC8 asserts
            # the opposite: the check already says stale when the stake is released)
            self.assertLess(gap, 0, "stale before the release")
            self.assertEqual(_judge(t_A, ws, R), "stale")
            self.assertEqual(_judge(t_A, ws, t_A + ws), "ok", "and not before the trusting period ends")

    @unittest.expectedFailure
    def test_T2_new_network_with_old_genesis_time_is_stale_at_birth(self):
        """T-2. A fresh node's trusted point is height 0, whose time is the network file's genesis_time.
        If that date lies more than unbond_time + 2 h before the clock (a file prepared weeks before
        launch), every new node is judged stale on day one and, in "refuse" mode (the default for a
        21-day window), syncs nothing without a checkpoint, although the network is one day old.
        RC8: still an expected failure, by design. A node at height 0 cannot tell an old genesis_time
        from an old chain without trusting data from peers (the long-range attack the check exists
        for). RC8 prevents the situation instead: `network-id` and `init` warn when genesis_time lies
        more than a day before the clock, `run` warns a fresh node that it will be judged stale and
        needs a checkpoint, and docs/NETWORK_FILE.md requires genesis_time to be the launch time
        (proto.test_rc8_net.TestGenesisAge)."""
        with tempfile.TemporaryDirectory() as d:
            net = R7.Net(d, K8[:4], [W] * 4, PW); n = net.n
            g = n.block_time()
            launch = g + 30 * DAY                                          # first block 30 days after genesis_time
            clock = launch + DAY                                           # one day later a new node starts
            cv = ConsensusValidator(n, *K8[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg,
                                    ws_window=PW.unbond_delay, ws_mode="refuse",
                                    ws_window_s=CP.ws_window_seconds(PW, 600))
            n.clock = lambda: clock
            cv._ws_tick(1000.0)
            try:
                self.assertNotEqual(cv.ws, "stale", f"stale by {cv._ws_why}: genesis_time {bt.iso(g)}")
            finally:
                n.close(); cv.certstore.close()


# ------------------------------------------------------------------------------ genesis time edges
class TestGenesisTimeEdges(unittest.TestCase):
    def test_genesis_in_the_future_waits_until_two_hours_before(self):
        with tempfile.TemporaryDirectory() as d:
            g = TL.GT + DAY
            n = TL.node(d, "f.db", locks=(), genesis_time=g)
            b = TL.block(n, t=g + 1)
            n.clock = lambda: g - DAY
            self.assertTrue(n.block_error(b).startswith("BlockFromFuture"))
            n.clock = lambda: g + 1 - MAX_FUTURE
            self.assertIsNone(n.block_error(b))
            self.assertEqual(n.next_block_time(), g + 1, "the proposer's time is MTP + 1 while its clock is behind")
            n.close()

    def test_genesis_at_max_time_can_never_start(self):
        with tempfile.TemporaryDirectory() as d:
            n = TL.node(d, "m.db", locks=(), genesis_time=bt.MAX_TIME)
            n.clock = lambda: bt.MAX_TIME
            self.assertIn("whole Unix seconds", n.block_error(TL.block(n, t=bt.MAX_TIME + 1)))
            n.close()

    def test_T6_time_past_max_time_is_early_not_invalid(self):
        """T-6. Node.check_block runs the two-hour policy before the consensus rule, so a block whose time
        is beyond MAX_TIME (allowed on the wire up to 2^64 - 1) is reported as BlockFromFuture (retry
        later) instead of invalid. A certified one (only > 2/3 of the stake can make it) would make
        honest nodes wait and retry forever rather than report an invalid chain. Fixed in RC8:
        blocktime.check_future refuses such a time as invalid before the future comparison."""
        with tempfile.TemporaryDirectory() as d:
            n = TL.node(d, "x.db", locks=())
            n.clock = lambda: TL.GT + 100
            err = n.block_error(TL.block(n, t=2**63))
            n.close()
            self.assertFalse(err.startswith("BlockFromFuture"), err)

    def test_time_types(self):
        s = _state()
        for bad in (1_000_001.0, True, -5, bt.MAX_TIME + 1, "1000001"):
            with self.assertRaises(ValueError, msg=repr(bad)): bt.check_mtp(s, 1, bad)
        for bad in (0, -1, bt.MAX_TIME + 1, 1.5, "2026-02-30T00:00:00Z", "2026-01-01 00:00:00"):
            with self.assertRaises(ValueError, msg=repr(bad)): bt.parse_time(bad)
        self.assertEqual(bt.parse_time("1970-01-01T00:00:01Z"), 1)


# --------------------------------------------------------------------------------- validator clock skew
class TestClockSkewMatrix(unittest.TestCase):
    def test_validity_by_skew(self):
        """The same block judged by validators whose clocks differ: valid within 2 h ahead, early
        (BlockFromFuture, not invalid) beyond; a block behind a validator's clock is never refused."""
        with tempfile.TemporaryDirectory() as d:
            ch = Chain(d)
            for _ in range(12): ch.step()
            b = ch.net.block(); real = ch.real + 5
            b = R7.Block(b.height, b.parent_root, b.proposer, b.reward, b.txs, commit=b.commit, time=int(real))
            for skew in (-3 * 3600, -MAX_FUTURE - 1, -MAX_FUTURE, -60, 0, 60, MAX_FUTURE, 3 * 3600, 400 * DAY):
                ch.n.clock = lambda: real + skew
                err = ch.n.block_error(b)
                if int(real) > real + skew + MAX_FUTURE: self.assertTrue(err.startswith("BlockFromFuture"), skew)
                else: self.assertIsNone(err, skew)
            # a proposer whose clock is 3 h slow proposes MTP + 1 (valid for everyone); one 3 h fast
            # proposes its clock, which exact clocks see as early
            ch.n.clock = lambda: real - 3 * 3600
            self.assertEqual(ch.n.next_block_time(), ch.mtp() + 1)
            ch.n.clock = lambda: real + 3 * 3600
            t_fast = ch.n.next_block_time(); ch.n.clock = lambda: real
            self.assertGreater(t_fast, real + MAX_FUTURE)


# ------------------------------------------------------------------------ live (ports 9220-9227 only)
PL = AdmissionParams(epoch=20, delay=2, min_bond=100, max_validators=10, unbond_delay=60, evidence_max_age=30,
                     commit_every=2, commit_lag=2, live_window=10, min_signed_bps=3000, jail_blocks=1000)


class TestLiveClockSkew(unittest.TestCase):
    def _run(self, port, offsets, dur=20.0):
        keys = K8[:4]; gen = [(k[0], 1000 * PEB, W) for k in keys]
        async def go(d):
            cvs = []
            for i, k in enumerate(keys):
                n = Node(os.path.join(d, f"{i}"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                n.genesis(gen, admission=PL)
                n.clock = (lambda off: (lambda: time.time() + off))(offsets[i])
                cvs.append(ConsensusValidator(n, *k, n.validator_set_at(1), "127.0.0.1", port + i,
                                              [("127.0.0.1", port + j) for j in range(i)], reg, block_interval=0.1))
            await asyncio.gather(*(cv.serve(dur) for cv in cvs))
            return cvs
        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d))
            hs = [cv.node.height() for cv in cvs]; tip = min(hs)
            roots = {cv.finalized[tip][0] for cv in cvs if tip in cv.finalized}
            out = dict(heights=hs, same=len(roots) <= 1, mtp_lead=cvs[0].node.median_time_past() - time.time(),
                       future=[cv.stats.get("prop_future", 0) for cv in cvs],
                       deferred=[cv.stats.get("future_deferred", 0) for cv in cvs],
                       invalid=sum(cv.stats.get("prop_invalid", 0) + cv.stats.get("apply_fail", 0) for cv in cvs))
            for cv in cvs: cv.node.close()
            print(f"    offsets {offsets}: {out}")
            return out

    def test_one_validator_three_hours_fast(self):
        o = self._run(9220, [0, 30, -30, 3 * 3600])
        self.assertGreater(min(o["heights"]), 10); self.assertTrue(o["same"]); self.assertEqual(o["invalid"], 0)
        self.assertGreater(sum(o["future"][:3]), 0, "its proposals were refused as early")
        self.assertLess(o["mtp_lead"], 60, "chain time stays at honest clocks")

    def test_half_the_stake_three_hours_slow(self):
        """Blocks from exact clocks are early for the slow half (no 2/3 quorum); blocks from slow
        proposers (MTP + 1, i.e. their clock) are valid for all. The chain runs on the slow clocks (T-4)."""
        o = self._run(9224, [0, 0, -3 * 3600, -3 * 3600])
        self.assertGreater(min(o["heights"]), 3); self.assertTrue(o["same"]); self.assertEqual(o["invalid"], 0)
        self.assertLess(o["mtp_lead"], -3 * 3600 + 120, "chain time follows the slow half")


if __name__ == "__main__":
    unittest.main(verbosity=2)
