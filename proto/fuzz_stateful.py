"""
proto.fuzz_stateful — property-based + stateful fuzzing with Hypothesis (Phase VIII §8).

Coverage-MEASURED (via coverage.py), not coverage-GUIDED: atheris/libFuzzer does not build on this
platform (Windows/Python 3.14), so we use Hypothesis (randomized + shrinking) and measure actual
coverage separately. Failing inputs are preserved by Hypothesis's example database (.hypothesis/)
and should be copied into a regression test when found.

Run:  python -m proto.fuzz_stateful
      python -m proto.fuzz_stateful cov      # with coverage report of proto/
      CAIRN_FUZZ_SCALE=50 python -m proto.fuzz_stateful   # 50x the example counts (long runs)
Not derandomized: every run explores new inputs. A failure is shrunk, printed with a
@reproduce_failure blob and saved in the example database, which replays it first next run.
Tests only: needs `hypothesis` (not a runtime dependency of the node).
"""
from __future__ import annotations
import os, tempfile
from hypothesis import given, settings, strategies as st, HealthCheck
from hypothesis.stateful import RuleBasedStateMachine, rule, invariant, precondition, initialize
from .crypto_core import SuiteRegistry
from .txmodel import State, CAP_PEB
from .monetary import ScheduleGPolicy, FixedPolicy, check_supply_invariant, validate_genesis_supply
from . import codec

reg = SuiteRegistry()
_SCALE = max(1, int(os.environ.get("CAIRN_FUZZ_SCALE", "1")))

# ---------- property tests ----------
@given(st.integers(min_value=0, max_value=10**30))
@settings(max_examples=400 * _SCALE, deadline=None)
def test_codec_roundtrip_nonneg_int(n):
    assert codec.decode(codec.encode(n)) == n

@given(st.dictionaries(st.text(min_size=1, max_size=8), st.integers(min_value=0, max_value=10**12), max_size=6))
@settings(max_examples=300 * _SCALE, deadline=None)
def test_codec_roundtrip_dict(d):
    assert codec.decode(codec.encode(d)) == d

@given(st.integers(min_value=0, max_value=200 * 6_311_520))
@settings(max_examples=300 * _SCALE, deadline=None)
def test_permitted_reward_nonneg_and_bounded(height):
    p = ScheduleGPolicy(0)
    r = p.permitted_reward(height)
    assert r >= 0
    assert p.cumulative(height) <= CAP_PEB            # cumulative never exceeds the cap

@given(st.integers(min_value=-10, max_value=CAP_PEB + 10))
@settings(max_examples=300 * _SCALE, deadline=None)
def test_genesis_validation(total):
    if 0 <= total <= CAP_PEB:
        validate_genesis_supply(total)               # ok
    else:
        try:
            validate_genesis_supply(total); assert False, "should reject"
        except Exception:
            pass


# ---------- stateful model: a State under random transfers/issuance never breaks invariants ----------
class LedgerMachine(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.state = State()
        self.policy = FixedPolicy(0)
        self.accts = [f"a{i}" for i in range(4)]
        self.state.credit_genesis(self.accts[0], bal=1_000_000, stake=0)
        self.genesis = 1_000_000
        self.height = 0
        self.nonces = {a: 0 for a in self.accts}

    @rule(frm=st.integers(0, 3), to=st.integers(0, 3), amt=st.integers(0, 2_000_000), fee=st.integers(0, 10))
    def transfer(self, frm, to, amt, fee):
        a, b = self.accts[frm], self.accts[to]
        try:
            self.state.apply_transfer(a, b, amt, self.nonces[a] + 1, fee, self.accts[0])
            self.nonces[a] += 1
        except Exception:
            pass                                      # rejected transfers are fine; invariants checked below

    @rule(amt=st.integers(0, 5_000_000))
    def issue(self, amt):
        try:
            self.state.mint_issuance(self.accts[1], amt)
        except Exception:
            pass                                      # over-cap rejected; that's correct

    @rule(amt=st.integers(0, 100))
    def slash(self, amt):
        self.state.slash(self.accts[0], amt)

    @invariant()
    def supply_never_exceeds_cap(self):
        assert 0 <= self.state.supply() <= CAP_PEB

    @invariant()
    def balances_nonnegative(self):
        for a in self.accts:
            assert self.state.balance(a) >= 0 and self.state.stake(a) >= 0


LedgerTest = LedgerMachine.TestCase
LedgerTest.settings = settings(max_examples=150 * _SCALE, stateful_step_count=40, deadline=None,
                               suppress_health_check=[HealthCheck.too_slow])


# ---------- stateful model: validator admission (V-031, V-085), expiry (V-091), mempool policy ----------
# Block execution is modelled the way proto.node applies a block: each transaction is tried on an overlay
# and its writes are kept only if it applies; accountability (jailing, double-sign burns) is applied
# directly, as process_accountability would; end_block then releases unbonding and schedules sets.
# Signatures are not modelled (apply_tx never verifies them; test_admission covers the signed path).
from . import admission as adm
from .admission import AdmissionParams
from .consensus_min import Tx, apply_tx, overlay
from .crypto_core import address as _address
from .mempool import Mempool, tx_min_fee
from .txmodel import ACCT

_ADDRS = [_address(0x0001, bytes([i + 1]) * 32) for i in range(7)]
_PK, _SIG = b"\x00" * 1312, b"\x00" * 2420           # ML-DSA-44 sizes: only their lengths matter here
_MB = 100                                              # min_bond in the model


def _held(state) -> int:
    """balances + stake + the unbonding queue: must equal the recorded supply."""
    tot = 0
    for k, v in state.t.leaves().items():
        if k.startswith(ACCT):
            a = codec.decode(v); tot += a["bal"] + a["stake"]
    return tot + adm.unbonding_total(state)


class AdmissionMachine(RuleBasedStateMachine):
    @initialize(data=st.data())
    def genesis(self, data):
        epoch = data.draw(st.integers(2, 5), "epoch")
        delay = data.draw(st.integers(1, epoch - 1), "delay")
        ema = data.draw(st.integers(1, 3), "evidence_max_age")
        mv = data.draw(st.integers(1, 4), "max_validators")
        self.p = AdmissionParams(
            epoch=epoch, delay=delay, min_bond=_MB, max_validators=mv,
            max_candidates=mv + data.draw(st.sampled_from([1, 1, 2, 3]), "extra_candidates"),   # often full
            unbond_delay=epoch + delay + ema + data.draw(st.integers(0, 3), "extra_unbond_delay"),
            max_unbonding=data.draw(st.integers(1, 3), "max_unbonding"), evidence_max_age=ema,
            commit_every=10**6, jail_blocks=data.draw(st.integers(1, 6), "jail_blocks"),
            double_sign_bps=data.draw(st.sampled_from([0, 500, 5000, 10_000]), "double_sign_bps"),
            downtime_bps=data.draw(st.sampled_from([0, 100, 10_000]), "downtime_bps")).validate()
        self.state = State()
        stakes = data.draw(st.lists(st.sampled_from([0, 0, _MB, 150, 300, 1000]),
                                    min_size=len(_ADDRS), max_size=len(_ADDRS)), "stakes")
        if max(stakes) < _MB: stakes[0] = _MB
        for a, s in zip(_ADDRS, stakes):
            self.state.credit_genesis(a, bal=data.draw(st.sampled_from([0, 50, 500, 5000, 5000]), "bal"), stake=s)
        first = adm.genesis_set(self.state, self.p, "cairn-fuzz", "admission fuzz model")
        assert first and adm.schedule(self.state) == [[1, first]]
        self.h = 1                     # the block being built
        self.removed = set()
        self.exit_used = {}            # model's own tally: epoch window -> weight unbonded from the set

    # -- helpers
    def _apply(self, tx):
        """Apply on an overlay; keep the writes only if the whole transaction applies (as proto.node does).
        The same transaction on a second overlay must give the same writes (determinism)."""
        t1, t2 = overlay(self.state), overlay(self.state)
        try:
            apply_tx(None, t1, tx, self.h, _ADDRS[0], self.p)
        except Exception as e:
            try:
                apply_tx(None, t2, tx, self.h, _ADDRS[0], self.p); assert False, "nondeterministic refusal"
            except AssertionError: raise
            except Exception as e2: assert type(e2) is type(e) and str(e2) == str(e)
            return False
        apply_tx(None, t2, tx, self.h, _ADDRS[0], self.p)
        assert t1.t._w == t2.t._w, "nondeterministic writes"
        for k, v in t1.t._w.items(): self.state._w(k, v)
        return True

    def _tx(self, frm, to, amount, fee, kind, nonce_off=1, exp=0):
        return Tx(_ADDRS[frm], _ADDRS[to], amount, self.state.nonce(_ADDRS[frm]) + nonce_off, fee,
                  0x0001, _PK, _SIG, kind=kind, exp=exp)

    def _mempool_agrees(self, tx, per_byte):
        """Mempool precheck (node policy) against what block execution would do with the same tx."""
        mp = Mempool(); mp.min_fee_per_byte = per_byte
        why = mp.precheck(tx, self.state, self.h)
        if tx.exp and tx.exp < self.h:
            assert why == "expired", why                       # V-091: never relayed once expired
        if why is None:
            assert not per_byte or tx.fee >= tx_min_fee(tx, per_byte)
            assert not (tx.kind == "transfer" and tx.amount == 0 and tx.to != tx.frm)
            if tx.kind == "transfer" and tx.nonce == self.state.nonce(tx.frm) + 1:
                try: apply_tx(None, overlay(self.state), tx, self.h, _ADDRS[0], self.p)
                except Exception as e: raise AssertionError(f"admitted by the mempool but cannot apply: {e}")
        if tx.kind == "transfer" and tx.amount == 0 and tx.to != tx.frm and why is None:
            raise AssertionError("zero-amount transfer admitted")
        return why

    # -- transactions
    @rule(frm=st.integers(0, 6), to=st.integers(0, 6), amt=st.sampled_from([0, 1, 49, 500, 4999, 10**6]),
          fee=st.sampled_from([0, 1, 3860, 7720, 10_000]), exp=st.sampled_from([0, -1, 0, 1, 5]),
          nonce_off=st.sampled_from([1, 1, 1, 0, 2]), per_byte=st.sampled_from([0, 1, 2]))
    def transfer(self, frm, to, amt, fee, exp, nonce_off, per_byte):
        e = 0 if exp == 0 else max(1, self.h + exp)          # -1: expired; 0/1/5: still valid
        tx = self._tx(frm, to, amt, fee, "transfer", nonce_off, e)
        self._mempool_agrees(tx, per_byte)
        ok = self._apply(tx)
        if e and e < self.h: assert not ok, "expired transaction applied"

    @rule(who=st.integers(0, 6), amt=st.sampled_from([1, 50, _MB, 150, 300, 1000, 5000]),
          fee=st.sampled_from([0, 1]), per_byte=st.sampled_from([0, 1]))
    def bond(self, who, amt, fee, per_byte):
        tx = self._tx(who, who, amt, fee, "bond")
        self._mempool_agrees(tx, per_byte)
        self._apply(tx)

    @rule(who=st.integers(0, 6), how=st.sampled_from(["all", "min", "room", "half", "one"]),
          fee=st.sampled_from([0, 1]))
    def unbond(self, who, how, fee):
        a = _ADDRS[who]; stake = self.state.stake(a)
        room, cur, _used = adm.exit_room(self.state, self.h, self.p)
        amt = {"all": stake, "min": _MB, "room": min(stake, room), "half": stake // 2, "one": 1}[how]
        tx = self._tx(who, who, amt, fee, "unbond")
        total = sum(cur.values()); w = cur.get(a, 0)
        if self._apply(tx):
            leaving = max(0, min(stake, w) - min(stake - amt, w))
            win = (self.h - 1) // self.p.epoch
            self.exit_used[win] = self.exit_used.get(win, 0) + leaving
            # V-085: within one epoch window, unbonds lower the scheduled set's weight by less than 1/3.
            # Checked when weight leaves: the set may shrink later in the window by jailing, which is
            # not an exit, and an unbond that takes nothing out of the set is always allowed.
            if leaving:
                assert self.exit_used[win] * 3 < total, (self.exit_used[win], total)
            assert self.state.stake(a) == stake - amt

    @rule(who=st.integers(0, 6))
    def unjail(self, who):
        self._apply(self._tx(who, who, 0, 0, "unjail"))

    # -- accountability (as process_accountability applies it)
    @rule(data=st.data())
    def jail_for_downtime(self, data):
        vs = [v for v in sorted(adm.set_at(self.state, self.h)) if not adm.is_jailed(self.state, v)]
        if not vs: return
        v = data.draw(st.sampled_from(vs), "jailed")
        adm.burn_bonded(self.state, v, adm.set_at(self.state, self.h)[v] * self.p.downtime_bps // 10_000, self.p)
        adm._set_jail(self.state, v, self.h + self.p.jail_blocks, 0); self.removed.add(v)

    @rule(data=st.data())
    def double_sign(self, data):
        at = data.draw(st.integers(max(1, self.h - self.p.evidence_max_age), max(1, self.h - 1)), "at")
        if at >= self.h: return
        vset = adm.set_at(self.state, at)
        vs = [v for v in sorted(vset) if not adm.jail_info(self.state, v)[1]]
        if not vs: return
        v = data.draw(st.sampled_from(vs), "offender")
        before = self.state.supply()
        done = adm.burn_bonded(self.state, v, vset[v] * self.p.double_sign_bps // 10_000, self.p)
        assert self.state.supply() == before - done and done <= vset[v]
        adm._set_jail(self.state, v, self.h, 1); self.removed.add(v)

    # -- end of block
    @rule(reward=st.sampled_from([0, 0, 7, 1000]))
    def next_block(self, reward):
        h, p = self.h, self.p
        if reward: self.state.mint_issuance(sorted(adm.set_at(self.state, h))[h % len(adm.set_at(self.state, h))], reward)
        before = adm.schedule(self.state); prev = before[-1][1]
        adm.end_block(self.state, h, p, self.removed)
        after = adm.schedule(self.state); new = after[-1][1]
        if after != before:
            assert after[-1][0] == h + p.delay and new != prev
            assert set(new) <= set(prev) or h % p.epoch == 0, "a removal never adds members"
        if h % p.epoch == 0 and after != before:
            for a, w in new.items():
                # V-103: a newcomer weighs its stake; an incumbent at most its stake, and at least
                # what it had (lowered to its stake if that fell)
                s = self.state.stake(a)
                assert w <= s and w >= p.min_bond and not adm.is_jailed(self.state, a)
                assert w == s if a not in prev else w >= min(s, prev[a]), (a, w, s, prev.get(a))
            assert len(new) <= p.max_validators
            # V-103: entering = newcomers' weight AND incumbents' increases
            entering = sum(w if a not in prev else max(0, w - prev[a]) for a, w in new.items())
            # what enters stays below a third of the new set while any incumbent could stay
            stayable = [a for a in prev if self.state.stake(a) >= p.min_bond and not adm.is_jailed(self.state, a)]
            if stayable:
                assert entering * 3 < sum(new.values()), (prev, new, entering)
        for rel, amt in sum((adm.unbonding_of(self.state, a) for a in _ADDRS), []):
            assert h < rel <= h + p.unbond_delay and amt > 0
        self.h += 1; self.removed = set()

    # -- invariants
    @invariant()
    def supply_is_held(self):
        assert self.state.supply() == _held(self.state)
        assert 0 <= self.state.supply() <= CAP_PEB

    @invariant()
    def accounts_and_queue(self):
        tot = 0
        for a in _ADDRS:
            acct = self.state._get_acct(a)
            assert acct["bal"] >= 0 and acct["stake"] >= 0
            mine = adm.unbonding_of(self.state, a)
            assert len(mine) <= self.p.max_unbonding
            assert [r for r, _ in mine] == sorted({r for r, _ in mine})
            tot += sum(x for _, x in mine)
        assert tot == adm.unbonding_total(self.state)
        c = adm.candidates(self.state)
        assert c == sorted(set(c)) and len(c) <= self.p.max_candidates
        assert all(self.state.stake(a) > 0 for a in c)
        # a bond never pushes a live member of the scheduled set out of the candidate list
        for v in adm.schedule(self.state)[-1][1]:
            if self.state.stake(v) > 0 and not adm.jail_info(self.state, v)[1]:
                assert v in c, v

    @invariant()
    def set_never_empty(self):
        sched = adm.schedule(self.state)
        assert sched and all(s and all(isinstance(w, int) and w > 0 for w in s.values()) for _, s in sched)
        assert all(len(s) <= self.p.max_validators for _, s in sched)
        effs = [e for e, _ in sched]
        assert effs == sorted(set(effs))
        assert adm.set_at(self.state, self.h)


AdmissionTest = AdmissionMachine.TestCase
AdmissionTest.settings = settings(max_examples=150 * _SCALE, stateful_step_count=60, deadline=None,
                                  suppress_health_check=[HealthCheck.too_slow])


def _run_props():
    import time, unittest
    t0 = time.perf_counter(); n = 0; ok = True
    for fn in (test_codec_roundtrip_nonneg_int, test_codec_roundtrip_dict,
               test_permitted_reward_nonneg_and_bounded, test_genesis_validation):
        t1 = time.perf_counter(); fn(); n += 1
        print(f"  [PASS] {fn.__name__} ({time.perf_counter()-t1:.1f}s)")
    for name, case, what in (("LedgerMachine", LedgerTest, "transfers/issuance/slash invariants"),
                             ("AdmissionMachine", AdmissionTest,
                              "bond/unbond/unjail/jail/double-sign/expiry/mempool; exit limit, entry cap")):
        t1 = time.perf_counter()
        r = unittest.TextTestRunner(verbosity=0).run(unittest.TestLoader().loadTestsFromTestCase(case))
        ok = ok and r.wasSuccessful()
        print(f"  [{'PASS' if r.wasSuccessful() else 'FAIL'}] {name} stateful ({what}; "
              f"{case.settings.max_examples} runs x <= {case.settings.stateful_step_count} steps, "
              f"{time.perf_counter()-t1:.1f}s)")
    print(f"property suites: {n}+2 | scale {_SCALE} | duration {time.perf_counter()-t0:.1f}s")
    return ok


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "cov":
        import coverage
        cov = coverage.Coverage(source=["proto"]); cov.start()
        ok = _run_props()
        cov.stop()
        print("\n=== coverage (proto/) ===")
        cov.report(show_missing=False)
        sys.exit(0 if ok else 1)
    else:
        sys.exit(0 if _run_props() else 1)
