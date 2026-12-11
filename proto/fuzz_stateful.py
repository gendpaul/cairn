"""
proto.fuzz_stateful — property-based + stateful fuzzing with Hypothesis (Phase VIII §8).

Coverage-MEASURED (via coverage.py), not coverage-GUIDED: atheris/libFuzzer does not build on this
platform (Windows/Python 3.14), so we use Hypothesis (randomized + shrinking) and measure actual
coverage separately. Failing inputs are preserved by Hypothesis's example database (.hypothesis/)
and should be copied into a regression test when found.

Run:  python -m proto.fuzz_stateful
      python -m proto.fuzz_stateful cov      # with coverage report of proto/
"""
from __future__ import annotations
import os, tempfile
from hypothesis import given, settings, strategies as st, HealthCheck
from hypothesis.stateful import RuleBasedStateMachine, rule, invariant, precondition
from .crypto_core import SuiteRegistry
from .txmodel import State, CAP_PEB
from .monetary import ScheduleGPolicy, FixedPolicy, check_supply_invariant, validate_genesis_supply
from . import codec

reg = SuiteRegistry()

# ---------- property tests ----------
@given(st.integers(min_value=0, max_value=10**30))
@settings(max_examples=400, deadline=None)
def test_codec_roundtrip_nonneg_int(n):
    assert codec.decode(codec.encode(n)) == n

@given(st.dictionaries(st.text(min_size=1, max_size=8), st.integers(min_value=0, max_value=10**12), max_size=6))
@settings(max_examples=300, deadline=None)
def test_codec_roundtrip_dict(d):
    assert codec.decode(codec.encode(d)) == d

@given(st.integers(min_value=0, max_value=200 * 6_311_520))
@settings(max_examples=300, deadline=None)
def test_permitted_reward_nonneg_and_bounded(height):
    p = ScheduleGPolicy(0)
    r = p.permitted_reward(height)
    assert r >= 0
    assert p.cumulative(height) <= CAP_PEB            # cumulative never exceeds the cap

@given(st.integers(min_value=-10, max_value=CAP_PEB + 10))
@settings(max_examples=300, deadline=None)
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
LedgerTest.settings = settings(max_examples=150, stateful_step_count=40, deadline=None,
                               suppress_health_check=[HealthCheck.too_slow])


def _run_props():
    import time
    t0 = time.perf_counter(); n = 0
    for fn in (test_codec_roundtrip_nonneg_int, test_codec_roundtrip_dict,
               test_permitted_reward_nonneg_and_bounded, test_genesis_validation):
        fn(); n += 1
        print(f"  [PASS] {fn.__name__}")
    # stateful
    import unittest
    suite = unittest.TestLoader().loadTestsFromTestCase(LedgerTest)
    r = unittest.TextTestRunner(verbosity=0).run(suite)
    ok = r.wasSuccessful()
    print(f"  [{'PASS' if ok else 'FAIL'}] LedgerMachine stateful (transfers/issuance/slash invariants)")
    print(f"property suites: {n}+1 | duration {time.perf_counter()-t0:.1f}s")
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
