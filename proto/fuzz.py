"""
proto.fuzz — fuzzing + property-based testing (Phase VI §6).
Seeded (reproducible). Categories:
  A. serialization fuzzing  (codec.decode on random bytes)
  B. wire fuzzing           (tx_from_dict/block_from_dict/_on_msg on random structures)
  C. state-transition fuzz  (random transfers; monetary conservation invariant)
  D. property tests         (conservation under issuance; no-mint on transfer; non-negative)
A "crash" = an unexpected exception type or a broken invariant. Clean rejection (ValueError/
KeyError/TypeError/StateError) is EXPECTED and fine. Run: python -m proto.fuzz [iters] [seed]
"""
from __future__ import annotations
import random, sys, json
from . import codec
from .txmodel import State, StateError
from .crypto_core import SuiteRegistry, address

reg = SuiteRegistry()
CLEAN = (ValueError, KeyError, TypeError, IndexError, StateError, OverflowError, UnicodeDecodeError)

def fuzz_serialization(n, rng):
    crashes = 0
    for _ in range(n):
        b = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
        try:
            codec.decode(b)                 # must not hang or crash uncleanly
        except CLEAN:
            pass
        except Exception as e:
            crashes += 1; print("  SER CRASH:", type(e).__name__, b[:16].hex())
    # round-trip property: decode(encode(x)) == x for structured values
    rt_ok = True
    for _ in range(n):
        # codec domain is UNSIGNED ints (protocol values are non-negative by design);
        # encoding a negative int is a documented ValueError, not a round-trip input.
        x = rng.choice([rng.randrange(0, 10**12), bytes(rng.randrange(256) for _ in range(rng.randrange(0,20))),
                        [rng.randrange(1000) for _ in range(rng.randrange(0,5))]])
        try:
            if codec.decode(codec.encode(x)) != x: rt_ok = False; print("  RT MISMATCH:", x)
        except Exception as e:
            rt_ok = False; print("  RT CRASH:", type(e).__name__, x)
    return crashes, rt_ok

def fuzz_wire(n, rng):
    from .p2p import tx_from_dict, block_from_dict
    crashes = 0
    for _ in range(n):
        d = {k: rng.choice([rng.randrange(-10**6,10**6), "x"*rng.randrange(0,40), None, [], {}])
             for k in rng.sample(["frm","to","amount","nonce","fee","suite","pk","sig","junk"], rng.randrange(0,6))}
        for fn in (tx_from_dict, block_from_dict):
            try: fn(d)
            except CLEAN: pass
            except Exception as e: crashes += 1; print("  WIRE CRASH:", fn.__name__, type(e).__name__)
    # mutated VALID transactions (kind, exp: V-031, V-091): a clean refusal, or a tx whose canonical
    # re-encoding parses back to the same tx (block ids are computed from that encoding)
    from .p2p import tx_to_dict
    from .consensus_min import Tx
    junk = lambda: rng.choice([rng.randrange(-5, 2**64 + 5), "x" * rng.randrange(0, 20), None, [], {}, True,
                               "bond", "unbond", "unjail", "transfer", 0, 1, 2**63, "00" * rng.randrange(0, 4)])
    for _ in range(n):
        t = Tx("crn1" + "q" * 20, "crn1" + "p" * 20, rng.randrange(0, 10**9), rng.randrange(1, 99),
               rng.randrange(0, 10**6), 1, bytes(rng.randrange(256) for _ in range(8)), b"\x01" * 4,
               kind=rng.choice(["transfer", "bond", "unbond", "unjail"]), exp=rng.choice([0, 0, 1, 10**6]))
        d = tx_to_dict(t)
        for _k in range(rng.randrange(1, 3)):
            d[rng.choice(["kind", "exp", "amount", "fee", "nonce", "suite", "pk", "sig", "junk"])] = junk()
        try:
            x = tx_from_dict(d)
        except CLEAN:
            continue
        except Exception as e:
            crashes += 1; print("  WIRE CRASH (mutated tx):", type(e).__name__, d); continue
        try:
            if tx_from_dict(tx_to_dict(x)) != x: crashes += 1; print("  WIRE RE-ENCODING CHANGED:", d)
        except Exception as e:
            crashes += 1; print("  WIRE RE-ENCODING CRASH:", type(e).__name__, d)
    return crashes

def fuzz_state(n, rng):
    """Random transfers must NEVER change total (bal+stake) supply and never mint/go negative."""
    accts = []
    s = State()
    for i in range(20):
        pk, sk = reg.get(0x0001).keygen(); a = address(0x0001, pk)
        s.credit_genesis(a, 10**6, 0); accts.append(a)
    s.drain_dirty()
    base = s.supply()
    nonces = {a: 0 for a in accts}
    broken = 0
    for _ in range(n):
        frm = rng.choice(accts); to = rng.choice(accts)
        amt = rng.randrange(-10**6, 2*10**6)       # includes invalid (negative / over-balance)
        fee = rng.randrange(-10, 100)
        nonce = rng.choice([nonces[frm]+1, rng.randrange(0, 5)])   # includes bad nonces
        try:
            s.apply_transfer(frm, to, amt, nonce, fee, accts[0])
            nonces[frm] = nonce
        except CLEAN:
            pass
        except Exception as e:
            broken += 1; print("  STATE CRASH:", type(e).__name__)
        # INVARIANT: transfers never change total supply, balances never negative
        if s.supply() != base: broken += 1; print("  SUPPLY CHANGED under transfer!", s.supply(), base)
        for a in accts:
            if s.balance(a) < 0: broken += 1; print("  NEGATIVE BALANCE", a[:8])
    return broken

def property_tests():
    ok = True
    # no-mint: transfer conserves; only mint_issuance increases supply
    s = State()
    pk, sk = reg.get(0x0001).keygen(); A = address(0x0001, pk)
    pk2, _ = reg.get(0x0001).keygen(); B = address(0x0001, pk2)
    s.credit_genesis(A, 1000, 0); s.credit_genesis(B, 0, 0); s.drain_dirty()
    base = s.supply()
    s.apply_transfer(A, B, 100, 1, 5, B)
    if s.supply() != base: ok = False; print("  PROP FAIL: transfer changed supply")
    s.mint_issuance(A, 50)
    if s.supply() != base + 50: ok = False; print("  PROP FAIL: issuance not +50")
    # over-balance transfer rejected
    try:
        s.apply_transfer(B, A, 10**9, 1, 0, A); ok = False; print("  PROP FAIL: overspend allowed")
    except StateError: pass
    return ok

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1337
    rng = random.Random(seed)
    print(f"FUZZ + PROPERTY TESTS  iters={n} seed={seed}")
    c1, rt = fuzz_serialization(n, rng)
    c2 = fuzz_wire(n, rng)
    c3 = fuzz_state(n // 4, rng)
    p = property_tests()
    print("-"*60)
    print(f"  A serialization fuzz : {c1} crashes, round-trip {'OK' if rt else 'FAIL'}")
    print(f"  B wire fuzz          : {c2} crashes")
    print(f"  C state-transition   : {c3} invariant breaks")
    print(f"  D property tests     : {'PASS' if p else 'FAIL'}")
    total = c1 + c2 + c3 + (0 if rt else 1) + (0 if p else 1)
    print(f"RESULT: {'ALL CLEAN' if total == 0 else str(total)+' PROBLEMS'}")
    sys.exit(0 if total == 0 else 1)

if __name__ == "__main__":
    main()
