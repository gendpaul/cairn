"""
bft_model_check_v2.py — expanded bounded model checking incl. V-022 valid-round QC safety.
Run: python audit/pq_bench/bft_model_check_v2.py

Scope honesty: this is BOUNDED exhaustive construction + RANDOMIZED exploration, NOT a formal
proof. Each category below is labeled by method. See CONSENSUS_SAFETY_MODEL_CHECK_V2.md.
"""
import sys, os, random
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from proto.bft import Engine, Proposal, Vote, QC, vset_id, PROPOSE, PREVOTE, PRECOMMIT, COMMIT, NIL

P, F = [], []
def ck(n, ok, d=""): (P if ok else F).append(n); print(f"  [{'PASS' if ok else 'FAIL'}] {n}{(' — '+d) if d else ''}")

STK = {"a": 1, "b": 1, "c": 1, "d": 1}

def locked_engine(me="b", val="X"):
    """Return an engine for `me` locked on `val` at round 0."""
    e = Engine(me, 0, STK); e.start_round(0)
    prop = e.proposer(0)
    e.on_proposal(Proposal(0, 0, val, prop, -1))          # me prevotes val
    for v in STK:                                          # feed >2/3 prevotes for val
        if v != me: e.on_vote(Vote(0, 0, PREVOTE, val, v))
    assert e.locked_value == val and e.locked_round == 0, (e.locked_value, e.locked_round)
    return e

def my_prevote(e):
    return e.prevotes.get(e.round, {}).get(e.me, "ABSENT")

def enter_round1_proposal(e, p, sig_ok=None):
    """Advance a locked engine to the proposal's round (PROPOSE step) and deliver p; return me's prevote."""
    e.round = p.round; e.step = PROPOSE
    e.on_proposal(p, sig_ok)
    return my_prevote(e)

def good_qc(bh="Y", rnd=0, voters=("a", "c", "d"), vset=None):
    return QC(0, rnd, bh, vset or vset_id(STK), voters)

print("="*86); print("BFT MODEL CHECK V2 — V-022 valid-round QC safety (bounded construction)"); print("="*86)

# --- V-022 category: an unsupported/forged valid_round must NOT unlock a locked validator ---
pr = "a"  # proposer(1) for height 0 = sorted[(0+1)%4] = "b"? compute:
# proposer(1) = sorted(STK)[(0+1)%4] = sorted=['a','b','c','d'][1] = 'b'
PROP1 = "b"

def P1(bh, vr, qc): return Proposal(0, 1, bh, PROP1, vr, qc)

e = locked_engine(me="a", val="X")                         # lock 'a' on X
# 'a' is not proposer at round 1 (that's 'b'), so it will receive proposals
ck("forged valid_round, NO qc → prevote NIL (stay locked)",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, None)) is NIL)
ck("valid_round with qc for WRONG block → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Z"))) is NIL)
ck("valid_round with CROSS-ROUND qc (qc.round != claimed vr) → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", rnd=5))) is NIL)
ck("valid_round with CROSS-HEIGHT qc → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, QC(99,0,"Y",vset_id(STK),("a","c","d")))) is NIL)
ck("valid_round with WRONG validator-set context → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", vset="deadbeef"))) is NIL)
ck("qc with INSUFFICIENT stake (<=2/3: 2 of 4) → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", voters=("c","d")))) is NIL)
ck("qc with DUPLICATE voters (can't inflate: ['c','c','c']) → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", voters=("c","c","c")))) is NIL)
ck("qc with NON-validators ('x','y','z') → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", voters=("x","y","z")))) is NIL)
# the POSITIVE case: a genuine QC (>2/3 real validators for the proposed block at the claimed round)
ck("VALID qc (>2/3 real prevotes for Y at round 0) → unlock, prevote Y",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y", voters=("a","c","d")))) == "Y")
# stale: claimed valid_round < locked_round must not unlock (even with a qc at that older round)
el = locked_engine("a", "X")  # locked_round = 0; craft a "lower" lock by relocking at round 2
el.locked_round = 2
ck("STALE valid_round (< locked_round) → prevote NIL even with qc",
   enter_round1_proposal(el, Proposal(0,3,"Y",el.proposer(3),0, good_qc("Y",rnd=0))) is NIL)

# --- signature hook: QC voters whose signatures don't verify are rejected ---
ck("qc with UNVERIFIABLE signatures (sig_ok=False) → prevote NIL",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y")), sig_ok=lambda v: False) is NIL)
ck("qc with verifiable signatures (sig_ok=True) → unlock, prevote Y",
   enter_round1_proposal(locked_engine("a","X"), P1("Y", 0, good_qc("Y")), sig_ok=lambda v: True) == "Y")

# --- randomized: Byzantine proposers forging valid_round must never cause an honest fork ---
def randomized_v022(trials=3000):
    rng = random.Random(42); forks = 0; decided = 0
    for _ in range(trials):
        N = rng.choice([4, 7]); names = [f"v{i}" for i in range(N)]
        S = {n: 1 for n in names}; f = (N-1)//3
        byz = set(rng.sample(names, f)); honest = [n for n in names if n not in byz]
        engs = {n: Engine(n, 0, S) for n in honest}
        for e in engs.values(): e.start_round(0)
        vals = ["A", "B"]; msgs = []
        prop = sorted(names)[0]
        if prop in engs:
            engs[prop].propose("A")
            for e in engs.values(): msgs += e.outbox; e.outbox.clear()
        # Byzantine: forged proposals with bogus valid_round + fake (empty/garbage) QCs, conflicting votes
        for b in byz:
            for r in range(3):
                fake_qc = QC(0, r, rng.choice(vals), "forged", tuple(byz))      # invalid vset+stake
                msgs.append(Proposal(0, r, rng.choice(vals), b, rng.randint(-1, 3), fake_qc))
            for step in (PREVOTE, PRECOMMIT):
                msgs.append(Vote(0, 0, step, rng.choice(vals), b))
        for _ in range(6):
            for e in engs.values(): msgs += e.outbox; e.outbox.clear()
            rng.shuffle(msgs)
            for m in msgs:
                for e in engs.values():
                    if isinstance(m, Proposal): e.on_proposal(m)
                    else: e.on_vote(m)
            for e in engs.values():
                if not e.decision: e.on_timeout(e.step)
        decs = {e.decision for e in engs.values() if e.decision}
        if len(decs) > 1: forks += 1
        if decs: decided += 1
    ck(f"randomized: Byzantine forged valid_round/QC — no honest fork in {trials} trials",
       forks == 0, f"{forks} forks; {decided} decided")

randomized_v022()
print("="*86)
print(f"RESULT: {len(P)} passed, {len(F)} failed" + (f"  FAILURES={F}" if F else ""))
sys.exit(0 if not F else 1)
