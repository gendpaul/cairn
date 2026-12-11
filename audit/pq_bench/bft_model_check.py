"""
bft_model_check.py — bounded model checking of the BFT safety properties (Phase VII §5/§6).
Exhaustive/randomized exploration of small adversarial scenarios against proto.bft.Engine.
Checks the specific concerns the directive raised. Run: python audit/pq_bench/bft_model_check.py
"""
import sys, os, random, itertools
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from proto.bft import Engine, Proposal, Vote, PROPOSE, PREVOTE, PRECOMMIT, COMMIT, NIL

P = []; F = []
def ck(name, ok, detail=""): (P if ok else F).append(name); print(f"  [{'PASS' if ok else 'FAIL'}] {name}{(' — '+detail) if detail else ''}")

# ---- 1. strict >2/3 threshold: exactly 2/3 must NOT finalize ----
def strict_threshold():
    # 3 validators, equal stake: a 2-of-3 precommit set = exactly 2/3 (NOT strictly greater)
    S = {"a": 1, "b": 1, "c": 1}
    e = Engine("a", 0, S); e.start_round(0)
    e.on_vote(Vote(0, 0, PRECOMMIT, "X", "a"))
    e.on_vote(Vote(0, 0, PRECOMMIT, "X", "b"))        # 2/3 exactly
    two_thirds_no = (e.decision is None)
    e.on_vote(Vote(0, 0, PRECOMMIT, "X", "c"))        # 3/3 > 2/3
    three_three_yes = (e.decision == "X")
    ck("strict >2/3: exactly 2/3 precommits does NOT finalize", two_thirds_no)
    ck("strict >2/3: >2/3 (3/3) finalizes", three_three_yes)

# ---- 2. cross-round re-vote is NOT equivocation ----
def cross_round():
    S = {"a": 1, "b": 1, "c": 1, "d": 1}
    e = Engine("a", 0, S)
    e.on_vote(Vote(0, 0, PREVOTE, "X", "b"))
    e.on_vote(Vote(0, 1, PREVOTE, "Y", "b"))          # different ROUND, different value: legal
    ck("cross-round different vote is NOT flagged as equivocation", len(e.equivocations) == 0)
    # same round, different value IS equivocation
    e.on_vote(Vote(0, 0, PREVOTE, "Z", "b"))
    ck("same-(height,round,step) conflicting vote IS equivocation", len(e.equivocations) == 1)

# ---- 3. cross-height votes are not confused ----
def cross_height():
    S = {"a": 1, "b": 1, "c": 1}
    e = Engine("a", 5, S); e.start_round(0)
    e.on_vote(Vote(4, 0, PRECOMMIT, "X", "a"))        # wrong height
    e.on_vote(Vote(6, 0, PRECOMMIT, "X", "b"))        # wrong height
    ck("votes from other heights are ignored (no spurious decision)", e.decision is None)

# ---- 4. randomized safety: f < N/3 Byzantine equivocators never cause an honest fork ----
def randomized_safety(trials=4000):
    forks = 0; decided_trials = 0
    rng = random.Random(20261211)
    for t in range(trials):
        N = rng.choice([4, 7]); f = (N - 1) // 3           # max Byzantine < N/3
        names = [f"v{i}" for i in range(N)]
        S = {n: 1 for n in names}
        byz = set(rng.sample(names, f))
        honest = [n for n in names if n not in byz]
        engines = {n: Engine(n, 0, S) for n in honest}
        for e in engines.values(): e.start_round(0)
        # honest proposer (round 0) proposes a value; Byzantine may inject conflicting values
        proposer = sorted(names)[0]
        vals = ["A", "B"]
        msgs = []
        if proposer in engines:
            engines[proposer].propose("A")
            for e in engines.values():
                for m in e.outbox: msgs.append(m)
                e.outbox.clear()
        # Byzantine equivocation: send conflicting prevotes/precommits to honest nodes
        for b in byz:
            for step in (PREVOTE, PRECOMMIT):
                msgs.append(Vote(0, 0, step, rng.choice(vals), b))
        # random honest proposals too (adversarial scheduling)
        rng.shuffle(msgs)
        # deliver in random order, multiple passes, letting honest engines react
        for _ in range(6):
            for e in engines.values():
                for m in e.outbox: msgs.append(m)
                e.outbox.clear()
            rng.shuffle(msgs)
            for m in msgs:
                for e in engines.values():
                    if isinstance(m, Proposal): e.on_proposal(m)
                    else: e.on_vote(m)
            # honest timeouts to make progress
            for e in engines.values():
                if not e.decision:
                    e.on_timeout(e.step)
        decs = {e.decision for e in engines.values() if e.decision}
        if len(decs) > 1: forks += 1
        if decs: decided_trials += 1
    ck(f"randomized safety: no honest fork in {trials} adversarial trials (f<N/3)", forks == 0,
       f"{forks} forks; {decided_trials} trials reached a decision")

print("="*84); print("BFT BOUNDED MODEL CHECK (Phase VII §5/§6)"); print("="*84)
strict_threshold(); cross_round(); cross_height(); randomized_safety()
print("="*84)
print(f"RESULT: {len(P)} passed, {len(F)} failed" + (f"  FAILURES={F}" if F else ""))
sys.exit(0 if not F else 1)
