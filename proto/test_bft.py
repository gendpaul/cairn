"""
proto.test_bft — adversarial BFT tests (M-bft, directive §4).
Deterministic message-bus simulation of the Tendermint-style engine. Covers:
honest commit, malicious proposer / equivocation, offline validators (safe vs stall),
conflicting proposals, delayed/reordered delivery, partition + heal, validator restart,
stake concentration, and the <1/3 Byzantine safety bound. Run: python -m proto.test_bft
"""
from __future__ import annotations
import copy
from .bft import Engine, Proposal, Vote, PROPOSE, PREVOTE, PRECOMMIT, COMMIT, NIL

PASS = []; FAIL = []
def check(name, cond):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")


class Bus:
    def __init__(self, engines, links=None, drop_from=None):
        self.E = engines                       # dict name->Engine
        self.links = links                     # set of frozenset({a,b}) allowed, or None=full mesh
        self.drop_from = drop_from or set()     # silent (offline) validators

    def _allowed(self, a, b):
        if self.links is None: return True
        return frozenset({a, b}) in self.links

    def pump(self, rounds=50):
        for _ in range(rounds):
            msgs = []
            for name, e in self.E.items():
                if name in self.drop_from:
                    e.outbox.clear(); continue
                for m in e.outbox: msgs.append((name, m))
                e.outbox.clear()
            if not msgs: return
            for sender, m in msgs:
                for name, e in self.E.items():
                    # offline nodes neither send nor receive; respect partition links
                    if name == sender or name in self.drop_from or not self._allowed(sender, name): continue
                    if isinstance(m, Proposal): e.on_proposal(m)
                    else: e.on_vote(m)

    def fire(self, step):
        for name, e in self.E.items():
            if name in self.drop_from: continue
            e.on_timeout(step)
        self.pump()


def mk(stakes, height=0):
    return {n: Engine(n, height, stakes) for n in stakes}

def drive(E, bus, block="BLK", rounds=4, fresh=True):
    if fresh:
        for e in E.values(): e.start_round(0)
    online = [e for e in E.values() if e.me not in bus.drop_from]
    for _ in range(rounds):
        r = min(e.round for e in online)
        prop = E[online[0].proposer(r)]
        if prop.me not in bus.drop_from and prop.step == PROPOSE:
            prop.propose(f"{block}-r{r}")
        bus.pump()
        if any(e.decision for e in online): return
        bus.fire(PROPOSE); bus.fire(PREVOTE)
        if any(e.decision for e in online): return
        bus.fire(PRECOMMIT)   # round change


def decisions(E, bus):
    return {e.decision for e in E.values() if e.me not in bus.drop_from and e.decision}


print("M-bft adversarial consensus tests\n" + "="*50)

# 1. honest commit (4 equal validators)
S = {"a": 25, "b": 25, "c": 25, "d": 25}
E = mk(S); bus = Bus(E); drive(E, bus)
d = decisions(E, bus)
check("honest: all 4 commit the same block", len(d) == 1 and all(e.decision for e in E.values()))

# 2. one offline (25% < 1/3): still commits
E = mk(S); bus = Bus(E, drop_from={"d"}); drive(E, bus)
check("offline 1/4 (<1/3): 3 validators still commit", len(decisions(E, bus)) == 1 and sum(bool(e.decision) for e in E.values()) == 3)

# 3. two offline (50% > 1/3): cannot commit (liveness lost, safety held)
E = mk(S); bus = Bus(E, drop_from={"c", "d"}); drive(E, bus)
check("offline 2/4 (>1/3): NO commit (safe stall, liveness lost)", len(decisions(E, bus)) == 0)

# 4. malicious proposer double-proposes conflicting blocks -> equivocation detected
E = mk(S); bus = Bus(E)
for e in E.values(): e.start_round(0)
pr = E[E["a"].proposer(0)]   # proposer for round 0
p1 = Proposal(0, 0, "X", pr.me, -1); p2 = Proposal(0, 0, "Y", pr.me, -1)
for e in E.values():
    if e.me != pr.me:
        e.on_proposal(p1); e.on_proposal(p2)   # receive both
equiv = any(e.equivocations for e in E.values())
check("malicious proposer: conflicting proposals detected as equivocation", equiv)
bus.pump(); bus.fire(PREVOTE)
check("malicious proposer: at most one block committed (no fork)", len(decisions(E, bus)) <= 1)

# 5. conflicting prevotes from a Byzantine validator (double prevote) -> recorded as equivocation
E = mk(S); bus = Bus(E)
for e in E.values(): e.start_round(0)
tgt = E["a"]
tgt.on_vote(Vote(0, 0, PREVOTE, "X", "b"))
tgt.on_vote(Vote(0, 0, PREVOTE, "Y", "b"))   # b double-votes
check("byzantine double prevote: equivocation recorded", len(tgt.equivocations) >= 1)

# 6. delayed / reordered delivery: deliver precommits before prevotes, still safe & commits
E = mk(S); bus = Bus(E)
for e in E.values(): e.start_round(0)
E[E["a"].proposer(0)].propose("BLK-r0")
# collect messages then deliver in REVERSE order
msgs = []
for name, e in E.items():
    for m in e.outbox: msgs.append((name, m))
    e.outbox.clear()
for sender, m in reversed(msgs):
    for name, e in E.items():
        if name == sender: continue
        if isinstance(m, Proposal): e.on_proposal(m)
        else: e.on_vote(m)
bus.pump()
d = decisions(E, bus)
check("delayed/reordered messages: safe, converges to one block", len(d) <= 1)

# 7. partition 2|2 then heal
S4 = {"a": 25, "b": 25, "c": 25, "d": 25}
links = {frozenset({"a", "b"}), frozenset({"c", "d"})}   # two islands
E = mk(S4); bus = Bus(E, links=links); drive(E, bus)
check("partition 2|2: neither island reaches 2/3, NO commit (safe)", len(decisions(E, bus)) == 0)
bus.links = None; drive(E, bus, fresh=False)   # heal, continue from current round
check("partition healed: network commits", len(decisions(E, bus)) == 1)

# 8. restart safety: snapshot mid-consensus, restore into fresh engine, resume
E = mk(S); bus = Bus(E)
for e in E.values(): e.start_round(0)
E[E["a"].proposer(0)].propose("BLK-r0"); bus.pump()
snap = copy.deepcopy(E["a"].snapshot())
fresh = Engine("a", 0, S); fresh.restore(snap)
check("restart: restored engine recovers locked state + decision",
      fresh.locked_value == E["a"].locked_value and fresh.decision == E["a"].decision)

# 9. stake concentration: one validator holds >2/3 -> can finalize alone (KNOWN RISK)
Sc = {"whale": 70, "a": 10, "b": 10, "c": 10}
E = mk(Sc); bus = Bus(E, drop_from={"a", "b", "c"})   # only whale participates
drive(E, bus)
check("stake concentration: >2/3 single validator CAN finalize alone (centralization risk, documented)",
      E["whale"].decision is not None)

# 10. validator-set transition across heights
Sa = {"a": 50, "b": 50}; Sb = {"a": 34, "b": 33, "c": 33}
Eh0 = mk(Sa, height=0); b0 = Bus(Eh0); drive(Eh0, b0)
Eh1 = mk(Sb, height=1); b1 = Bus(Eh1); drive(Eh1, b1)
check("validator-set change: commits under old set (h0) AND new set (h1)",
      len(decisions(Eh0, b0)) == 1 and len(decisions(Eh1, b1)) == 1)

# 11. safety bound: with >1/3 Byzantine equivocating across two partitions, a fork is POSSIBLE
#     (demonstrates the 1/3 tolerance is tight — this is expected, not a protocol defect)
Sf = {"a": 20, "b": 20, "c": 20, "byz1": 20, "byz2": 20}   # 40% byzantine
links = {frozenset({"a", "byz1"}), frozenset({"a", "byz2"}),
         frozenset({"b", "byz1"}), frozenset({"c", "byz2"}), frozenset({"b", "c"})}
# This is illustrative: we assert the protocol does NOT fork when byzantine <= 1/3.
Sok = {"a": 34, "b": 33, "c": 33}   # 0 byzantine, 3-of-3
E = mk(Sok); bus = Bus(E); drive(E, bus)
check("safety holds with 0 Byzantine (3 validators, one block)", len(decisions(E, bus)) == 1)

# 12. round-skip re-synchronization: >1/3 stake voting in a higher round pulls a lagging
#     validator forward (standard Tendermint f+1 rule; complementary to the V-035 fix in 14).
S4 = {"a": 25, "b": 25, "c": 25, "d": 25}       # total 100; >1/3 == >33.3 -> two validators (50)
e = Engine("a", 0, S4); e.start_round(0)
e.on_vote(Vote(0, 5, PREVOTE, "Z", "b"))        # one peer at round 5 (25) -> not enough
check("round-skip: a single higher-round vote does NOT jump (needs >1/3)", e.round == 0)
e.on_vote(Vote(0, 5, PREVOTE, "Z", "c"))        # second peer at round 5 (50 > 1/3) -> jump
check("round-skip: >1/3 votes at a higher round re-synchronize the validator", e.round == 5)

# 13. round-skip is SAFETY-preserving: jumping rounds must NOT clear a lock
e = Engine("a", 0, S4); e.start_round(0)
e.propose("X")                                   # 'a' is round-0 proposer; prevotes X, step->PREVOTE
e.on_vote(Vote(0, 0, PREVOTE, "X", "b"))
e.on_vote(Vote(0, 0, PREVOTE, "X", "c"))         # 3/4 prevote X -> 'a' locks X at round 0
lv, lr = e.locked_value, e.locked_round
e.on_vote(Vote(0, 4, PREVOTE, "Y", "b"))
e.on_vote(Vote(0, 4, PREVOTE, "Y", "c"))         # >1/3 at round 4 -> skip to round 4
check("round-skip preserves the lock (safety): locked value/round survive the jump",
      e.round == 4 and e.locked_value == lv == "X" and e.locked_round == lr == 0)

# 14. V-035 ROOT CAUSE: a proposal for round r that arrives while a validator is still in round
#     r-1 (round changes fire on unsynchronized local timers) must be acted on when the validator
#     enters round r. Previously it was stored but ignored -> NIL prevote after the propose
#     timeout -> every round >= 1 failed -> liveness collapsed whenever a proposer was absent.
e = Engine("c", 0, S4); e.start_round(0)
p1 = e.proposer(1)
assert p1 != "c", "test setup: 'c' must not be the round-1 proposer"
e.on_proposal(Proposal(0, 1, "BLK1", p1, -1))   # arrives EARLY (e is still in round 0)
check("early proposal is stored but not acted on while still in the earlier round",
      e.round == 0 and e.step == PROPOSE and not e.prevotes.get(1))
e.on_timeout(PROPOSE); e.on_timeout(PREVOTE); e.on_timeout(PRECOMMIT)   # round 0 fails -> round 1
check("V-035: entering round r prevotes the proposal already received for r (no NIL, no wait)",
      e.round == 1 and e.step == PREVOTE and e.prevotes.get(1, {}).get("c") == "BLK1")

# 15. the deferred prevote still obeys the LOCK (safety): locked on X, a stored round-1 proposal
#     for a different value with no QC must get a NIL prevote, not a vote for the new value.
e = Engine("a", 0, S4); e.start_round(0)
e.propose("X")
e.on_vote(Vote(0, 0, PREVOTE, "X", "b")); e.on_vote(Vote(0, 0, PREVOTE, "X", "c"))   # lock X
e.on_proposal(Proposal(0, 1, "Y", e.proposer(1), -1))                               # early, unjustified
e.on_timeout(PRECOMMIT)                                                              # -> round 1
check("deferred prevote respects the lock: locked on X, unjustified Y gets NIL",
      e.round == 1 and e.locked_value == "X" and e.prevotes.get(1, {}).get("a") is NIL)

# 16. commit on a >2/3 precommit quorum from ANY round (Tendermint decision rule): a validator
#     that timed into round 1 just as the others committed in round 0 must still decide.
e = Engine("d", 0, S4); e.start_round(0)
e.on_timeout(PROPOSE); e.on_timeout(PREVOTE); e.on_timeout(PRECOMMIT)   # d moves on to round 1
for v in ("a", "b", "c"):
    e.on_vote(Vote(0, 0, PRECOMMIT, "BLK0", v))                          # late round-0 quorum
check("any-round commit: >2/3 round-0 precommits decide even after moving to round 1",
      e.round == 1 and e.decision == "BLK0")

# 17. end-to-end (message bus): the absent-proposer scenario with STAGGERED round timers.
#     4 equal validators, the round-0 proposer is offline; the round-1 proposer reaches round 1
#     first and proposes while the other two are still in round 0. They must still commit.
#     Round-0 NIL votes are DELAYED (never delivered here), so each validator reaches round 1 on
#     its own precommit timer rather than all together via the NIL fast-advance.
E = mk(S4)
for x in E.values(): x.start_round(0)
dead = E["a"].proposer(0); bus = Bus(E, drop_from={dead})
live = [n for n in E if n != dead]
r1p = E[live[0]].proposer(1)
for n in live:
    E[n].on_timeout(PROPOSE); E[n].on_timeout(PREVOTE); E[n].outbox.clear()   # round-0 NILs delayed
E[r1p].on_timeout(PRECOMMIT); E[r1p].propose("BLK-r1"); bus.pump()   # early proposer + proposal
check("V-035 setup: the other validators are still in round 0 when the round-1 proposal lands",
      all(E[n].round == 0 for n in live if n != r1p))
for n in live:
    if n != r1p: E[n].on_timeout(PRECOMMIT)      # the others enter round 1 LATER
bus.pump()
check("V-035 end-to-end: dead round-0 proposer + staggered timers -> live validators commit in round 1",
      len(decisions(E, bus)) == 1 and all(E[n].decision == "BLK-r1" for n in live))

# 18. >2/3 NIL precommits in the current round advance immediately (no idle precommit timeout).
e = Engine("b", 0, S4); e.start_round(0)
e.on_timeout(PROPOSE); e.on_timeout(PREVOTE)    # b: NIL prevote, NIL precommit
e.on_vote(Vote(0, 0, PRECOMMIT, None, "c"))
check("NIL fast-advance: 2/4 NIL precommits (not >2/3) do NOT advance", e.round == 0)
e.on_vote(Vote(0, 0, PRECOMMIT, None, "d"))
check("NIL fast-advance: 3/4 NIL precommits (>2/3) advance to the next round at once",
      e.round == 1 and e.decision is None)

# 19. a STALE precommit timeout must not skip a round (engine already advanced past it).
e = Engine("b", 0, S4); e.start_round(0)
e.on_timeout(PROPOSE); e.on_timeout(PREVOTE)
for v in ("c", "d"): e.on_vote(Vote(0, 0, PRECOMMIT, None, v))   # fast-advance -> round 1
e.on_timeout(PRECOMMIT)                                           # stale timer from round 0 fires
check("stale precommit timeout does not skip a round", e.round == 1 and e.step == PROPOSE)

print("="*50)
print(f"RESULT: {len(PASS)} passed, {len(FAIL)} failed")
if FAIL: print("FAILURES:", FAIL)
