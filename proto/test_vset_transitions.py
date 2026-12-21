"""
proto.test_vset_transitions — RC7 review, workstream 3: validator-set transitions, combined.

Checks that the voting-power transition invariants of docs/VSET_INVARIANTS.md hold when admission,
top-ups (V-103), unbonding and the exit limit (V-085, V-104), replacement in a full set, jailing,
double-sign slashing with the correlated penalty (V-107), consensus-key rotation (V-094) and the
delayed activation (epoch + delay, history rings V-101) all act at once, over many epochs.

The chain is driven at the level of proto.consensus_min.execute_block steps 2-5, without signatures:
  transactions (proto.admission.apply_*, each on an overlay, kept only if it applies)
  -> proto.admission.process_accountability (the REAL function: evidence and commit records go
     through evidence.check_commit / check_evidence; only evidence.check_vote is replaced, by a
     check that the vote names the signing key the chain must expect at that height)
  -> proto.admission.end_block -> blocktime.record_time.
A block is produced only if validators holding more than 2/3 of the set in force are online, and
never after the chain halted (RC8, W-1: consensus_min.execute_block refuses every later block); a
proposer that belongs to the attacker may leave honest precommits out of its commit record, and an
honest proposer adds the precommits it holds that open records still count absent (RC8, W-4: the
block's `late` field; honest nodes hold every precommit gossiped while the validator was online).

Parts:
  Chain              the driver and the invariant checker (every block, every height)
  TestScenarios      deterministic multi-epoch scenarios (combined mechanisms)
  TestTakeoverSpeed  how fast a stake-rich attacker's share of the voting weight can grow
  TestFindings       W-* findings of the review (expected failures on RC7; pass with the RC8 fixes)
  VsetMachine        hypothesis RuleBasedStateMachine over all mechanisms at once
  explore()          bounded exhaustive explorer (python -m proto.test_vset_transitions explore)

Run: python -m proto.test_vset_transitions            (unit tests + state machine)
     CAIRN_FUZZ_SCALE=20 python -m proto.test_vset_transitions
     python -m proto.test_vset_transitions explore [depth]
"""
from __future__ import annotations
import hashlib, itertools, os, sys, unittest
from types import SimpleNamespace
from unittest import mock
from . import admission as adm
from . import blocktime as bt
from . import codec
from . import evidence as evd
from .admission import AdmissionParams
from .bft import weighted_proposer
from .consensus_min import overlay
from .crypto_core import address
from .evidence import SUITE, PRECOMMIT
from .txmodel import State, ACCT

G0 = 1_767_225_600                      # genesis time of the simulated chains (2026-01-01T00:00:00Z)
_SCALE = max(1, int(os.environ.get("CAIRN_FUZZ_SCALE", "1")))


def addr(tag: str) -> str:
    return address(SUITE, hashlib.sha256(tag.encode()).digest())


def _sim_check_vote(reg, m, chain, keys=None):
    """Stands in for evidence.check_vote: the vote's 'pk' field carries the ADDRESS of the key that
    signed it; it must be the key the chain expects for the validator at that height."""
    if not isinstance(m, dict) or tuple(sorted(m)) != tuple(sorted(evd.VOTE_KEYS)):
        raise evd.EvidenceError("vote: wrong fields")
    want, _named = evd.signer(keys, m["v"])
    if m["pk"] != want:
        raise evd.EvidenceError(f"vote: bad signature (sim: signed by {m['pk'][:12]}, chain wants {want[:12]})")


def vote(h, v, key, b):
    return {"h": h, "r": 0, "s": PRECOMMIT, "b": b, "v": v, "pk": key, "sig": ""}


class Violation(AssertionError):
    pass


class Chain:
    """A chain driven block by block, with the invariants of docs/VSET_INVARIANTS.md checked after
    every block. `violations` collects (code, height, detail); `strict` raises at the first one."""

    def __init__(self, p: AdmissionParams, genesis, keys=None, attacker=(), dt=5, strict=True):
        self.p = p; self.st = State(); self.strict = strict
        for a, bal, stake in genesis: self.st.credit_genesis(a, bal, stake)
        self.genesis_supply = self.st.supply()
        bt.set_genesis_time(self.st, G0)
        for a, k in sorted((keys or {}).items()): adm.set_genesis_key(self.st, a, k)
        first = adm.genesis_set(self.st, p, "cairn-vsim", "validator-set transition simulation")
        self.accts = [a for a, _b, _s in genesis]
        self.attacker = set(attacker)
        self.h = 0; self.t = G0; self.dt = dt
        self.reg = {a: k for a, k in (keys or {}).items()}          # model: registered consensus keys
        self.kmodel = [(1, {v: self.reg[v] for v in first if self.reg.get(v, v) != v})]
        self.offline = set(); self.censor = False
        self.pending = []; self.ev = []
        self.violations = []; self.frozen = {}; self.jailed_at = {}
        self.exit_used = {}
        self.signed = {}                 # height -> validators that precommitted it (online then)
        self.halted = 0                  # blocks that could not be produced (no 2/3 online, or chain halted)
        self.transitions = []            # [eff, kind, old set, new set]
        self.tx_log = []                 # (height, kind, addr, amount, error or None)
        self.w1_seen = False             # W-1 precondition reached (see TestFindings)

    # ------------------------------------------------------------------ helpers
    def fail(self, code, detail):
        self.violations.append((code, self.h, detail))
        if self.strict: raise Violation(f"{code} at block {self.h}: {detail}")

    def set_at(self, y): return adm.set_at(self.st, y)
    def stake(self, a): return self.st.stake(a)
    def unb(self, a): return sum(x for _r, x in adm.unbonding_of(self.st, a))

    def key_model_at(self, y) -> dict:
        m = {}
        for eff, km in self.kmodel:
            if eff <= y: m = km
        return m

    def alpha(self, y=None) -> float:
        s = self.set_at(self.h + 1 if y is None else y); tot = sum(s.values())
        return sum(w for v, w in s.items() if v in self.attacker) / tot

    # ------------------------------------------------------------------ transactions (next block)
    def bond(self, a, amount):   self.pending.append(("bond", a, amount, None))
    def unbond(self, a, amount): self.pending.append(("unbond", a, amount, None))
    def unjail(self, a):         self.pending.append(("unjail", a, 0, None))
    def setkey(self, a, key):    self.pending.append(("setkey", a, 0, key))

    def double_sign(self, v, at):
        """v signs two blocks at height `at` with the key it holds there (model), evidence next block."""
        k = self.key_model_at(at).get(v, v)
        self.ev.append({"a": vote(at, v, k, "aa"), "b": vote(at, v, k, "bb")})

    def _apply_tx(self, kind, a, amount, key, h, fee_to):
        p = self.p; st = self.st
        o = overlay(st); n = st.nonce(a) + 1
        leaving = 0
        if kind == "unbond":
            room, cur, used = adm.exit_room(st, h, p)
            leaving = adm.exit_leaving(cur, a, st.stake(a), st.stake(a) - amount)
            tot = sum(cur.values())
        try:
            if kind == "bond": adm.apply_bond(o, a, amount, n, 0, fee_to, p)
            elif kind == "unbond": adm.apply_unbond(o, a, amount, n, 0, fee_to, h, p)
            elif kind == "unjail": adm.apply_unjail(o, a, 0, n, 0, fee_to, h, p)
            elif kind == "setkey": adm.apply_setkey(o, a, key, 0, n, 0, fee_to, p)
        except adm.AdmissionError as e:
            self.tx_log.append((h, kind, a, amount, str(e))); return False
        for k, v in o.t._w.items(): st._w(k, v)
        self.tx_log.append((h, kind, a, amount, None))
        if kind == "setkey": self.reg[a] = key
        if kind == "unbond" and leaving:
            w = adm.exit_window(h, p)
            self.exit_used[w] = self.exit_used.get(w, 0) + leaving
            if self.exit_used[w] * 3 >= tot:                                   # INV X1
                self.fail("EXIT_LIMIT", (w, self.exit_used[w], tot))
        if kind == "unbond" and adm.slash_pending(st, a) is not None:          # INV S2
            self.fail("HELD_UNBOND", a)
        return True

    # ------------------------------------------------------------------ one block
    def _commit_record(self, h, proposer):
        t = adm.commit_target(h, self.p)
        if not t: return []
        vs = self.set_at(t); km = self.key_model_at(t)
        signers = set(self.signed.get(t, ()))
        if self.censor and proposer in self.attacker:
            tot = sum(vs.values())
            for v in sorted((v for v in signers if v not in self.attacker), key=lambda v: (vs[v], v)):
                if (sum(vs[x] for x in signers) - vs[v]) * 3 > 2 * tot: signers.discard(v)
        return [vote(t, v, km.get(v, v), f"b{t}") for v in sorted(signers)]

    def _late(self, h, proposer):
        """RC8 (W-4): an honest proposer adds the precommits that open commit records still count
        absent, for every validator that did precommit (it holds them from gossip). A censoring
        attacker proposer adds none."""
        if not self.p.late_blocks or (self.censor and proposer in self.attacker): return []
        out = []
        for _rh, t, b, absent in adm.late_pending(self.st):
            km = self.key_model_at(t)
            out += [vote(t, v, km.get(v, v), b) for v, _k, _w in absent if v in self.signed.get(t, ())]
        return sorted(out, key=lambda m: (m["h"], m["v"]))

    def step(self, dt=None):
        """Produce the next block if > 2/3 of the set in force is online. Returns True if produced."""
        p, st = self.p, self.st
        h = self.h + 1
        if adm.halted(st) is not None:                         # RC8 (W-1): no block after the halt
            self.halted += 1; return False
        vs = self.set_at(h); tot = sum(vs.values())
        if sum(w for v, w in vs.items() if v not in self.offline) * 3 <= 2 * tot:
            self.halted += 1; return False
        r = 0
        while True:                                            # first online proposer, round by round
            proposer = weighted_proposer(vs, h + r)
            if proposer not in self.offline: break
            r += 1
        jailed_before = {a for a in self.accts if adm.is_jailed(st, a)}
        sched_before = adm._hist_latest(st, adm.H_VSET)
        kh_before = adm._hist_latest(st, adm.H_VKEYS)
        for kind, a, amount, key in self.pending: self._apply_tx(kind, a, amount, key, h, proposer)
        self.pending = []
        evs, seen = [], set()
        with mock.patch.object(evd, "check_vote", _sim_check_vote):
            for e in self.ev:
                if len(evs) >= evd.MAX_EVIDENCE_PER_BLOCK: break
                if e["a"]["v"] in seen: continue
                if adm.evidence_error(None, st, e, h, p) is None:
                    evs.append(e); seen.add(e["a"]["v"])
            self.ev = [e for e in self.ev if e not in evs and adm.evidence_error(None, st, e, h + 1, p) is None
                       and e["a"]["v"] not in seen]
            blk = SimpleNamespace(height=h, evidence=evs, commit=self._commit_record(h, proposer),
                                  late=self._late(h, proposer))
            prev = adm.latest_set(st)
            removed = adm.process_accountability(None, st, blk, f"b{h}", p)
        nobody = bool(prev) and all(adm.is_jailed(st, v) or st.stake(v) < p.min_bond or v not in adm.candidates(st)
                                    for v in prev)
        if nobody:
            self.w1_seen = True               # W-1 precondition: no member of the latest set can stay
        sel = adm.select(st, prev, p) if h % p.epoch == 0 else None
        adm.end_block(st, h, p, removed)
        # INV H1 (RC8, W-1): the chain halts exactly when a set change finds no eligible member
        if (h % p.epoch == 0 or removed) and nobody != (adm.halted(st) is not None):
            self.fail("HALT" if nobody else "HALT_WITH_ELIGIBLE", {"prev": prev, "removed": sorted(removed)})
        self.t += self.dt if dt is None else dt
        bt.record_time(st, max(self.t, bt.median_time_past(st) + 1))
        self.h = h
        self.signed[h] = {v for v in vs if v not in self.offline}
        self.signed.pop(h - 64, None)
        # model of the consensus keys: refreshed where end_block refreshes them (boundary with a
        # non-empty selection, or a removal that leaves someone; RC8: never in the block that halts)
        if adm.halted(st) is None and ((h % p.epoch == 0 and sel)
                                       or (h % p.epoch and removed and any(v not in removed for v in prev))):
            new = adm.latest_set(st)
            self.kmodel.append((h + p.delay, {v: self.reg[v] for v in new if self.reg.get(v, v) != v}))
        for a in self.accts:
            if adm.is_jailed(st, a) and a not in jailed_before: self.jailed_at[a] = h
            if not adm.is_jailed(st, a): self.jailed_at.pop(a, None)
        self._check(h, prev, removed, sched_before, kh_before)
        return True

    def run(self, n, dt=None):
        for _ in range(n): self.step(dt)

    def to_boundary(self, extra=0):
        """Step to just after the next epoch boundary, then `extra` blocks (delay+1 puts the new set in force).
        Stops early on a halted chain (nothing can be produced any more)."""
        self.step()
        while self.h % self.p.epoch and adm.halted(self.st) is None: self.step()
        self.run(extra)

    # ------------------------------------------------------------------ invariants
    def _check(self, h, prev, removed, sched_before, kh_before):
        p, st = self.p, self.st
        latest = adm._hist_latest(st, adm.H_VSET)
        appended = latest != sched_before
        if appended and latest[0] != h + p.delay:                               # INV D1
            self.fail("DELAY", (latest[0], h + p.delay))
        kh = adm._hist_latest(st, adm.H_VKEYS)
        if kh != kh_before and kh[0] != h + p.delay:
            self.fail("KEY_DELAY", (kh[0], h + p.delay))
        # INV D2/N1: the set (and key map) at every height up to h + delay is fixed from now on
        for y in range(max(1, h - 2, adm.evidence_horizon(st, h + 1, p)), h + p.delay + 1):
            s, k = self.set_at(y), adm.keys_at(st, y)
            if not s or any(type(w) is not int or w <= 0 for w in s.values()): self.fail("EMPTY_OR_BAD", (y, s))
            if len(s) > p.max_validators: self.fail("TOO_MANY", (y, len(s)))
            if y in self.frozen and self.frozen[y] != (s, k): self.fail("SET_CHANGED_AFTER_FIXED", y)
            self.frozen.setdefault(y, (s, k))
            # INV K1: keys only for members; each the one registered at the last refresh before y - delay
            if not set(k) <= set(s): self.fail("KEY_FOR_NON_MEMBER", (y, set(k) - set(s)))
            km = self.key_model_at(y)
            if {v: k.get(v, v) for v in s} != {v: km.get(v, v) for v in s}:
                self.fail("KEY_MAP", (y, k, km))
        for y in [y for y in self.frozen if y < h - 3]: del self.frozen[y]
        new = adm.latest_set(st)
        if appended and h % p.epoch == 0:
            # INV E1-E3 at an epoch boundary
            for a, w in new.items():
                if w > st.stake(a): self.fail("WEIGHT_ABOVE_STAKE_AT_BOUNDARY", (a, w, st.stake(a)))
                if adm.is_jailed(st, a): self.fail("JAILED_SELECTED", a)
                if a in prev and w < min(st.stake(a), prev[a]): self.fail("INCUMBENT_CUT", (a, w, prev[a]))
                if a not in prev and w != st.stake(a): self.fail("NEWCOMER_PARTIAL", (a, w, st.stake(a)))
            entering = sum(w - min(w, prev.get(a, 0)) for a, w in new.items())
            eligible = [a for a in prev if a in adm.candidates(st) and not adm.is_jailed(st, a)
                        and st.stake(a) >= p.min_bond]
            if entering * 3 >= sum(new.values()):
                self.fail("ENTRY_CAP" if eligible else "ENTRY_CAP_NO_INCUMBENT",
                          {"entering": entering, "total": sum(new.values()), "prev": prev, "new": new})
            self.transitions.append([h + p.delay, "epoch", dict(prev), dict(new)])
        elif appended:
            # INV R1: a removal only removes, weights unchanged
            if not (set(new) < set(prev) and all(prev[a] == w for a, w in new.items())):
                self.fail("REMOVAL_CHANGED_WEIGHTS", (prev, new))
            self.transitions.append([h + p.delay, "removal", dict(prev), dict(new)])
        # INV J1: nobody jailed or tombstoned stays in the set beyond the activation delay, at any
        # height that can still have a block (RC8: after a halt none can)
        nxt = self.set_at(h + 1)
        for v in (nxt if adm.halted(st) is None else ()):
            j = self.jailed_at.get(v)
            if j is not None and j + p.delay <= h + 1:
                self.fail("JAILED_IN_SET", {"v": v, "jailed_at": j, "height": h + 1,
                                            "tombstoned": bool(adm.jail_info(st, v)[1])})
        # INV W1: every live member's weight is backed by slashable stake (stake + unbonding queue)
        for v, w in nxt.items():
            if not adm.is_jailed(st, v) and w > st.stake(v) + self.unb(v):
                self.fail("WEIGHT_NOT_BACKED", (v, w, st.stake(v), self.unb(v)))
        # INV S1: supply accounting; S2: held stake has nothing in the queue
        held = adm.unbonding_total(st)
        for k, raw in st.t.leaves().items():
            if k.startswith(ACCT):
                a = codec.decode(raw); held += a["bal"] + a["stake"]
                if a["bal"] < 0 or a["stake"] < 0: self.fail("NEGATIVE", k)
        if held != st.supply() or st.supply() + adm.burned(st) != self.genesis_supply:
            self.fail("SUPPLY", (held, st.supply(), adm.burned(st), self.genesis_supply))
        for r in adm.correlation_records(st):
            if r[4] > r[2]: self.fail("PENALTY_ABOVE_WEIGHT", r)
            if not r[5] and adm.unbonding_of(st, r[0]): self.fail("HELD_HAS_QUEUE", r[0])


# =========================================================================== parameters
def params(**kw):
    d = dict(epoch=6, delay=2, min_bond=100, max_validators=6, max_candidates=10, unbond_delay=6 + 2 + 6 + 2,
             evidence_max_age=6, commit_every=1, commit_lag=1, live_window=6, min_signed_bps=5000,
             jail_blocks=3, double_sign_bps=500, corr_mult=3, corr_window=4)
    d.update(kw)
    return AdmissionParams(**d).validate()


def honest(n, stake=1000, bal=10**9, tag="H"):
    return [(addr(f"{tag}{i}"), bal, stake) for i in range(n)]


# =========================================================================== scenarios
class TestScenarios(unittest.TestCase):
    """Deterministic multi-epoch scenarios; every block is checked against every invariant."""

    def test_entry_exit_jail_slash_rotate_same_epochs(self):
        """Newcomers, top-ups, unbonds at the exit limit, a downtime jailing, a double-sign and a key
        rotation, all inside the same two epochs; then many quiet epochs."""
        p = params()
        g = honest(5) + [(addr("N0"), 10**9, 0), (addr("N1"), 10**9, 0)]
        c = Chain(p, g)
        H = [a for a, _b, _s in g[:5]]; N0, N1 = addr("N0"), addr("N1")
        c.run(2)
        c.bond(N0, 900); c.bond(H[0], 5000)                         # newcomer + incumbent top-up
        c.unbond(H[1], 1000)                                        # exit: 1000 of 5000 (< 1/3)
        c.setkey(H[2], addr("H2-k1"))                               # rotation
        c.offline.add(H[3])                                         # will be jailed for downtime
        c.run(2)
        c.double_sign(H[4], c.h - 1)                                # tombstone + correlated record
        c.bond(N1, 2500)
        c.to_boundary(p.delay + 1)
        c.offline.discard(H[3])
        for _ in range(12): c.to_boundary()
        self.assertTrue(adm.jail_info(c.st, H[4])[1])
        self.assertNotIn(H[4], c.set_at(c.h + 1))
        self.assertEqual(adm.keys_at(c.st, c.h + 1).get(H[2]), addr("H2-k1"))
        self.assertEqual(c.violations, [])

    def test_slash_and_newcomers_in_the_same_transition(self):
        """A tombstoning removes weight at the very boundary where newcomers and top-ups enter: the cap
        is measured against the set without the offender (not against the old total)."""
        p = params(delay=1)
        g = honest(4) + [(addr(f"X{i}"), 10**9, 0) for i in range(3)]
        X = [addr(f"X{i}") for i in range(3)]
        c = Chain(p, g, attacker=X); H = [a for a, _b, _s in g[:4]]
        c.run(p.epoch - 2)
        c.double_sign(H[0], c.h)                                    # included in the block before the boundary
        for x in X: c.bond(x, 600)
        c.step()                                                    # boundary - 1
        c.step()                                                    # boundary: H0 tombstoned already
        s = adm.latest_set(c.st)
        self.assertNotIn(H[0], s)
        entering = sum(w for a, w in s.items() if a in X)
        self.assertLess(entering * 3, sum(s.values()))
        self.assertEqual(c.violations, [])

    def test_rotation_at_a_removal_and_old_key_cannot_frame(self):
        """V-094: a rotation takes effect at the next set change, which may be a removal. Evidence
        signed with the old key for a height after the change is refused; evidence signed with the
        old key for a height before it still counts."""
        p = params(epoch=30, unbond_delay=30 + 2 + 6)               # no boundary before the jailing
        g = honest(5); H = [a for a, _b, _s in g]
        c = Chain(p, g)
        c.run(1)
        old, new = H[1], addr("H1-new")
        c.setkey(H[1], new); c.run(1)
        c.offline.add(H[4])                                        # its jailing is a set change
        while not adm.is_jailed(c.st, H[4]): c.step()
        jail_h = c.h
        self.assertLess(jail_h, p.epoch)
        c.run(p.delay + 1)
        self.assertEqual(adm.keys_at(c.st, jail_h + p.delay).get(H[1]), new)
        self.assertIsNone(adm.keys_at(c.st, jail_h + p.delay - 1).get(H[1]))
        with mock.patch.object(evd, "check_vote", _sim_check_vote):
            after = {"a": vote(jail_h + p.delay, H[1], old, "aa"), "b": vote(jail_h + p.delay, H[1], old, "bb")}
            self.assertIn("signature", adm.evidence_error(None, c.st, after, c.h + 1, p) or "")
            before = {"a": vote(jail_h, H[1], old, "aa"), "b": vote(jail_h, H[1], old, "bb")}
            self.assertIsNone(adm.evidence_error(None, c.st, before, c.h + 1, p))
        self.assertEqual(c.violations, [])

    def test_shared_consensus_key_cannot_be_relabelled(self):
        """Two validators register the same consensus key: votes stay attributed by the validator
        address the signature covers; evidence names the validator that signed."""
        p = params()
        g = honest(4); H = [a for a, _b, _s in g]
        K = addr("shared-key")
        c = Chain(p, g)
        c.setkey(H[0], K); c.setkey(H[1], K)
        c.to_boundary(p.delay + 1)
        ks = adm.keys_at(c.st, c.h + 1)
        self.assertEqual((ks[H[0]], ks[H[1]]), (K, K))
        c.double_sign(H[0], c.h); c.step()
        self.assertTrue(adm.jail_info(c.st, H[0])[1]); self.assertFalse(adm.jail_info(c.st, H[1])[1])
        self.assertEqual(c.violations, [])

    def test_exit_limit_not_bypassed_by_jail_or_tombstone_accounting(self):
        """Unbonds stay < 1/3 of the latest set per window even when removals shrink it meanwhile.
        A jailed member's own unbond does not count (it already left); others' still do."""
        p = params()
        g = honest(6); H = [a for a, _b, _s in g]
        c = Chain(p, g)
        c.run(1)
        c.unbond(H[0], 1000); c.run(1)                              # 1000 of 6000
        c.offline.add(H[5])
        while not adm.is_jailed(c.st, H[5]): c.step()
        if adm.exit_window(c.h + 1, p) == adm.exit_window(2, p):
            c.unbond(H[1], 1000); c.run(1)                          # 2000 of 5000 (now) -> refused
            self.assertIn("exit limit", c.tx_log[-1][4] or "")
        c.unbond(H[5], 1000); c.run(1)                              # the jailed one leaves freely
        self.assertIsNone(c.tx_log[-1][4])
        self.assertEqual(c.violations, [])

    def test_censoring_below_the_threshold_jails_nobody(self):
        """W-4's other side: a censoring coalition proposing fewer than (1 - min_signed) of the records
        (here 40 % of the weight, min_signed 50 %) cannot get an online validator jailed."""
        p = params(epoch=60, unbond_delay=60 + 2 + 6, live_window=10, min_signed_bps=5000, commit_every=1,
                   commit_lag=1, max_validators=12, max_candidates=14)
        X = addr("X-censor")
        g = [(X, 10**9, 4000)] + honest(6, 1000)
        c = Chain(p, g, attacker=[X]); c.censor = True
        c.run(3 * p.live_window)
        self.assertEqual([a for a, _b, _s in g[1:] if adm.is_jailed(c.st, a)], [])
        self.assertEqual(c.violations, [])

    def test_one_epoch_turnover_without_slashing(self):
        """How much of a set can be gone one transition later with no double-sign at all: a downtime
        jailing (below a third, so the chain stays live), unbonds at the exit limit, then newcomers
        under the cap. The overlap with the NEW set stays above 2/3; with the OLD set it does not."""
        p = params(epoch=40, unbond_delay=40 + 2 + 6, live_window=6, max_validators=10, max_candidates=14)
        g = honest(10, 1000) + [(addr(f"N{i}"), 10**9, 0) for i in range(3)]
        H = [a for a, _b, _s in g[:10]]; N = [addr(f"N{i}") for i in range(3)]
        c = Chain(p, g)
        old = adm.latest_set(c.st)
        for a in H[:3]: c.offline.add(a)                        # 30 %: jailed, the chain stays live
        while not all(adm.is_jailed(c.st, a) for a in H[:3]): c.step()
        c.offline.clear()
        room, _cur, _u = adm.exit_room(c.st, c.h + 1, p)        # < a third of the 7000 left
        c.unbond(H[3], 1000); c.unbond(H[4], 1000); c.step()
        for x in N: c.bond(x, 800)
        c.to_boundary(p.delay + 1)
        new = c.set_at(c.h + 1)
        ov = sum(min(w, old.get(a, 0)) for a, w in new.items())
        print(f"\n  one-epoch turnover without slashing: overlap {ov} = {ov / sum(old.values()):.2f} of the old set, "
              f"{ov / sum(new.values()):.2f} of the new; {sum(w for a, w in new.items() if a not in old)} entered")
        self.assertGreater(ov * 3, 2 * sum(new.values()))
        self.assertLess(ov * 2, sum(old.values()) + 1)          # half or more of the old weight is gone
        self.assertEqual(c.violations, [])

    def test_long_run_mixed(self):
        """40 epochs of a fixed pseudo-random mix of every mechanism (deterministic seed)."""
        import random
        rnd = random.Random(1)
        p = params(max_validators=5, max_candidates=8)
        g = honest(5) + [(addr(f"N{i}"), 10**9, 0) for i in range(4)]
        A_ = [a for a, _b, _s in g]
        c = Chain(p, g, strict=False)
        for _ in range(40 * p.epoch):
            r = rnd.random(); a = rnd.choice(A_)
            if r < 0.08: c.bond(a, rnd.choice([100, 300, 1000, 4000]))
            elif r < 0.14: c.unbond(a, rnd.choice([100, c.stake(a) // 3, c.stake(a)]) or 100)
            elif r < 0.17: c.unjail(a)
            elif r < 0.19: c.setkey(a, addr(f"{a}-k{rnd.randrange(3)}"))
            elif r < 0.21 and len(c.offline) < 1: c.offline.add(a)
            elif r < 0.30: c.offline.clear()
            elif r < 0.31 and c.h > 2: c.double_sign(a, c.h - rnd.randrange(1, 3))
            c.step()
        self.assertEqual(c.violations, [])                              # RC8: W-1 no longer excused


# =========================================================================== takeover speed
def takeover(epochs, *, n_honest=10, honest_stake=1000, strategy="topup", honest_exit=False,
             honest_topup=0, topup_at=1, budget=10**12, p=None):
    """The fastest growth of an attacker's share of the voting weight the rules allow, with the real
    select(). Strategies:
      "topup"    one identity: bonds just under the cap as a newcomer (a newcomer enters whole or
                 waits), then, one epoch later, the rest of `budget` as a top-up. Increases are granted
                 in rank order, so its larger stake takes the cap before any honest top-up.
      "replace"  a FULL set (max_validators = n_honest): many identities, each bonding one more than
                 the smallest member, so each newcomer takes a member's place under the cap.
    Honest validators may unbond at the exit limit each epoch (honest_exit) or top up honest_topup
    each at epoch `topup_at`. Returns ([(attacker share of the voting weight in force, attacker share
    of the eligible bonded stake)] per transition, chain)."""
    full = strategy == "replace"
    n_ids = 3 * n_honest if full else 1
    mv = n_honest if full else n_honest + 3
    p = p or params(epoch=4, delay=1, max_validators=mv, max_candidates=mv + n_ids + 3, commit_every=10**6,
                    unbond_delay=4 + 1 + 6 + 1)
    X = [addr(f"X{i}") for i in range(n_ids)]
    g = honest(n_honest, honest_stake, bal=10**15) + [(x, 10**15, 0) for x in X]
    H = [a for a, _b, _s in g[:n_honest]]
    c = Chain(p, g, attacker=X)
    left = budget; out = []
    for k in range(epochs):
        cur = adm.latest_set(c.st); tot = sum(cur.values())
        if honest_exit:                                  # first, so the attacker sizes its entry after them
            room, _c, _u = adm.exit_room(c.st, c.h + 1, p)
            for a in H:
                amt = min(c.stake(a), room)
                if amt >= p.min_bond and (c.stake(a) - amt == 0 or c.stake(a) - amt >= p.min_bond):
                    c.unbond(a, amt); room -= amt; tot -= min(amt, cur.get(a, 0))
        if not full:
            x = X[0]
            if k == 0:
                amt = min(left, max(p.min_bond, (tot - 1) // 2)); c.bond(x, amt); left -= amt
            elif left > 0:
                c.bond(x, left); left = 0
        else:
            low = min(cur.values()); room = (tot - 1) // 3
            for x in X:
                if x in cur or c.stake(x) or left < low + 1: continue
                if room < low + 1: break
                c.bond(x, low + 1); left -= low + 1; room -= low + 1
        if honest_topup and k == topup_at:
            for a in H: c.bond(a, honest_topup)
        c.to_boundary(p.delay)
        bonded = sum(c.stake(a) for a in H + X if not adm.is_jailed(c.st, a))
        out.append((c.alpha(c.h + 1), sum(c.stake(x) for x in X) / bonded))
    return out, c


class TestTakeoverSpeed(unittest.TestCase):
    def test_bound_two_thirds_after_three_transitions(self):
        """With an unlimited budget and an honest set that does nothing, the attacker's share is below
        1/3, 5/9, 19/27 after 1, 2, 3 transitions (alpha' < (1 + 2 alpha) / 3), and passes 2/3 at the 3rd."""
        out, c = takeover(4)
        a = [x for x, _s in out]
        bound = 0.0
        for k, x in enumerate(a):
            bound = (1 + 2 * bound) / 3
            self.assertLess(x, bound + 1e-9, (k, a))
        self.assertLess(a[0], 1 / 3); self.assertLess(a[1], 5 / 9)
        self.assertGreater(a[1], 1 / 2); self.assertGreater(a[2], 2 / 3)
        self.assertEqual(c.violations, [])

    def test_full_set_replacement_is_one_third_per_transition(self):
        """In a full set a newcomer replaces the smallest member: the replaced honest weight leaves
        without counting as an exit, so the share grows by up to 1/3 of the set per transition."""
        out, c = takeover(5, strategy="replace")
        a = [x for x, _s in out]
        print("\n  full-set replacement, attacker share per transition:", [round(x, 3) for x in a])
        self.assertLess(a[0], 1 / 3)
        self.assertEqual(c.violations, [])

    def test_honest_exits_speed_it_up(self):
        """Honest validators unbonding at the exit limit at the same time: 2/3 is reached a transition earlier."""
        out, c = takeover(3, honest_exit=True)
        a = [x for x, _s in out]
        self.assertLess(a[0], 1 / 3)
        self.assertGreater(a[1], 0.6)
        self.assertEqual(c.violations, [])


class TestLivenessLimits(unittest.TestCase):
    def test_W5_silent_newcomer_at_the_cap_removes_the_downtime_margin(self):
        """W-5 (within the documented 'a third offline halts' class, recorded for operators): the entry
        cap lets weight that never signed a block enter at just below a third of the new total in one
        step. While it stays silent, ANY honest outage halts the chain, and during the halt nothing can
        jail it (jailing needs blocks). The chain resumes when the honest validator returns, and the
        silent one is jailed a liveness window later; it may unjail and repeat. Cosmos behaves the same;
        Ethereum's inactivity leak would drain the silent weight instead."""
        p = params(epoch=6, max_validators=12, max_candidates=14)
        X = addr("X-silent")
        g = honest(10, 1000) + [(X, 10**9, 0)]
        H = [a for a, _b, _s in g[:10]]
        c = Chain(p, g, attacker=[X])
        c.bond(X, 4999)                                   # (came + w) * 3 < total + w: w < 5000
        c.to_boundary(p.delay)
        c.offline = {X, H[0]}                             # 4999 + 1000 of 14999: 40 %
        produced = sum(c.step() for _ in range(50))
        self.assertEqual(produced, 0)
        self.assertGreaterEqual(c.halted, 50)
        self.assertIn(X, c.set_at(c.h + 1))
        c.offline = {X}                                   # the honest one comes back: 4999 of 14999 silent
        self.assertTrue(c.step())
        while not adm.is_jailed(c.st, X): self.assertTrue(c.step())
        c.run(p.delay + 1)
        self.assertNotIn(X, c.set_at(c.h + 1))
        self.assertEqual(c.violations, [])


# =========================================================================== findings (expected failures)
class TestFindings(unittest.TestCase):
    def test_W1_tombstoned_whole_set_keeps_voting_then_uncapped_takeover(self):
        """W-1. Every member of the set double-signs (shared software defect, or a sole validator's
        failover running two signers). On RC7 end_block refused the removal (it would empty the set), so
        the tombstoned validators kept voting with nothing at stake, and at the next boundary select()
        had no incumbent and admitted ANY candidate with min_bond, uncapped, as the whole set (J1, W1
        and E1 failed). RC8 (owner decision 4): the block that tombstones the last eligible member HALTS
        the chain; no later block is valid, so the tombstoned keys decide nothing more and nobody is
        admitted."""
        p = params(delay=1, corr_window=2, evidence_max_age=3, unbond_delay=6 + 1 + 3 + 1)
        g = honest(2, 10**6) + [(addr("cheap"), 10**9, 0)]
        H = [a for a, _b, _s in g[:2]]; cheap = addr("cheap")
        c = Chain(p, g, attacker=[cheap], strict=False)
        c.run(2)
        for v in H: c.double_sign(v, 2)                             # both, same height
        c.step()                                                    # evidence included: both tombstoned
        self.assertTrue(all(adm.jail_info(c.st, v)[1] for v in H))
        self.assertEqual(adm.halted(c.st), [c.h, adm.HALT_NO_ELIGIBLE])   # RC8: halted at that block
        halt_h = c.h
        c.bond(cheap, p.min_bond)                                   # 100 pebbles vs 2,000,000
        c.to_boundary(p.delay + 1)
        codes = {v[0] for v in c.violations}
        print("\n  W-1 violations:", sorted(codes), "| set now:",
              {a[:14]: w for a, w in c.set_at(c.h + 1).items()}, "| H0 stake:", c.stake(H[0]))
        self.assertEqual(c.h, halt_h, "no block after the halt")
        self.assertNotIn(cheap, adm.latest_set(c.st), "nobody is admitted uncapped")
        self.assertEqual(c.violations, [])

    def test_W1b_two_thirds_double_sign_while_the_rest_unbonds_leaves_an_unstaked_set(self):
        """W-1, second route (found by the state machine): the members that did NOT double-sign unbond
        everything in the same block, which the exit limit allows because it is measured against the
        latest set while the offenders are still in it (transactions run before evidence). On RC7 the
        removal then left a set of validators with no stake, which kept voting after its queue was
        released (W1), and the next boundary had no eligible incumbent (uncapped entry, E1). RC8: the
        removal finds no eligible member left and halts the chain in that block."""
        p = params(delay=1)
        g = [(addr("A"), 10**6, 100), (addr("B"), 10**6, 300), (addr("C"), 10**6, 300)]
        A, B, C = addr("A"), addr("B"), addr("C")
        c = Chain(p, g, strict=False)
        c.run(2)
        c.unbond(A, 100)                                            # 100 of 700: below a third
        c.double_sign(B, c.h); c.double_sign(C, c.h)
        c.step()
        self.assertEqual(adm.halted(c.st), [c.h, adm.HALT_NO_ELIGIBLE])
        self.assertEqual((c.stake(A), c.unb(A)), (0, 100), "A's weight is still backed by its queue")
        c.run(p.unbond_delay + 2 * p.epoch)
        s = c.set_at(c.h + 1)
        print("\n  W-1b: set", {a[:12]: w for a, w in s.items()}, "| A stake", c.stake(A), "queue", c.unb(A),
              "| violations", sorted({v[0] for v in c.violations}))
        self.assertEqual(c.violations, [])

    def test_W2_cap_order_lets_a_minority_of_stake_hold_two_thirds_of_weight(self):
        """W-2. The entry cap is granted in rank order (stake descending). An attacker with ONE large
        identity outranks every honest validator, so its increase takes the whole cap each epoch while
        honest top-ups wait. With 28 % of the eligible bonded stake it holds more than 1/3, then more
        than 2/3, of the voting weight. Intended invariant (WHITEPAPER 'safe while less than one third
        of the bonded stake' ...): a coalition's share of voting weight never exceeds 1/3 (2/3) while its
        share of eligible bonded stake is below 1/3. RC8: increases share the cap pro rata to weight."""
        out, c = takeover(9, n_honest=20, honest_stake=1000, honest_topup=49_000, topup_at=1, budget=410_000)
        print("\n  W-2 attacker share (weight, bonded stake) per transition:",
              [(round(a, 3), round(s, 3)) for a, s in out])
        for a, s in out:
            if s < 1 / 3: self.assertLess(a, 1 / 3, out)

    def test_W4_censoring_proposers_jail_online_honest_validators(self):
        """W-4. The proposer chooses which precommits its commit record carries (any subset above 2/3).
        A coalition proposing more than (1 - min_signed) of the records (stake-weighted proposer: more
        than 50 % of the weight with the main-network min_signed_bps = 5000) leaves out the votes of
        online honest validators, up to just under a third of the weight, until they are jailed for
        'downtime'. Their weight leaves without any limit, so 55 % of the weight becomes more than 2/3
        within one liveness window, with no further stake. Intended invariant J2: a validator whose
        precommits reached every proposer is never jailed. RC8: absences stay open for late_blocks and
        honest proposers add the precommits left out (here with RC7's 50 % minimum, so this checks the
        late precommits alone; the 5 % minimum is checked separately below)."""
        p = params(epoch=60, unbond_delay=60 + 2 + 6, live_window=10, min_signed_bps=5000, commit_every=1,
                   commit_lag=1, max_validators=12, max_candidates=14, late_blocks=4)
        X = addr("X-censor")
        g = [(X, 10**9, 5500)] + honest(9, 500)
        H = [a for a, _b, _s in g[1:]]
        c = Chain(p, g, attacker=[X])
        c.censor = True
        a0 = c.alpha()
        c.run(2 * p.live_window + p.delay + 2)
        jailed = [a for a in H if adm.is_jailed(c.st, a)]
        print(f"\n  W-4: attacker share {a0:.3f} -> {c.alpha():.3f}; online honest validators jailed: {len(jailed)} of {len(H)}")
        self.assertEqual(jailed, [], "online honest validators were jailed")


# =========================================================================== RC8 fixes
class TestRC8Halt(unittest.TestCase):
    """W-1 / S-5 (owner decision 4): when no member of the latest set is eligible any more, the chain
    halts in that block; no later block is valid and nobody is admitted."""

    def test_halt_at_an_epoch_boundary(self):
        p = params(delay=1)
        g = honest(1, 1000) + [(addr("N"), 10**9, 0)]
        c = Chain(p, g); H0, N = g[0][0], addr("N")
        c.run(p.epoch - 1)
        c.bond(N, 100); c.double_sign(H0, c.h)
        c.step()                                                    # the boundary block: evidence + bond
        self.assertEqual(c.h % p.epoch, 0)
        self.assertEqual(adm.halted(c.st), [c.h, adm.HALT_NO_ELIGIBLE])
        self.assertNotIn(N, adm.latest_set(c.st))
        self.assertFalse(c.step())
        self.assertEqual(c.violations, [])

    def test_no_halt_while_one_eligible_member_remains(self):
        p = params(delay=1)
        g = honest(3, 1000); H = [a for a, _b, _s in g]
        c = Chain(p, g)
        c.run(2); c.double_sign(H[1], c.h); c.double_sign(H[2], c.h); c.step()
        self.assertIsNone(adm.halted(c.st))
        self.assertEqual(adm.latest_set(c.st), {H[0]: 1000})
        c.run(3 * p.epoch)
        self.assertEqual(c.set_at(c.h + 1), {H[0]: 1000})
        self.assertEqual(c.violations, [])

    def test_select_is_uncapped_only_at_genesis(self):
        p = params()
        g = honest(2, 1000) + [(addr("N"), 10**9, 500)]
        c = Chain(p, g)
        st = overlay(c.st); cur = {a: w for a, w in adm.latest_set(c.st).items() if a != addr("N")}
        self.assertEqual(len(adm.select(st, {}, p)), 3)            # genesis: the ranked set
        for a in cur: adm._set_jail(st, a, 0, 1)                    # every incumbent tombstoned
        self.assertEqual(adm.select(st, cur, p), {})               # never the newcomer, uncapped
        self.assertEqual(len(adm.select(st, {}, p)), 1)

    def test_execute_block_refuses_after_the_halt(self):
        from .consensus_min import execute_block, Block
        p = params(delay=1)
        g = honest(1, 1000)
        c = Chain(p, g); c.run(2); c.double_sign(g[0][0], c.h); c.step()
        blk = Block(c.h + 1, b"", g[0][0], 0, time=c.t + 5)
        with self.assertRaises(ValueError) as cm:
            execute_block(None, overlay(c.st), blk, {g[0][0]}, None, p)
        self.assertIn(f"chain halted at height {c.h}", str(cm.exception))


class TestRC8ProRata(unittest.TestCase):
    """W-2: incumbents' increases share the entry budget in proportion to their current weight."""

    def test_shares_with_water_filling_and_dust_to_the_smallest(self):
        inc = adm._prorata({"a": 300, "b": 100, "c": 100}, {"a": 10**6, "b": 10, "c": 10**6}, 100)
        self.assertEqual(inc, {"a": 67, "b": 10, "c": 23})        # b: all it wants; a, c: 3:1 of 90
        self.assertEqual(adm._prorata({"a": 5}, {"a": 3}, 100), {"a": 3})
        self.assertEqual(adm._prorata({"a": 5, "b": 5}, {"a": 0, "b": 0}, 100), {})

    def test_properties(self):
        import random
        rnd = random.Random(7)
        for _ in range(3000):
            n = rnd.randint(1, 8)
            w0 = {f"v{i}": rnd.choice([1, 2, 3, 7, 100, 1000, 10**6]) for i in range(n)}
            want = {a: rnd.choice([0, 1, 5, 50, 10**4, 10**9]) for a in w0}
            budget = rnd.choice([0, 1, 3, 10, 999, 10**5, 10**8])
            inc = adm._prorata(dict(w0), dict(want), budget)
            self.assertLessEqual(sum(inc.values()), budget)
            for a, x in inc.items(): self.assertTrue(0 < x <= want[a])
            if sum(inc.values()) < budget:                          # budget left: everyone satisfied
                self.assertEqual({a: x for a, x in want.items() if x}, inc)
            if all(want[a] * sum(w0.values()) > budget * w0[a] for a in w0) and budget:
                # everyone wants more than its share: the (first) largest holder's share does not rise
                big = max(w0, key=lambda a: (w0[a], [-ord(ch) for ch in a]))
                if sum(1 for a in w0 if w0[a] == w0[big]) == 1:
                    W0 = sum(w0.values())
                    self.assertLessEqual((w0[big] + inc.get(big, 0)) * W0, w0[big] * (W0 + sum(inc.values())))

    def test_honest_top_ups_keep_pace(self):
        """The W-2 scenario with the real select: the attacker's weight share stays at its entry share
        (below a third) while the honest validators top up."""
        out, c = takeover(9, n_honest=20, honest_stake=1000, honest_topup=49_000, topup_at=1, budget=410_000)
        a = [x for x, _s in out]
        print("\n  W-2 (RC8 select) attacker share per transition:", [round(x, 4) for x in a])
        self.assertTrue(all(x <= a[0] for x in a), a)
        self.assertEqual(c.violations, [])

    def test_residual_honest_stake_arriving_only_as_newcomers(self):
        """Residual (recorded in the report): an incumbent's increase still takes the budget that no
        other INCUMBENT wants, before newcomers. If honest new stake arrives only as newcomers, an
        attacker incumbent grows at the unopposed rate limit T1 (alpha' < (1 + 2 alpha)/3), not at its
        stake share. The defence is the incumbents' own top-ups (test above)."""
        p = params(epoch=4, delay=1, max_validators=40, max_candidates=80, commit_every=10**6, unbond_delay=4 + 1 + 6 + 1)
        X = addr("X"); NH = [addr(f"NH{i}") for i in range(20)]
        g = honest(10, 1000, bal=10**15) + [(X, 10**15, 0)] + [(a, 10**15, 0) for a in NH]
        c = Chain(p, g, attacker=[X])
        c.bond(X, 4999); c.to_boundary(p.delay)
        c.bond(X, 410_000)
        for a in NH: c.bond(a, 49_000)
        shares = []; bound = c.alpha(c.h + 1)
        for _ in range(5):
            c.to_boundary(p.delay); x = c.alpha(c.h + 1)
            bound = (1 + 2 * bound) / 3; self.assertLess(x, bound + 1e-9)
            shares.append(round(x, 3))
        print("\n  residual: attacker incumbent vs honest newcomers, share per transition:", shares)
        self.assertEqual(c.violations, [])


class TestRC8LatePrecommits(unittest.TestCase):
    """W-4 (owner decision 2): min_signed_bps 500, and later blocks may carry precommits a proposer
    left out of its commit record (block field `late`)."""

    def _censor(self, attacker_stake, **kw):
        d = dict(epoch=60, unbond_delay=60 + 2 + 6, live_window=10, commit_every=1, commit_lag=1,
                 max_validators=12, max_candidates=14)
        d.update(kw)
        p = params(**d)
        X = addr("X-censor")
        g = [(X, 10**9, attacker_stake)] + honest(9, 500)
        c = Chain(p, g, attacker=[X]); c.censor = True
        c.run(3 * p.live_window + p.late_blocks + p.delay + 2)
        return c, [a for a, _b, _s in g[1:] if adm.is_jailed(c.st, a)]

    def test_five_percent_minimum_alone_stops_a_majority_censor(self):
        c, jailed = self._censor(5500, min_signed_bps=500)        # 55 %, no late precommits
        self.assertEqual(jailed, []); self.assertEqual(c.violations, [])

    def test_late_precommits_stop_a_censor_below_two_thirds(self):
        for stake in (5500, 8500):                                  # 55 % and 65 % of the weight
            c, jailed = self._censor(stake, min_signed_bps=9000, late_blocks=4)
            self.assertEqual(jailed, [], stake); self.assertEqual(c.violations, [])

    def test_without_both_the_censor_wins(self):
        """Control: RC7's rule (50 %, no late precommits) still lets the 55 % censor jail."""
        c, jailed = self._censor(5500, min_signed_bps=5000)
        self.assertGreater(len(jailed), 0)

    def test_a_validator_really_offline_is_still_jailed(self):
        p = params(epoch=60, unbond_delay=60 + 2 + 6, live_window=6, min_signed_bps=500, late_blocks=3)
        g = honest(6); H = [a for a, _b, _s in g]
        c = Chain(p, g)
        c.offline.add(H[5])
        while not adm.is_jailed(c.st, H[5]): self.assertTrue(c.step())
        # it missed all 6 records of its window; each miss counted late_blocks after its record
        self.assertGreaterEqual(c.h, p.live_window * p.commit_every + p.late_blocks)
        self.assertEqual([a for a in H[:5] if adm.is_jailed(c.st, a)], [])
        self.assertEqual(c.violations, [])

    def test_network_files_get_late_precommits_and_bounds(self):
        q = adm.network_params({"epoch": 720, "commit_every": 10, "max_validators": 100, "unbond_delay": 2000,
                                "evidence_max_age": 1000}, 5.0)
        self.assertEqual(q.late_blocks, 40)                         # 4 records; (4 + 1) * 100 <= 512
        self.assertEqual(q.min_signed_bps, 500)
        q = adm.network_params({"commit_every": 10, "max_validators": 300, "max_candidates": 301}, 5.0)
        self.assertEqual(q.late_blocks, 9)                          # (0 + 1) * 300 <= 512
        q = adm.network_params({"max_validators": 600, "max_candidates": 601}, 5.0)
        self.assertEqual(q.late_blocks, 0)                          # too many validators: off
        q = adm.network_params({"late_blocks": 7}, 5.0)
        self.assertEqual(q.late_blocks, 7)
        with self.assertRaises(ValueError): adm.network_params({"late_blocks": -1}, 5.0)
        with self.assertRaises(ValueError): params(late_blocks=adm.MAX_LATE_BLOCKS + 1)
        with self.assertRaises(ValueError): params(late_blocks=100, commit_every=1)      # 101 * 6 slots


class TestRC8LateOnRealNode(unittest.TestCase):
    """Late precommits through proto.node.Node.apply_block with real ML-DSA-44 signatures."""
    P = AdmissionParams(epoch=50, delay=2, min_bond=100, max_validators=10, unbond_delay=60, evidence_max_age=8,
                        commit_every=1, commit_lag=1, live_window=4, min_signed_bps=10_000, jail_blocks=12,
                        late_blocks=3).validate()

    def _net(self, d, p=None):
        from .test_rc7_rules import Net, K8, W
        return Net(d, K8[:4], [W] * 4, p or self.P), K8[:4]

    def _late(self, net, k, t, b=None):
        from .test_rc7_rules import _vote
        return strict_vote_(_vote(k, t, 0, PRECOMMIT, b or net.ids[t], net.n.chain_id))

    def _try(self, net, late, apply=False):
        net.t += 5
        b = net.block(); b.late = late
        if not apply:
            try: return net.n.block_error(b)
            finally: net.t -= 5
        from .evidence import block_id
        from .p2p import block_to_dict
        net.ids[b.height] = block_id(b); net.items.append(block_to_dict(b)); net.n.apply_block(b)

    def test_a_left_out_precommit_is_credited_once(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            net, K = self._net(d); gone = K[3]
            net.to(2)
            net.up.remove(gone[0]); net.step(); net.up.append(gone[0])     # its precommit left out
            t = net.n.height() - 1
            self.assertEqual([[e[1], [x[0] for x in e[3]]] for e in adm.late_pending(net.n.state)], [[t, [gone[0]]]])
            ok = [self._late(net, gone, t)]
            self.assertIsNone(self._try(net, ok))
            self.assertIn("does not count absent", self._try(net, [self._late(net, K[0], t)]) or "")
            self.assertIn("bad signature", self._try(net, [dict(ok[0], sig=self._late(net, K[0], t)["sig"])]) or "")
            self.assertIn("another step or block", self._try(net, [self._late(net, gone, t, "ab" * 32)]) or "")
            self.assertIn("no open commit record", self._try(net, [self._late(net, gone, t - 1)]) or "")
            self._try(net, ok, apply=True)
            self.assertEqual(adm.late_pending(net.n.state), [])
            self.assertEqual(adm.liveness(net.n.state)[gone[0]], [3, 0])     # present at all three records
            self.assertIn("no open commit record", self._try(net, ok) or "")   # never twice
            net.to(net.n.height() + 2 * self.P.late_blocks)
            self.assertFalse(adm.is_jailed(net.n.state, gone[0]))
            m, roots = net.replay(d)                                         # the field survives the wire
            self.assertEqual(roots[-1], net.n.state.root())

    def test_an_absence_left_open_counts_as_a_miss_after_late_blocks(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            net, K = self._net(d); gone = K[3]
            net.to(2)
            net.up.remove(gone[0]); net.step(); net.up.append(gone[0])
            rec = net.n.height(); t = rec - 1
            for _ in range(self.P.late_blocks - 1): net.step()
            self.assertFalse(adm.is_jailed(net.n.state, gone[0]))
            net.step()                                                      # rec + late_blocks: settled
            self.assertEqual(net.n.height(), rec + self.P.late_blocks)
            self.assertTrue(adm.is_jailed(net.n.state, gone[0]))            # min_signed 100 %: one miss jails
            self.assertIn("no open commit record", self._try(net, [self._late(net, gone, t)]) or "")

    def test_unsorted_or_too_many_or_off(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            net, K = self._net(d)
            net.to(2)
            net.up = [K[0][0], K[1][0], K[2][0]]; net.step()
            net.up = [K[0][0], K[1][0], K[3][0]]; net.step()                # two open records
            net.up = [k[0] for k in K]
            t2 = net.n.height() - 1; t1 = t2 - 1
            a, b = self._late(net, K[3], t1), self._late(net, K[2], t2)
            self.assertIsNone(self._try(net, [a, b]))
            self.assertIn("not strictly sorted", self._try(net, [b, a]) or "")
            self.assertIn("not strictly sorted", self._try(net, [a, a]) or "")
        with tempfile.TemporaryDirectory() as d:
            import dataclasses
            net, K = self._net(d, dataclasses.replace(self.P, late_blocks=0).validate())
            net.to(2)
            net.up.remove(K[3][0]); net.step(); net.up.append(K[3][0])
            self.assertEqual(adm.late_pending(net.n.state), [])
            self.assertIn("no open commit record", self._try(net, [self._late(net, K[3], net.n.height() - 1)]) or "")


class TestRC8LateInEngine(unittest.TestCase):
    """bft_net: what an honest proposer adds, and that a halted chain makes a validator silent."""

    def test_late_votes_from_held_precommits(self):
        import tempfile
        from .bft_net import ConsensusValidator
        from .test_rc7_rules import _vote
        P = TestRC8LateOnRealNode.P
        with tempfile.TemporaryDirectory() as d:
            net, K = TestRC8LateOnRealNode()._net(d); gone = K[3]
            net.to(2)
            net.up.remove(gone[0]); net.step(); net.up.append(gone[0])
            t = net.n.height() - 1
            pc = _vote(gone, t, 1, PRECOMMIT, net.ids[t], net.n.chain_id)
            held = {(gone[0], 1, PRECOMMIT): pc,
                    (gone[0], 0, "prevote"): _vote(gone, t, 0, "prevote", net.ids[t], net.n.chain_id),
                    (gone[0], 2, PRECOMMIT): _vote(gone, t, 2, PRECOMMIT, "cd" * 32, net.n.chain_id),
                    (K[0][0], 0, PRECOMMIT): _vote(K[0], t, 0, PRECOMMIT, net.ids[t], net.n.chain_id)}
            fake = SimpleNamespace(node=net.n, _votes={t: held})
            late = ConsensusValidator._late_votes(fake, net.n.height() + 1)
            self.assertEqual(late, [strict_vote_(pc)])               # only the absent one's, for the block
            self.assertIsNone(TestRC8LateOnRealNode()._try(net, late))
            fake.node = SimpleNamespace(admission=dataclass_replace(P, late_blocks=0), state=net.n.state)
            self.assertEqual(ConsensusValidator._late_votes(fake, net.n.height() + 1), [])

    def test_halted_chain_signs_nothing(self):
        import asyncio
        from .bft_net import ConsensusValidator
        from .bft import Vote
        p = params(delay=1); g = honest(1, 1000)
        c = Chain(p, g); c.run(2); c.double_sign(g[0][0], c.h); c.step()
        sent = []
        fake = SimpleNamespace(halted=None, _shut=False, me=g[0][0], stakes={g[0][0]: 1000},
                               node=SimpleNamespace(admission=p, state=c.st), _vote_msg=lambda *a: sent.append(a))
        fake._chain_halted = lambda: ConsensusValidator._chain_halted(fake)
        fake._can_sign = lambda h: True
        asyncio.run(ConsensusValidator._emit_vote(fake, Vote(c.h + 1, 0, PRECOMMIT, None, g[0][0])))
        self.assertEqual(sent, [])
        self.assertEqual(ConsensusValidator._chain_halted(fake), [c.h, adm.HALT_NO_ELIGIBLE])


class TestRC8LiveCensor(unittest.TestCase):
    """A real 5-validator network (ports 9320-9329). Three validators propose commit records without
    one honest validator's precommit (keeping a quorum) and never add late precommits; the other two
    are honest. min_signed_bps 10,000: a single miss would jail. With late precommits the victim is
    never jailed; without them (control) it is."""

    def _run(self, port, late_blocks, dur=18.0):
        import asyncio, os, tempfile
        from .bft_net import ConsensusValidator
        from .monetary import ScheduleGPolicy, PEB
        from .node import Node
        from .test_rc7_rules import K8, reg, W
        keys = K8[:5]; victim = keys[4][0]
        P = AdmissionParams(epoch=1000, delay=2, min_bond=100, max_validators=10, unbond_delay=1000 + 2 + 30,
                            evidence_max_age=30, commit_every=2, commit_lag=2, live_window=10,
                            min_signed_bps=10_000, jail_blocks=1000, late_blocks=late_blocks).validate()

        class Censor(ConsensusValidator):
            def _commit_record(self, height):
                rec = super()._commit_record(height)
                if not rec: return rec
                vs = self.node.validator_set_at(adm.commit_target(height, self.node.admission))
                keep = [m for m in rec if m["v"] != victim]
                return keep if sum(vs[m["v"]] for m in keep) * 3 > sum(vs.values()) * 2 else rec
            def _late_votes(self, height): return []

        gen = [(k[0], 1000 * PEB, W) for k in keys]
        async def go(d):
            cvs = []
            for i, k in enumerate(keys):
                n = Node(os.path.join(d, f"{i}"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
                n.genesis(gen, admission=P)
                cls = Censor if i < 3 else ConsensusValidator
                cvs.append(cls(n, *k, n.validator_set_at(1), "127.0.0.1", port + i,
                               [("127.0.0.1", port + j) for j in range(i)], reg, block_interval=0.1))
            await asyncio.gather(*(cv.serve(dur) for cv in cvs))
            return cvs
        with tempfile.TemporaryDirectory() as d:
            cvs = asyncio.run(go(d))
            st = cvs[0].node.state
            hs = [cv.node.height() for cv in cvs]
            info = (hs, adm.jail_info(st, victim), adm.liveness(st).get(victim),
                    sum(cv.stats.get("late_included", 0) for cv in cvs))
            print(f"\n  live censor, late_blocks={late_blocks}: heights {hs}, victim jail {info[1]}, "
                  f"liveness {info[2]}, late precommits included {info[3]}")
            return cvs, victim, info

    def test_late_precommits_keep_an_online_validator_in(self):
        cvs, victim, (hs, jail, _live, late_n) = self._run(9320, late_blocks=8)
        self.assertGreater(min(hs), 40)
        self.assertEqual(jail, (0, 0), "online validator jailed despite late precommits")
        self.assertGreater(late_n, 0)

    def test_control_without_late_precommits_the_censor_jails(self):
        cvs, victim, (hs, jail, _live, late_n) = self._run(9325, late_blocks=0)
        self.assertGreater(min(hs), 40)
        self.assertGreater(jail[0], 0)
        self.assertEqual(late_n, 0)


def dataclass_replace(p, **kw):
    import dataclasses
    return dataclasses.replace(p, **kw).validate()


def strict_vote_(m):
    from .evidence import strict_vote
    return strict_vote(m)


# =========================================================================== proposed fix model (W-2)
def select_prorata(state, current, p):
    """MODEL OF A PROPOSED FIX for W-2, for simulation only (not protocol code; RC7 is frozen).
    Like admission.select, except that incumbents' increases share the entry budget PRO RATA TO THEIR
    CURRENT WEIGHT (water-filling: what one does not want goes to the others), before newcomers.
    A coalition's increases then never raise its share of the voting weight while others want more."""
    stake, ranked = {}, []
    for a in adm.candidates(state):
        if adm.is_jailed(state, a): continue
        s = state._get_acct(a)["stake"]
        if s >= p.min_bond: ranked.append((-s, a)); stake[a] = s
    ranked.sort(); ranked = [a for _ns, a in ranked]
    stay = [a for a in ranked if a in current][:p.max_validators]
    if not stay: return {a: stake[a] for a in ranked[:p.max_validators]}
    out = {a: min(stake[a], current[a]) for a in stay}
    base = sum(out.values()); w0 = dict(out)
    budget = (base - 1) // 2                           # largest B with B * 3 < base + B
    want = {a: stake[a] - out[a] for a in out if stake[a] > out[a]}
    inc = {}
    while want:                                        # water-filling: who wants less than its share
        tw = sum(w0[a] for a in want)                  # gets all it wants; the rest is shared again
        small = [a for a in want if want[a] * tw <= budget * w0[a]]
        if not small: break
        for a in small:
            out[a] += want[a]; inc[a] = want[a]; budget -= want[a]; del want[a]
    if want:                                           # the rest: floor of each pro-rata share
        tw = sum(w0[a] for a in want)                  # (dust stays unused: no rank bias)
        for a in sorted(want):
            x = budget * w0[a] // tw
            out[a] += x; inc[a] = x
    came = sum(inc.values()); total = sum(out.values())
    rank = lambda x: (-stake[x], x); blocked = False
    for a in ranked:                                   # newcomers, as admission.select does
        if a in out or a in current or blocked: continue
        w = stake[a]
        if len(out) < p.max_validators:
            if (came + w) * 3 < total + w:
                out[a] = w; inc[a] = w; came += w; total += w
            continue
        low = max(out, key=rank)
        if rank(a) > rank(low): blocked = True; continue
        came_after = came - inc.get(low, 0) + w
        if came_after * 3 < total - out[low] + w:
            total += w - out[low]; came = came_after
            del out[low]; inc.pop(low, None); out[a] = w; inc[a] = w
    return out


class TestProposedFixModel(unittest.TestCase):
    def test_prorata_keeps_a_minority_below_a_third(self):
        with mock.patch.object(adm, "select", select_prorata):
            out, c = takeover(9, n_honest=20, honest_stake=1000, honest_topup=49_000, topup_at=1, budget=410_000)
        print("\n  W-2 under the pro-rata model (weight, bonded stake):", [(round(a, 3), round(s, 3)) for a, s in out])
        for a, s in out:
            # no growth beyond its entry share, up to rounding dust (at most one pebble per incumbent per epoch)
            if s < 1 / 3: self.assertLess(a, out[0][0] + 0.001, out)
        self.assertEqual(c.violations, [])

    def test_prorata_still_rate_limits_an_unopposed_attacker(self):
        with mock.patch.object(adm, "select", select_prorata):
            out, c = takeover(4)
        a = [x for x, _s in out]
        self.assertLess(a[0], 1 / 3); self.assertLess(a[1], 5 / 9); self.assertLess(a[2], 19 / 27)
        self.assertEqual(c.violations, [])


class TestFindingsOnRealNode(unittest.TestCase):
    """W-1 again, through proto.node.Node.apply_block with real ML-DSA-44 signatures (the harness of
    proto.test_rc7_rules): not an artefact of the simulation above.

    RC8 changed what these check. On RC7 they showed the sole validator staying in the set after its
    tombstone, and a 100-pebble bond taking the whole set at the next boundary. With the halt (owner
    decision 4) the validator-set map is not rewritten; instead no block after the halting block is
    valid, so the tombstoned key decides nothing more and nobody is admitted. The original assertions
    are kept where they still apply (the entry cap); J1's is replaced by "no block after the halt"."""

    def _net(self, d):
        from .test_rc7_rules import Net, K8, OUT, PC, W
        net = Net(d, K8[:1], [W], PC, extra=OUT[:1])                     # a sole validator
        return net, K8[0], OUT[0], PC

    def test_W1_sole_validator_tombstoned_stays_and_cannot_be_punished_again(self):
        import tempfile
        from .test_rc7_rules import _ev
        with tempfile.TemporaryDirectory() as d:
            net, v, _out, p = self._net(d)
            net.to(3); net.step(ev=[_ev(v, 3, net.n.chain_id)])
            tomb_h = net.n.height()
            self.assertTrue(adm.jail_info(net.n.state, v[0])[1])
            self.assertEqual(adm.halted(net.n.state), [tomb_h, adm.HALT_NO_ELIGIBLE])
            err = net.error()
            print("\n  W-1 (node, RC8): next block refused:", err)
            self.assertIn(f"chain halted at height {tomb_h}", err or "")
            with self.assertRaises(ValueError): net.step()
            self.assertEqual(net.n.height(), tomb_h)
            # intended (J1): the tombstoned validator decides no height after its tombstone + delay;
            # here no later height can be decided at all, by anyone
            self.assertFalse(any(net.n.block_error(net.block()) is None for _ in range(3)))
            # the halt is part of the state: a restarted node still refuses
            path = net.n.path; params = net.n.admission; net.n.close()
            from .node import Node
            from .test_rc7_rules import reg
            from .monetary import ScheduleGPolicy
            m = Node(path, {}, reg, policy=ScheduleGPolicy(net.sup)); net.n = m; m.clock = lambda: net.t
            self.assertEqual(adm.halted(m.state), [tomb_h, adm.HALT_NO_ELIGIBLE])
            self.assertIn("chain halted", net.error() or "")
            from . import cairn_node as CN
            self.assertEqual(CN._chain_halted(m), {"height": tomb_h, "reason": adm.HALT_NO_ELIGIBLE})

    def test_W1_any_min_bond_candidate_takes_the_whole_set_uncapped(self):
        import tempfile
        from .test_rc7_rules import _ev
        with tempfile.TemporaryDirectory() as d:
            net, v, out, p = self._net(d)
            net.to(3); net.step(ev=[_ev(v, 3, net.n.chain_id)])
            halt_h = net.n.height()
            bond = net.tx(out, "bond", p.min_bond, 1)                    # 100 pebbles
            self.assertIn("chain halted", net.error([bond]) or "")
            with self.assertRaises(ValueError): net.step([bond])
            net.up.append(out[0])                                         # its node runs
            for _ in range(2 * p.epoch):                                 # nothing can reach a boundary
                self.assertIsNotNone(net.error())
            self.assertEqual(net.n.height(), halt_h)
            s = net.n.validator_set_at(net.n.height() + 1)
            print("\n  W-1 (node, RC8): set after the halt", {a[:14]: w for a, w in s.items()})
            # intended (E1): weight entering in one transition stays below a third of the new total
            entering = sum(w for a, w in s.items() if a != v[0])
            self.assertLess(entering * 3, sum(s.values()))
            self.assertNotIn(out[0], adm.latest_set(net.n.state))


# =========================================================================== state machine
try:
    from hypothesis import settings, strategies as st, HealthCheck
    from hypothesis.stateful import RuleBasedStateMachine, rule, initialize, invariant, precondition
    from hypothesis import assume
    HAVE_HYPOTHESIS = True
except ImportError:                                                   # pragma: no cover
    HAVE_HYPOTHESIS = False

KNOWN = set()          # RC7 excused {"JAILED_IN_SET", "ENTRY_CAP_NO_INCUMBENT", "WEIGHT_NOT_BACKED"} under W-1

if HAVE_HYPOTHESIS:
    NA = 7
    from collections import Counter
    STATS = Counter()

    class VsetMachine(RuleBasedStateMachine):
        avoid_w1 = False
        @initialize(data=st.data())
        def genesis(self, data):
            epoch = data.draw(st.integers(2, 6), "epoch")
            delay = data.draw(st.integers(1, epoch - 1), "delay")
            ema = data.draw(st.integers(1, 5), "evidence_max_age")
            mv = data.draw(st.integers(2, 5), "max_validators")
            times = data.draw(st.booleans(), "times")
            ce = data.draw(st.integers(1, 2), "commit_every")
            self.p = AdmissionParams(
                epoch=epoch, delay=delay, min_bond=100, max_validators=mv,
                max_candidates=mv + data.draw(st.integers(1, 3), "extra_cands"),
                unbond_delay=epoch + delay + ema + data.draw(st.integers(0, 3), "extra_unbond"),
                evidence_max_age=ema, commit_every=ce, commit_lag=data.draw(st.integers(1, 2), "lag"),
                live_window=data.draw(st.integers(2, 6), "live_window"),
                min_signed_bps=data.draw(st.sampled_from([3000, 5000, 9000]), "min_signed"),
                jail_blocks=data.draw(st.integers(1, 5), "jail_blocks"),
                double_sign_bps=data.draw(st.sampled_from([0, 500, 10_000]), "ds_bps"),
                downtime_bps=data.draw(st.sampled_from([0, 0, 1000]), "dt_bps"),
                corr_mult=data.draw(st.sampled_from([0, 3, 3]), "corr_mult"),
                corr_window=data.draw(st.integers(0, 6), "corr_window"),
                unbond_time=(60 * (epoch + delay + ema) + 61) if times else 0,
                evidence_max_age_time=60 * ema if times else 0,
                jail_time=30 if times else 0,
                late_blocks=data.draw(st.sampled_from([0, 0, 1, 2, 4]), "late_blocks")).validate()
            stakes = data.draw(st.lists(st.sampled_from([0, 100, 150, 300, 1000, 1000]), min_size=NA, max_size=NA), "stakes")
            if sum(1 for s in stakes if s >= 100) < 2: stakes[0] = stakes[1] = 1000
            self.A = [addr(f"m{i}") for i in range(NA)]
            self.c = Chain(self.p, [(a, 10**7, s) for a, s in zip(self.A, stakes)],
                           attacker=self.A[-2:], dt=data.draw(st.sampled_from([1, 5, 20]), "dt"), strict=False)
            self.c.censor = data.draw(st.booleans(), "censor")

        @rule(i=st.integers(0, NA - 1), amt=st.sampled_from([1, 100, 150, 400, 1000, 5000, 50_000]))
        def bond(self, i, amt): self.c.bond(self.A[i], amt)

        @rule(i=st.integers(0, NA - 1), how=st.sampled_from(["all", "min", "room", "third"]))
        def unbond(self, i, how):
            a = self.A[i]; s = self.c.stake(a)
            room, _cur, _u = adm.exit_room(self.c.st, self.c.h + 1, self.p)
            amt = {"all": s, "min": 100, "room": min(s, room), "third": s // 3}[how]
            if amt > 0: self.c.unbond(a, amt)

        @rule(i=st.integers(0, NA - 1))
        def unjail(self, i): self.c.unjail(self.A[i])

        @rule(i=st.integers(0, NA - 1), k=st.integers(0, 3))
        def setkey(self, i, k):
            a = self.A[i]
            key = a if k == 3 else (self.A[(i + 1) % NA] if k == 2 else addr(f"{a}-key{k}"))
            self.c.setkey(a, key)

        @rule(i=st.integers(0, NA - 1))
        def offline(self, i):
            if len(self.c.offline) < 2: self.c.offline.add(self.A[i])

        @rule()
        def online(self): self.c.offline.clear()

        @rule(data=st.data())
        def double_sign(self, data):
            if self.c.h < 2: return
            back = data.draw(st.integers(1, min(self.c.h - 1, self.p.evidence_max_age)), "back")
            at = self.c.h + 1 - back
            vs = sorted(adm.set_at(self.c.st, at))
            group = data.draw(st.lists(st.sampled_from(vs), min_size=1, max_size=len(vs), unique=True), "who")
            if self.avoid_w1:                                  # keep one member of the latest set untouched
                lat = adm.latest_set(self.c.st)
                pend = {e["a"]["v"] for e in self.c.ev}
                free = sorted(v for v in lat if not adm.jail_info(self.c.st, v)[1] and v not in pend)
                if not free: return
                group = [v for v in group if v != free[0]]           # free[0] never double-signs here
                if not group: return
            for v in group: self.c.double_sign(v, at)

        @rule(n=st.integers(1, 3), dt=st.sampled_from([5, 60]))
        def epochs(self, n, dt): self.blocks(n * self.p.epoch, dt)

        @rule(n=st.integers(1, 8), dt=st.sampled_from([0, 1, 5, 60]))
        def blocks(self, n, dt):
            for _ in range(n):
                if not self.c.step(dt): self.c.offline.clear()      # a halted chain: operators come back
                if self.avoid_w1 and self.c.w1_seen:
                    STATS["discarded_w1_precondition"] += 1
                    assume(False)                                   # W-1 has its own tests; drop this run

        def teardown(self):
            if not hasattr(self, "c"): return
            c = self.c; S = STATS
            S["runs"] += 1; S["blocks"] += c.h; S["halted_blocks"] += c.halted; S["w1_precondition"] += c.w1_seen
            S["epochs"] += c.h // self.p.epoch; S["time_rules"] += bool(self.p.unbond_time)
            for t in c.transitions: S["transition_" + t[1]] += 1
            for _h, kind, _a, _x, err in c.tx_log: S[f"{kind}_{'ok' if err is None else 'refused'}"] += 1
            S["unbond_refused_exit_limit"] += sum(1 for x in c.tx_log if x[4] and "exit limit" in x[4])
            S["unbond_refused_held"] += sum(1 for x in c.tx_log if x[4] and "held" in x[4])
            S["tombstoned"] += sum(adm.jail_info(c.st, a)[1] for a in c.accts)
            S["burned_pebbles"] += adm.burned(c.st)
            S["full_set_boundaries"] += sum(1 for t in c.transitions if len(t[3]) == self.p.max_validators)
            S["chain_halted"] += adm.halted(c.st) is not None
            S["late_on"] += bool(self.p.late_blocks)

        @invariant()
        def no_unexpected_violation(self):
            if not hasattr(self, "c"): return
            bad = [v for v in self.c.violations if not (self.c.w1_seen and v[0] in KNOWN)]
            assert not bad, bad[:3]

    class VsetMachineNoW1(VsetMachine):
        """The same machine with W-1 kept out: one member of the latest set never double-signs, and a run
        that still reaches the W-1 precondition (no member of the latest set eligible: e.g. the kept
        member unbonded everything in the window where the others were tombstoned) is discarded. No
        violation is excused: every invariant must hold in every remaining run."""
        avoid_w1 = True

        @invariant()
        def no_violation_at_all(self):
            if hasattr(self, "c"): assert not self.c.violations, (self.c.w1_seen, self.c.violations[:3])

    VsetTest = VsetMachine.TestCase
    VsetTest.settings = settings(max_examples=120 * _SCALE, stateful_step_count=80, deadline=None,
                                 suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
    VsetNoW1Test = VsetMachineNoW1.TestCase
    VsetNoW1Test.settings = VsetTest.settings


# =========================================================================== bounded exhaustive explorer
def explore(depth=6, verbose=True):
    """Every sequence of `depth` blocks over a small model, each block carrying ONE action from:
    nothing, a newcomer bond (2 sizes), a top-up, an unbond of a third / everything, an unjail, a key
    rotation, one validator offline / all online, a double-sign of one member / of all members.
    3 genesis validators (stakes 300, 200, 100) + 1 newcomer; epoch 2, delay 1, corr_window 1,
    evidence_max_age 2. States are deduplicated by (state root, height, offline set, registered-key
    model, pending evidence). Returns (sequences explored, distinct states, violations by code)."""
    import copy
    p = AdmissionParams(epoch=2, delay=1, min_bond=100, max_validators=3, max_candidates=5, unbond_delay=2 + 1 + 2 + 1,
                        evidence_max_age=2, commit_every=1, commit_lag=1, live_window=2, min_signed_bps=5000,
                        jail_blocks=1, double_sign_bps=500, corr_mult=3, corr_window=1).validate()
    V = [addr("e0"), addr("e1"), addr("e2")]; N = addr("eN")
    root = Chain(p, [(V[0], 10**6, 300), (V[1], 10**6, 200), (V[2], 10**6, 100), (N, 10**6, 0)],
                 attacker=[N], strict=False)
    acts = [None, ("bond", N, 100), ("bond", N, 250), ("bond", V[2], 400), ("unbond3", V[0]), ("unbondall", V[1]),
            ("unjail", V[2]), ("setkey", V[1]), ("offline", V[2]), ("online",), ("ds1", V[0]), ("dsall",)]
    seen = set(); frontier = [root]; codes = {}; sequences = 0
    for d in range(depth):
        nxt = []
        for ch in frontier:
            for act in acts:
                c = copy.deepcopy(ch)
                if act is None: pass
                elif act[0] == "bond": c.bond(act[1], act[2])
                elif act[0] == "unbond3": c.unbond(act[1], max(100, c.stake(act[1]) // 3))
                elif act[0] == "unbondall": c.unbond(act[1], c.stake(act[1]) or 1)
                elif act[0] == "unjail": c.unjail(act[1])
                elif act[0] == "setkey": c.setkey(act[1], addr(f"k{c.h}"))
                elif act[0] == "offline": c.offline = {act[1]}
                elif act[0] == "online": c.offline = set()
                elif act[0] == "ds1": c.double_sign(act[1], max(1, c.h))
                elif act[0] == "dsall":
                    for v in adm.set_at(c.st, max(1, c.h)): c.double_sign(v, max(1, c.h))
                if c.h == 0 and act and act[0] in ("ds1", "dsall"): continue
                c.step(); sequences += 1
                for code, _h, _d in c.violations:
                    code += " (W-1 precondition)" if c.w1_seen else " (OTHER)"
                    codes[code] = codes.get(code, 0) + 1
                c.violations = []
                key = (c.st.root(), c.h, frozenset(c.offline), tuple(sorted(c.reg.items())),
                       tuple(sorted(e["a"]["v"] + str(e["a"]["h"]) for e in c.ev)), c.halted > 0)
                if key in seen: continue
                seen.add(key)
                if d < depth - 1: nxt.append(c)          # the last level is not kept (memory)
        frontier = nxt
        if verbose: print(f"  depth {d + 1}: {len(seen)} distinct states so far, {sequences} block executions, violations {codes}")
    return sequences, len(seen), codes


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "explore":
        dep = int(sys.argv[2]) if len(sys.argv) > 2 else 5
        n, s, codes = explore(dep)
        print(f"explored depth {dep}: {n} block executions, {s} distinct states, violations: {codes}")
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] in ("machine", "machine-now1"):
        case = VsetTest if sys.argv[1] == "machine" else VsetNoW1Test
        import time
        t0 = time.perf_counter()
        r = unittest.TextTestRunner(verbosity=1).run(unittest.TestLoader().loadTestsFromTestCase(case))
        print(f"VsetMachine: {VsetTest.settings.max_examples} runs x <= {VsetTest.settings.stateful_step_count} "
              f"rules, {time.perf_counter() - t0:.0f} s")
        for k in sorted(STATS): print(f"  {k}: {STATS[k]}")
        sys.exit(0 if r.wasSuccessful() else 1)
    unittest.main(verbosity=2)
