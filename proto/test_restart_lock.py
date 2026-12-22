"""
proto.test_restart_lock — RC8 fixes for the RC7 upgrade review (audit/review/rc7/WS5_UPGRADES.md):
restart safety of the consensus engine, rule activation and the node database format.
Run: python -m unittest proto.test_restart_lock

- TestEngineValidValue (U-2): the valid value is taken on a prevote quorum in the precommit step too.
- TestLockJournal (U-2): the proof behind a lock (the block and its > 2/3 signed prevotes) is durable
  before the precommit leaves; it is checked when read back; the file keeps one height.
- TestRestartWhileLocked (U-2): four real ConsensusValidators with real nodes, blocks and signatures,
  connected in memory. Two of them (half the stake, > 1/3) lock on a block that is not finalized;
  then validators restart. RC8 finalizes that block after the restart; without the lock journal
  (RC7's durable state) the height never finalizes.
- TestProposalJournal (U-11): a restarted proposer never signs a second, different proposal for a
  (height, round): proposals are in the vote log and a restart resumes after the highest round signed.
- TestRuleSwitch (U-3): a lock on a block that the restarted software refuses. Held by less than 1/3:
  the others finish the height. Held by more than 1/3: the height halts, which is why a rule change
  takes effect only above the stalled height (proto.rules), and then the height finishes. A node
  restarted locked on a block it refuses warns (TestLockJournal).
- TestRefusedSync (U-4): a certified block refused while syncing is logged and kept for status.
- TestRules (U-1, U-7): rule_active / begin_block, the database format, from_snapshot's legacy check.
- TestOperatorMessages (U-4): the node never tells an operator to delete chain.db.votes.
"""
import asyncio, contextlib, gc, io, json, os, tempfile, unittest, warnings
from unittest import mock
from . import bft_net, codec, rules
from . import admission as adm
from .bft import Engine, Vote, Proposal, PROPOSE, PREVOTE, PRECOMMIT, NIL
from .bft_net import ConsensusValidator, DoubleSignGuard, LockJournal
from .durable import VoteLogWriter
from .evidence import block_id, strict_vote
from .monetary import ScheduleGPolicy
from .node import Node
from .test_slashing import reg, K, W, SUP, _node, _vote, Chain
from .test_upgrade_review import Sim


def _raw(m): return json.dumps(m, separators=(",", ":")).encode()


class Gate:
    """An fsync that waits until released (as in test_durable)."""
    def __init__(self):
        import threading
        self.go = threading.Event(); self.calls = 0; self.fail = None
    def __call__(self, fd):
        self.calls += 1; self.go.wait(10)
        if self.fail: raise self.fail
        os.fsync(fd)


class TestEngineValidValue(unittest.TestCase):
    def test_valid_value_set_in_precommit_step(self):
        S = {k[0]: 1 for k in K}; me = K[0][0]
        e = Engine(me, 1, S); e.start_round(0)
        e.on_timeout(PROPOSE); e.on_timeout(PREVOTE)          # prevote nil, precommit nil: no lock
        self.assertEqual(e.step, PRECOMMIT)
        for k in K[1:]: e.on_vote(Vote(1, 0, PREVOTE, "B", k[0]))   # the quorum arrives late
        self.assertEqual((e.locked_value, e.locked_round), (NIL, -1), "too late to lock")
        self.assertEqual((e.valid_value, e.valid_round), ("B", 0), "but B is the valid value (Tendermint)")
        self.assertIsNotNone(e.build_qc(0, "B"))

    def test_propose_falls_back_when_block_missing(self):
        S = {k[0]: 1 for k in K}
        prop = Engine(K[0][0], 1, S).proposer(1)
        e = Engine(prop, 1, S); e.valid_value, e.valid_round = "B", 0
        e.prevotes[0] = {k[0]: "B" for k in K}
        e.round = 1; e.step = PROPOSE
        e.propose("F", have=lambda b: False)
        self.assertEqual((e.proposals[1].block_hash, e.proposals[1].valid_round), ("F", -1))
        e2 = Engine(prop, 1, S); e2.valid_value, e2.valid_round = "B", 0
        e2.prevotes[0] = {k[0]: "B" for k in K}; e2.round = 1; e2.step = PROPOSE
        e2.propose("F", have=lambda b: True)
        self.assertEqual((e2.proposals[1].block_hash, e2.proposals[1].valid_round), ("B", 0))


def _cv(n, k, **kw):
    cv = ConsensusValidator(n, *k, n.validator_set_at(n.height() + 1), "127.0.0.1", 0, [], reg, **kw)
    return cv


def _block(n):
    return Chain(n).block()


class TestLockJournal(unittest.TestCase):
    def _locked(self, d, writer_gate=None):
        """A validator that has seen > 2/3 prevote a real block B at (1, 0) and is about to precommit it."""
        n = _node(d); k = K[1]
        cv = _cv(n, k); q = asyncio.Queue(); cv.peers["p"] = (None, q)
        cv._propose_if_proposer = lambda: None; cv._start_height()
        b = _block(n); bid = block_id(b); cv.blocks[bid] = b
        for w in K:
            cv.signed_pv[(0, w[0], bid)] = strict_vote(_vote(w, 1, 0, PREVOTE, bid, n.chain_id))
            cv.engine.prevotes.setdefault(0, {})[w[0]] = bid
        return n, cv, q, b, bid

    def test_proof_is_durable_before_the_precommit_leaves(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n, cv, q, b, bid = self._locked(d)
                g = Gate(); cv.lockj.writer = VoteLogWriter(cv.lockj.path, fsync=g)
                cv._votelog = VoteLogWriter(cv.guard.path)
                t = asyncio.create_task(cv._emit_vote(Vote(1, 0, PRECOMMIT, bid, cv.me)))
                await asyncio.sleep(0.3)
                self.assertEqual(q.qsize(), 0, "no precommit before its proof is durable")
                self.assertEqual(g.calls, 1)
                g.go.set(); await t
                m = q.get_nowait(); self.assertEqual((m["s"], m["b"]), (PRECOMMIT, bid))
                recs = cv.lockj.load(1)
                self.assertEqual(len(recs), 1); rec = recs[0]
                self.assertEqual((rec["r"], rec["b"]), (0, bid))
                self.assertEqual(len(rec["pv"]), 4)
                self.assertIsNotNone(rec["blk"], "the block itself is kept")
                cv.lockj.writer.close(); cv._votelog.close()
        asyncio.run(go())

    def test_journal_failure_never_signs(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n, cv, q, b, bid = self._locked(d)
                def boom(rec): raise OSError(28, "No space left on device")
                cv.lockj.write_sync = boom
                await cv._emit_vote(Vote(1, 0, PRECOMMIT, bid, cv.me))
                self.assertEqual(q.qsize(), 0)
                self.assertEqual(cv.halted, "lock_journal_write_failed")
                self.assertNotIn((1, 0, PRECOMMIT), DoubleSignGuard(cv.guard.path).signed)
        asyncio.run(go())

    def test_restore_checks_the_proof(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n, cv, q, b, bid = self._locked(d)
                await cv._emit_vote(Vote(1, 0, PRECOMMIT, bid, cv.me))
                cv2 = _cv(n, K[1]); cv2._propose_if_proposer = lambda: None; cv2._start_height()
                e = cv2.engine
                self.assertEqual((e.locked_value, e.locked_round), (bid, 0))
                self.assertEqual((e.valid_value, e.valid_round), (bid, 0))
                self.assertIn(bid, cv2.blocks)
                self.assertEqual(e.round, 1, "resumes after the round it signed in")
                self.assertEqual(len([k for k in cv2.signed_pv if k[2] == bid]), 4)
                # an edited journal: two signatures broken -> no longer > 2/3 -> not restored
                rec = cv.lockj.load(1)[0]
                for m in rec["pv"][:2]: m["sig"] = m["sig"][:-4] + ("0000" if m["sig"][-4:] != "0000" else "1111")
                with open(cv.lockj.path, "w") as f: f.write(LockJournal.line(rec))
                cv3 = _cv(n, K[1]); cv3._propose_if_proposer = lambda: None; cv3._start_height()
                self.assertEqual(cv3.engine.valid_value, NIL)
                self.assertEqual(cv3.engine.locked_value, bid, "the lock itself comes from the vote log")
                self.assertEqual(cv3.stats.get("lock_journal_bad"), 1)
                # a torn last line is ignored
                torn = LockJournal.line(cv.lockj.load(1)[0])[:50]
                with open(cv.lockj.path, "w") as f: f.write(torn)
                cv4 = _cv(n, K[1]); cv4._propose_if_proposer = lambda: None; cv4._start_height()
                self.assertEqual(cv4.engine.valid_value, NIL)
        asyncio.run(go())

    def test_locked_on_a_refused_block_warns(self):              # U-3
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n, cv, q, b, bid = self._locked(d)
                await cv._emit_vote(Vote(1, 0, PRECOMMIT, bid, cv.me))
                err = io.StringIO()
                with mock.patch.object(n, "check_block", side_effect=ValueError("new rule")), \
                        contextlib.redirect_stderr(err):
                    cv2 = _cv(n, K[1]); cv2._propose_if_proposer = lambda: None; cv2._start_height()
                self.assertEqual(cv2.stats.get("locked_block_refused"), 1)
                self.assertIn("which this software refuses", err.getvalue())
                self.assertEqual(cv2.engine.locked_value, bid, "the lock is kept: releasing it is unsafe")
        asyncio.run(go())

    def test_one_height_kept(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.pol"); j = LockJournal(p)
            j.write_sync({"h": 3, "r": 0, "b": "aa", "blk": None, "pv": []})
            j.reset(3); self.assertEqual(len(j.load(3)), 1, "kept while height 3 is open")
            j.reset(4); self.assertEqual(os.path.getsize(p), 0, "emptied once height 4 starts")
            w = VoteLogWriter(p); j.writer = w                       # same, through the I/O thread
            w.submit(LockJournal.line({"h": 4, "r": 1, "b": "bb", "blk": None, "pv": []})).result(5)
            j.reset(5); w.submit(LockJournal.line({"h": 5, "r": 0, "b": "cc", "blk": None, "pv": []})).result(5)
            w.close()
            self.assertEqual([(r["h"], r["b"]) for r in j.load(5)], [(5, "cc")])
            with open(p) as f: self.assertEqual(len(f.readlines()), 1)

    def test_guard_closes_its_file(self):                         # reviewer note: bft_net.py:167
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "v")
            DoubleSignGuard(p).record(1, 0, PREVOTE, "ab")
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter("always")
                g = DoubleSignGuard(p); gc.collect()
            self.assertEqual(g.signed[(1, 0, PREVOTE)], "ab")
            self.assertEqual([x for x in w if issubclass(x.category, ResourceWarning)], [])


class Bus:
    """In-memory delivery between ConsensusValidators: every broadcast goes through JSON (as on the
    wire) to every other validator's _on_msg, unless `drop(src, dst, msg)` says otherwise."""
    def __init__(self):
        self.cvs = {}; self.q = []; self.drop = lambda s, d, m: False
        self.props = []                                   # every proposal sent: (round, valid round, block id)

    def attach(self, name, cv):
        self.cvs[name] = cv
        async def bc(obj, exclude=None, _legacy=False, _src=name):
            self.q.append((_src, json.loads(json.dumps(obj))))
        cv._bcast = bc

    async def flush(self):
        for _ in range(100_000):
            await asyncio.sleep(0)
            if not self.q: return
            src, m = self.q.pop(0)
            if m.get("t") == "prop": self.props.append((m["r"], m["vr"], m["bid"]))
            for dst, cv in list(self.cvs.items()):
                if dst != src and not self.drop(src, dst, m):
                    await cv._on_msg(_raw(m), m)

    async def tick(self, names=None):
        for nm in names or list(self.cvs):
            cv = self.cvs[nm]; cv.round_deadline = 0
            await cv._timeout_tick()
        await self.flush()


class TestRestartWhileLocked(unittest.TestCase):
    """U-2 with the real network layer: ConsensusValidator, Node, signed proposals and votes, the vote
    log, the lock journal and _start_height's restore. Only the transport is replaced."""

    def _phase1(self, d, bus):
        nodes = {k[0]: _node(d, f"v{i}.db") for i, k in enumerate(K)}
        stakes = nodes[K[0][0]].validator_set_at(1)
        prop = Engine(K[0][0], 1, stakes, weighted=True).proposer(0)
        locked = [k[0] for k in K if k[0] != prop][:2]           # half the stake: more than 1/3
        for k in K:
            cv = _cv(nodes[k[0]], k); bus.attach(k[0], cv)
        # prevotes reach only the two validators that will lock; the others time out
        bus.drop = lambda s, d_, m: m.get("t") == "vote" and m.get("s") == PREVOTE and d_ not in locked
        async def go():
            for cv in bus.cvs.values(): cv._start_height()
            for cv in bus.cvs.values(): await cv._pump_engine()
            await bus.flush()
            others = [v for v in bus.cvs if v not in locked]
            await bus.tick(others)                               # prevote timeout: precommit nil
            await bus.flush()
        asyncio.run(go())
        bid = bus.cvs[locked[0]].engine.locked_value
        self.assertIsNotNone(bid)
        for v in locked:
            self.assertEqual(bus.cvs[v].engine.locked_value, bid)
        for v, cv in bus.cvs.items():
            self.assertIsNone(cv.engine.decision); self.assertEqual(cv.node.height(), 0)
            if v not in locked: self.assertEqual(cv.engine.locked_value, NIL)
        return locked, bid

    def _restart(self, d, bus, who):
        import time
        for i, k in enumerate(K):
            if k[0] not in who: continue
            bus.cvs[k[0]].node.close()
            n = Node(os.path.join(d, f"v{i}.db"), {}, reg, policy=ScheduleGPolicy(SUP))
            # a restart takes time: a block built now has a later time, so no validator can rebuild the
            # locked block byte for byte by chance (same proposer, parent and second)
            n.clock = lambda: time.time() + 30
            bus.attach(k[0], _cv(n, k))
        async def go():
            for v in who: bus.cvs[v]._start_height()
            for v in who: await bus.cvs[v]._pump_engine()
        asyncio.run(go())

    def _run(self, bus, rounds=24):
        def later(m):                                     # stop at height 1: the chain would go on forever
            if m.get("t") == "vote": return m.get("h", 0) > 1
            if m.get("t") == "prop": return (m.get("blk") or {}).get("height", 0) > 1
            return False
        bus.drop = lambda s, d_, m: later(m)
        async def go():
            await bus.flush()
            for _ in range(rounds * 3):
                if all(cv.node.height() >= 1 for cv in bus.cvs.values()): return
                await bus.tick()
        asyncio.run(go())
        return {v: (cv.finalized.get(1) or (None,))[0] for v, cv in bus.cvs.items() if cv.node.height() >= 1}

    def _no_double_sign(self, d):
        for i in range(len(K)):
            seen = {}
            with open(os.path.join(d, f"v{i}.db.votes")) as f:
                for line in f:
                    h, r, s, b = json.loads(line)
                    self.assertEqual(seen.setdefault((h, r, s), b), b, f"validator {i} signed twice at {(h, r, s)}")

    def test_all_restart_while_half_locked(self):
        with tempfile.TemporaryDirectory() as d:
            bus = Bus(); locked, bid = self._phase1(d, bus)
            self._restart(d, bus, [k[0] for k in K])
            for v in locked:
                e = bus.cvs[v].engine
                self.assertEqual((e.locked_value, e.valid_value, e.valid_round), (bid, bid, 0))
                self.assertGreaterEqual(e.round, 1)
            dec = self._run(bus)
            self.assertEqual(set(dec), {k[0] for k in K}, "every validator finalizes height 1")
            self.assertEqual(set(dec.values()), {bid}, "the block the locked half held")
            self.assertIn((0, bid), [(vr, b) for (_r, vr, b) in bus.props if _r > 0],
                          "proposed again with its round-0 certificate")
            self._no_double_sign(d)

    def test_locked_half_restarts_others_keep_running(self):
        with tempfile.TemporaryDirectory() as d:
            bus = Bus(); locked, bid = self._phase1(d, bus)
            self._restart(d, bus, locked)
            for v in bus.cvs:
                if v not in locked: bus.cvs[v].node.clock = lambda: __import__("time").time() + 30
            dec = self._run(bus)
            self.assertEqual(set(dec), {k[0] for k in K})
            self.assertEqual(set(dec.values()), {bid})
            self.assertIn((0, bid), [(vr, b) for (_r, vr, b) in bus.props if _r > 0])
            self._no_double_sign(d)

    def test_without_the_journal_the_height_halts(self):
        """Control: RC7's durable state (vote log only). The same run never finalizes height 1."""
        with tempfile.TemporaryDirectory() as d:
            bus = Bus(); locked, bid = self._phase1(d, bus)
            for i, k in enumerate(K):
                p = os.path.join(d, f"v{i}.db.pol")
                if os.path.exists(p): os.remove(p)
            self._restart(d, bus, [k[0] for k in K])
            self.assertEqual(self._run(bus, rounds=12), {})
            self._no_double_sign(d)


class TestLiveRestart(unittest.TestCase):
    """Live (localhost ports 9340-9343): four validators run, all stop at once mid-height (an emergency
    stop), and restart on the same folders. They continue from where they stopped, agree on every
    block, and no validator signs two different votes or proposals for one (height, round, step)."""
    PORT0 = 9340

    def _run(self, d, secs):
        async def go():
            cvs = []
            for i, k in enumerate(K):
                n = Node(os.path.join(d, f"v{i}.db"), {}, reg, policy=ScheduleGPolicy(SUP))
                cvs.append(ConsensusValidator(n, *k, n.validator_set_at(n.height() + 1), "127.0.0.1", self.PORT0 + i,
                                              [("127.0.0.1", self.PORT0 + j) for j in range(i)], reg))
            await asyncio.gather(*(cv.serve(secs) for cv in cvs))
            return cvs
        return asyncio.run(go())

    def test_stop_all_and_restart(self):
        with tempfile.TemporaryDirectory() as d:
            for i, k in enumerate(K): _node(d, f"v{i}.db").close()
            first = self._run(d, 6.0)
            h1 = [cv.node.height() for cv in first]
            for cv in first: cv.node.close()
            # After an emergency stop of every validator, the chain resumes within a few round timeouts
            # (2 s each): reconnection (~1.3 s), a round skipped by a restarted proposer (U-11 resumes
            # after the highest round it signed), and a validator that stopped a block behind catching up.
            # Measured over 17 forced runs (one validator stopped 0.05-0.5 s early): 2.0-7.6 s, always
            # resumed. The first 6 s window failed 2 runs in ~55.
            second = self._run(d, 12.0)
            h2 = [cv.node.height() for cv in second]
            self.assertGreater(min(h1), 3, h1)
            self.assertGreater(min(h2), max(h1), f"continued after the restart: {h1} -> {h2}")
            top = min(h2)
            for h in range(max(h1) + 1, top + 1):
                self.assertEqual(len({cv.finalized[h][0] for cv in second if h in cv.finalized}), 1)
            for i in range(len(K)):
                seen = {}
                with open(os.path.join(d, f"v{i}.db.votes")) as f:
                    for line in f:
                        h, r, s, b = json.loads(line)
                        self.assertEqual(seen.setdefault((h, r, s), b), b, f"validator {i}: two at {(h, r, s)}")
            print(f"    heights {h1} -> {h2}; restored locks {[cv.stats.get('lock_restored', 0) for cv in second]}, "
                  f"proofs {[cv.stats.get('valid_restored', 0) for cv in second]}, "
                  f"resumed rounds {[cv.stats.get('round_resumed', 0) for cv in second]}")


class TestProposalJournal(unittest.TestCase):                     # U-11
    def _proposer(self, d):
        n = _node(d)
        stakes = n.validator_set_at(1)
        prop = Engine(K[0][0], 1, stakes, weighted=True).proposer(0)
        return n, next(k for k in K if k[0] == prop)

    def test_restarted_proposer_never_signs_a_second_proposal(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n, k = self._proposer(d)
                sent = []
                cv = _cv(n, k)
                async def grab(m, exclude=None, _legacy=False): sent.append(m)
                cv._bcast = grab
                cv._start_height(); await cv._pump_engine()
                props = [m for m in sent if m["t"] == "prop"]
                self.assertEqual([(p["r"], p["vr"]) for p in props], [(0, -1)])
                bid0 = props[0]["bid"]
                self.assertEqual(DoubleSignGuard(cv.guard.path).signed[(1, 0, PROPOSE)], bid0)
                # restart: resumes at round 1, so round 0 is never proposed again
                sent.clear()
                cv2 = _cv(n, k); cv2._bcast = grab; cv2._start_height(); await cv2._pump_engine()
                self.assertEqual(cv2.engine.round, 1)
                self.assertFalse([m for m in sent if m["t"] == "prop" and m["r"] == 0])
                # and the vote log refuses a different proposal for (1, 0) even if asked (backstop)
                other = Chain(n).block(); other_id = block_id(other)
                self.assertNotEqual(other_id, bid0)
                cv2.blocks[other_id] = other
                await cv2._emit_all([Proposal(1, 0, other_id, k[0])])
                self.assertFalse([m for m in sent if m["t"] == "prop" and m["r"] == 0])
                self.assertEqual(cv2.stats.get("prop_refused_signed"), 1)
        asyncio.run(go())

    def test_crash_between_proposal_and_prevote(self):
        """Only the proposal reached the log (the prevote record had not): still resumes at round 1."""
        with tempfile.TemporaryDirectory() as d:
            n, k = self._proposer(d)
            DoubleSignGuard(n.path + ".votes").record(1, 0, PROPOSE, "ab" * 32)
            cv = _cv(n, k); cv._propose_if_proposer = lambda: None; cv._start_height()
            self.assertEqual(cv.engine.round, 1)
            self.assertEqual(cv.engine.locked_value, NIL, "a proposal is not a lock")


class TestRuleSwitch(unittest.TestCase):                          # U-3
    S = {"a": 1, "b": 1, "c": 1, "d": 1}

    def _sim(self, locked, valid):
        es = {v: Engine(v, 1, self.S) for v in self.S}
        for v in locked:                              # locked on B at round 0, with its proof (RC8)
            es[v].locked_value, es[v].locked_round = "B", 0
            es[v].valid_value, es[v].valid_round = "B", 0
            es[v].prevotes[0] = {w: "B" for w in self.S}
        for e in es.values(): e.start_round(1)
        return Sim(es, {v: valid for v in es}, {v: (lambda r, v=v: f"F:{v}:{r}") for v in es})

    def test_less_than_a_third_locked_does_not_halt(self):
        """The new software refuses B. One validator (1/4 < 1/3) is locked on B: the others finalize."""
        d = self._sim(["a"], lambda bh: bh != "B").run(rounds=16)
        self.assertTrue(d); self.assertNotIn("B", d.values())
        self.assertEqual(len(set(d.values())), 1)

    def test_more_than_a_third_locked_halts(self):
        """Half the stake locked on B, B refused: no safe rule can release them (U-3, inherent)."""
        self.assertEqual(self._sim(["a", "b"], lambda bh: bh != "B").run(rounds=16), {})

    def test_rule_above_the_stalled_height_finishes_it(self):
        """The procedure: the rule takes effect above the stalled height (proto.rules). Height 1, where
        validators are locked, is judged by the old rule, so B is finalized; height 2 uses the new one."""
        table = rules.check_table({"refuse_b": {"height": 2}})
        def valid_at(h):
            return lambda bh: not (rules.rule_active("refuse_b", None, h, table) and bh == "B")
        d = self._sim(["a", "b"], valid_at(1)).run(rounds=16)
        self.assertEqual(set(d.values()), {"B"})
        self.assertFalse(valid_at(2)("B"))


class TestRules(unittest.TestCase):                               # U-1, U-7
    def test_rule_active(self):
        t = rules.check_table({"h": {"height": 10}, "m": {"mtp": 1_000}})
        self.assertFalse(rules.rule_active("h", None, 9, t)); self.assertTrue(rules.rule_active("h", None, 10, t))
        self.assertFalse(rules.rule_active("m", 999, 5, t)); self.assertTrue(rules.rule_active("m", 1_000, 5, t))
        self.assertFalse(rules.rule_active("m", None, 5, t), "a chain without block times never switches by time")
        with self.assertRaises(KeyError): rules.rule_active("typo", None, 1, t)
        for bad in ({"x": {}}, {"x": {"height": 0}}, {"x": {"height": 1, "mtp": 2}}, {"x": {"height": "1"}},
                    {"x": {"height": 1, "other": 1}}, {"x": {"height": 1, "migrate": 3}}):
            with self.assertRaises(ValueError): rules.check_table(bad)

    def test_empty_table_changes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); c = Chain(n); c.to(3)
            self.assertEqual(rules.begin_block(n.state, 4), [])
            self.assertFalse([k for k in n.state.t.leaves() if k.startswith(rules.K_ACTIVE)])

    def test_activation_by_parent_mtp_is_recorded_and_deterministic(self):
        """A flag day judged by the parent's MTP, with a state migration in the activation block. Two
        nodes running the release compute the same root at every height."""
        import copy
        with tempfile.TemporaryDirectory() as d:
            def mk(name):
                n = _node(d, name); g = n.block_time()
                n.clock = lambda n=n, g=g: g + 100 * (n.height() + 1)      # block h has time g + 100 h
                return n
            ref = mk("ref.db"); cr = Chain(ref); parent_mtp = {}
            for h in range(1, 8):
                parent_mtp[h] = ref.median_time_past(); cr.step()
            T = parent_mtp[5]
            first = min(h for h in parent_mtp if parent_mtp[h] >= T)
            calls = []
            def mig(state, height):
                calls.append(height); state._w(b"sys:review:migrated", codec.encode(height))
            table = rules.check_table({"x": {"mtp": T, "migrate": mig}})
            a = mk("a.db"); b = mk("b.db"); ca = Chain(a)
            with mock.patch.dict(rules.RULES, table, clear=True):
                for h in range(1, 8):
                    blk = ca.block(); ca.ids[blk.height] = block_id(blk); b2 = copy.deepcopy(blk)
                    self.assertEqual(rules.rule_active("x", a.state, h), h >= first)
                    a.apply_block(blk); b.apply_block(b2)
                    self.assertEqual(a.stored_root(), b.stored_root(), f"same rules, same root at {h}")
            self.assertGreater(first, 1)
            self.assertEqual(rules.activated_at(a.state, "x"), first)
            self.assertEqual(calls, [first, first], "the migration ran once per node, in the activation block")
            self.assertEqual(codec.decode(a.state.t.get(b"sys:review:migrated")), first)
            self.assertTrue(rules.rule_active("x", a.state, 99, table), "recorded: active from then on")
            self.assertNotEqual(a.stored_root(), ref.stored_root(), "a node without the release differs")

    def test_db_format(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); self.assertEqual(n._meta("db_format"), rules.DB_FORMAT); p = n.path; n.close()
            # a database from before formats were numbered (RC7) is format 1
            import sqlite3
            db = sqlite3.connect(p); db.execute("DELETE FROM meta WHERE k='db_format'"); db.commit(); db.close()
            n = Node(p, {}, reg); self.assertEqual(n._meta("db_format"), 1); n.close()
            # a later release's conversion runs once, in order
            done = []
            def to2(node): done.append(2); node.db.execute("CREATE TABLE IF NOT EXISTS extra(x)"); node.db.commit()
            n = Node(p, {}, reg)
            self.assertEqual(rules.open_db(n, {1: to2}, 2), 2); self.assertEqual(done, [2])
            self.assertEqual(rules.open_db(n, {1: to2}, 2), 2); self.assertEqual(done, [2])
            n.close()
            # and this release refuses a database written by that later release
            with self.assertRaisesRegex(ValueError, "later release"):
                Node(p, {}, reg)

    def test_snapshot_refuses_legacy_params(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); Chain(n).to(2)
            snap = n.snapshot()
            raw = dict(codec.decode(snap[adm.K_PARAMS])); raw.pop("corr_mult")
            snap[adm.K_PARAMS] = codec.encode(raw)
            with self.assertRaisesRegex(ValueError, "older software"):
                Node.from_snapshot(os.path.join(d, "s.db"), {}, snap, n.height(), n.stored_root(), reg)


class TestRefusedSync(unittest.TestCase):                         # U-4
    def test_certified_block_refused_while_syncing_is_reported(self):
        from .test_checkpoints import _certify
        from .p2p import block_to_dict
        async def go():
            with tempfile.TemporaryDirectory() as d:
                src = _node(d, "src.db"); c = Chain(src); c.step()
                items = _certify(src, c.items)
                n = _node(d)
                cv = _cv(n, K[0])
                req = {"rid": 1, "q": None, "addr": ("203.0.113.5", 7200), "t": 0.0, "frm": 1, "to": 1}
                err = io.StringIO()
                with mock.patch.object(n, "check_block", side_effect=ValueError("rule of another version")), \
                        contextlib.redirect_stderr(err):
                    self.assertFalse(await cv._apply_items(items, req))
                self.assertEqual(n.height(), 0)
                self.assertEqual((cv.refused["height"], cv.refused["via"]), (1, "sync"))
                self.assertIn("REFUSED finalized block 1 (sync)", err.getvalue())
                self.assertIn(("203.0.113.5", 7200), cv._peer_busy, "no ban: asked again later")
                # without the mock the same items apply: the refusal was this node's rule, not the data
                self.assertTrue(await cv._apply_items(items, req)); self.assertEqual(n.height(), 1)
        asyncio.run(go())


class TestOperatorMessages(unittest.TestCase):                    # U-4 (reviewer: cairn_node.py ~380/397)
    def test_never_tells_a_validator_to_delete_the_vote_log(self):
        from .cairn_node import checkpoint_startup_check, NodeError
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); Chain(n).to(2)
            n.mark_checkpoint_conflict(2, "ab" * 32)
            with self.assertRaises(NodeError) as cm:
                checkpoint_startup_check(n, {2: "ab" * 32}, os.path.join(d, "c.certs"))
            msg = str(cm.exception)
            self.assertIn("Never delete chain.db.votes", msg)
            self.assertNotIn("chain.db.certs and chain.db.votes", msg)
        import inspect
        from . import cairn_node
        src = inspect.getsource(cairn_node.checkpoint_startup_check)
        self.assertNotIn("and chain.db.votes", src)

    def test_status_command_shows_refusal_and_lock(self):
        from . import cairn_node as CN
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); cv = _cv(n, K[0]); cv._propose_if_proposer = lambda: None; cv._start_height()
            cv.engine.locked_value, cv.engine.locked_round = "ab" * 32, 2
            cv.guard.record(1, 2, PRECOMMIT, "ab" * 32)
            cv.refused = {"height": 1, "reason": "ValueError: x", "via": "consensus", "utc": "2026-12-21T00:00:00Z"}
            cv.stats["apply_fail"] = 4
            import time
            st = CN._status(cv, n, K[0][0], {"network": "x"}, time.monotonic())
            self.assertEqual(st["signed_height"], 1)
            self.assertEqual((st["lock"]["round"], st["lock"]["block"]), (2, "ab" * 32))
            with open(os.path.join(d, "status.json"), "w") as f: json.dump(st, f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out): CN.cmd_status(d)
            txt = out.getvalue()
            self.assertIn("REFUSED        : finalized block 1 (consensus", txt)
            self.assertIn("'apply_fail': 4", txt)
            self.assertIn("signed_height  : 1", txt)


if __name__ == "__main__":
    unittest.main()
