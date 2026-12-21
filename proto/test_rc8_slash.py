"""
proto.test_rc8_slash — RC8 fixes for the correlated double-sign penalty (review WS1, S-1/S-2/S-3/S-8).

  S-1  offences correlate by the height their evidence is INCLUDED at, over a window derived from the
       evidence window (admission.correlation_window), and each offender is charged on its PEAK weight
       in the evidence window: decoy evidence at past heights cannot split a coalition or pick a
       smaller weight. T is the smaller of the totals at the infraction and at the inclusion.
  S-2  the node's evidence pool keeps, per validator, the item that stays includable longest; an
       expiring decoy never displaces the real evidence; lost items are rebuilt from retained votes.
  S-3  correlated offenders that already left the set count in T.
  S-8  a self-invalid proposal no longer clears the pool; pooled evidence is announced again.
Model tests use proto.test_review_slash.Model (admission driven directly, signatures stubbed); pool
tests use a real ConsensusValidator without sockets. Run: python -m proto.test_rc8_slash
"""
import asyncio, json, os, tempfile, unittest

from hypothesis import given, settings, strategies as st, HealthCheck

from . import admission as adm
from .admission import AdmissionParams, AdmissionError
from .bft import PRECOMMIT
from .test_review_slash import Model, fev, spec_burns, PM, reg

XM = adm.correlation_window(PM)[0]


class TestParameters(unittest.TestCase):
    def test_window_follows_the_evidence_window(self):
        self.assertEqual(adm.correlation_window(PM), (20 + 10 + 2, 0))
        mn = adm.network_params({"epoch": 720, "delay": 2, "unbond_delay": 362_880,
                                 "evidence_max_age": 362_158, "jail_blocks": 720}, 5.0)
        self.assertEqual(adm.correlation_window(mn), (362_880, mn.evidence_max_age_time))

    def test_corr_window_is_refused(self):
        with self.assertRaises(ValueError) as cm:
            adm.network_params({"epoch": 10, "delay": 2, "unbond_delay": 40, "evidence_max_age": 20,
                                "corr_window": 100}, 5.0)
        self.assertIn("corr_window was removed", str(cm.exception))
        with self.assertRaises(ValueError) as cm:
            AdmissionParams.from_dict({**PM.to_dict(), "corr_window": 100})
        self.assertIn("RC7", str(cm.exception))
        self.assertEqual(AdmissionParams.from_dict(PM.to_dict()), PM)

    def test_node_refuses_an_rc7_chain(self):
        from .test_slashing import _node
        from .node import Node
        with tempfile.TemporaryDirectory() as d:
            n = _node(d, "old.db"); path = n.path
            n._set_meta("admission", {**n._meta("admission"), "corr_window": 100}); n.close()
            with self.assertRaises(ValueError) as cm: Node(path, {}, reg)
            self.assertIn("Upgrading: correlated penalty by inclusion", str(cm.exception))


class TestPeakWeightAndTotal(unittest.TestCase):
    def test_decoy_before_a_top_up_charges_the_peak_weight(self):
        """A validator raises its weight, then has evidence of a height before the raise included
        (a decoy): it is charged on its largest weight in the evidence window, not on the old one."""
        m = Model(PM, [1000] * 10); a = m.addrs[0]
        m.block(txs=[lambda s, h: adm.apply_bond(s, a, 200, s.nonce(a) + 1, 0, a, PM)])
        m.to(13)
        self.assertEqual(adm.set_at(m.st, 13)[a], 1200, "weight raised at 12")
        self.assertEqual(adm.set_at(m.st, 3)[a], 1000)
        m.block(ev=[fev(a, 3)])                                            # x = 14, decoy height 3
        r = adm.correlation_records(m.st)[0]
        self.assertEqual((r[adm.R_H], r[adm.R_W], r[adm.R_BURNED]), (3, 1200, 60), "5 % of the peak")
        m.settle_all()
        # S = 1200; T = min(total at 3 = 10000, total at 14 = 10200) = 10000
        self.assertEqual(1200 - m.st.stake(a), 1200 * 3 * 1200 // 10_000)

    def test_a_larger_past_total_does_not_dilute(self):
        """A decoy at a height when the set's total was larger: T is the smaller of the totals at the
        infraction and at the inclusion, so the past total does not lower the share."""
        m = Model(PM, [1000] * 10); bad = m.addrs[:3]; z = m.addrs[9]
        m.block(txs=[lambda s, h: adm.apply_unbond(s, z, 900, s.nonce(z) + 1, 0, z, h, PM)])
        m.to(13)
        self.assertEqual(sum(adm.set_at(m.st, 13).values()), 9_100)
        m.block(ev=[fev(v, 5) for v in bad])                               # total 10000 at 5
        m.settle_all()
        for v in bad:
            self.assertEqual(1000 - m.st.stake(v), 1000 * 3 * 3000 // 9_100, "3 x 3000 / 9100")

    def test_decoys_included_before_the_attack_still_correlate(self):
        """Members still voting at H can only have been included from H - delay + 1 on: decoys
        included just before the attack fall in the same window as the real evidence after it."""
        m = Model(PM, [1000] * 9); bad = m.addrs[:3]; H = 20
        m.to(H - PM.delay)
        m.block(ev=[fev(bad[0], 4)])                                       # x = H - 1: still in the set at H
        self.assertIn(bad[0], adm.set_at(m.st, H))
        m.to(H)
        m.block(ev=[fev(bad[1], H), fev(bad[2], 7)])                       # x = H + 1
        m.settle_all()
        self.assertEqual([m.st.stake(v) for v in bad], [0, 0, 0], "a third of 9: 100 % each")


@st.composite
def attack(draw):
    """One safety attack at height H by a coalition; each member is punished through its real
    evidence or a decoy of any fresh height, included at any block it can be (blocks or time)."""
    n = draw(st.integers(4, 10), "validators")
    stakes = draw(st.lists(st.sampled_from([100, 300, 1000, 2500]), min_size=n, max_size=n), "stakes")
    epoch = draw(st.integers(2, 8), "epoch"); delay = draw(st.integers(1, epoch - 1), "delay")
    ema = draw(st.integers(2, 12), "evidence_max_age")
    times = draw(st.booleans(), "times")
    emt = draw(st.integers(1, 40), "evidence_max_age_time") if times else 0
    p = AdmissionParams(epoch=epoch, delay=delay, min_bond=100, max_validators=12, max_candidates=20,
                        unbond_delay=epoch + delay + ema + 1, evidence_max_age=ema, commit_every=10**6,
                        double_sign_bps=draw(st.sampled_from([0, 500, 3333]), "bps"),
                        corr_mult=draw(st.sampled_from([1, 3]), "corr_mult"),
                        unbond_time=emt + 5 if times else 0, evidence_max_age_time=emt).validate()
    k = draw(st.integers(1, min(8, n - 1)), "coalition")
    who = draw(st.permutations(range(n)), "who")[:k]
    H = draw(st.integers(delay + 2, delay + 2 + 2 * epoch), "attack height")
    dts = draw(st.lists(st.sampled_from([0, 0, 1, 2, 5, 6]), min_size=1, max_size=4), "block time steps")
    picks = [(draw(st.booleans(), "decoy"), draw(st.floats(0, 1), "when"), draw(st.floats(0, 1), "decoy h"))
             for _ in who]
    return dict(stakes=stakes, p=p, times=times, who=who, H=H, dts=dts, picks=picks)


def _drive(sc, plan=None):
    """Run the chain with the block-time schedule; with `plan` ({block: [evidence]}), include it."""
    p = sc["p"]; m = Model(p, sc["stakes"], times=sc["times"]); i = 0
    def step(ev=()):
        nonlocal i
        m.block(ev=ev, dt=sc["dts"][i % len(sc["dts"])]); i += 1
    return m, step


class TestCoalitionAlwaysCorrelates(unittest.TestCase):
    @given(sc=attack())
    @settings(max_examples=int(os.environ.get("CAIRN_RC8_EXAMPLES", "120")), deadline=None,
              suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])
    def test_every_member_counts_with_every_other(self, sc):
        p, H = sc["p"], sc["H"]
        # 1. a dry run (no evidence: block times and marks do not depend on it) finds L, the last block
        #    that may include evidence of H, and each block's lowest fresh infraction height
        m, step = _drive(sc); honest = m.addrs[[i for i in range(len(sc["stakes"])) if i not in sc["who"]][0]]
        lo = {}
        while True:
            x = m.h + 1
            if x > H and m.error((honest, H)) is not None: break
            lo[x] = max(1, adm.evidence_horizon(m.st, x, p)); step()
            self.assertLess(m.h, H + 5_000)
        L = m.h
        # 2. the plan: real evidence in [H + 1, L], a decoy in [max(2, H - delay + 1), L] at a fresh height
        plan = {}; addrs = [m.addrs[i] for i in sc["who"]]; first = max(2, H - p.delay + 1)
        for v, (decoy, when, dh) in zip(addrs, sc["picks"]):
            if decoy:
                x = first + int(when * (L - first)); hlo = lo[x]
                h = hlo + int(dh * (x - 1 - hlo))
            else:
                x = H + 1 + int(when * (L - H - 1)); h = H
            plan.setdefault(x, []).append((v, h))
        # 3. the real run
        m, step = _drive(sc)
        while m.h < L:
            evs = [fev(v, h) for v, h in plan.get(m.h + 1, [])]
            for e in evs: self.assertIsNone(m.error(e), (e["a"], m.h + 1))
            step(evs)
        self.assertEqual(sorted(m.inc), sorted(addrs), "every member was punished")
        while any(not r[adm.R_SETTLED] for r in adm.correlation_records(m.st)): step()
        w0 = dict(zip(m.addrs, sc["stakes"]))
        spec, groups = spec_burns(m, p, addrs, w0)
        for v in addrs:
            self.assertEqual(sorted(groups[v]), sorted(addrs), "one window for the whole coalition")
            self.assertEqual(w0[v] - m.st.stake(v), spec[v])
        if 3 * sum(w0[v] for v in addrs) >= sum(sc["stakes"]) and p.corr_mult == 3:
            self.assertEqual(adm.burned(m.st), sum(w0[v] for v in addrs), "a third or more: 100 %")


# ---------------------------------------------------------------------------------------- node pool
def _pool_harness(d, p=None, i=0, name="cv"):
    from .test_slashing import _node, Chain, K, P
    from .bft_net import ConsensusValidator
    n = _node(d, name, p=p or P)
    cv = ConsensusValidator(n, *K[i], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
    return cv, Chain(cv.node)


class _Q(list):
    def put_nowait(self, x): self.append(x)


class TestEvidencePool(unittest.TestCase):
    def test_an_older_item_never_displaces_a_newer_one(self):
        from .test_slashing import K, _vote, _ev, P

        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, c = _pool_harness(d); c.to(10); cv._start_height()
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]
                await send(_vote(bad, 10, 0, PRECOMMIT, "aa", cv.chain))
                await send(_vote(bad, 10, 0, PRECOMMIT, "bb", cv.chain))
                self.assertEqual(cv._evpool[bad[0]]["a"]["h"], 10)
                await send({"t": "evid", "e": _ev(bad, 11 - P.evidence_max_age, cv.chain, "cc", "dd")})
                self.assertEqual(cv._evpool[bad[0]]["a"]["h"], 10, "the expiring item is refused")
                self.assertEqual(cv.stats.get("ev_pooled"), 1)
        asyncio.run(go())

    def test_replacements_are_bounded(self):
        """A validator signing evidence of ever later heights gets an item replaced only every
        evidence_max_age / EVID_NEWER heights: at most EVID_NEWER replacements per window."""
        from .test_slashing import K, _ev, P
        p = AdmissionParams(**{**P.to_dict(), "evidence_max_age": 64, "unbond_delay": 80})

        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, c = _pool_harness(d, p); c.to(70); cv._start_height()
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]; step = 64 // cv.EVID_NEWER
                for h in range(8, 71):
                    await send({"t": "evid", "e": _ev(bad, h, cv.chain)})
                self.assertEqual(cv.stats.get("ev_pooled"), len(range(8, 71, step)))
                self.assertEqual(cv._evpool[bad[0]]["a"]["h"], 64)
        asyncio.run(go())

    def test_rebuilt_from_retained_votes(self):
        from .test_slashing import K, _vote

        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, c = _pool_harness(d); c.to(5); cv._start_height()
                send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                bad = K[3]
                await send(_vote(bad, 5, 0, PRECOMMIT, "aa", cv.chain))
                await send(_vote(bad, 5, 0, PRECOMMIT, "bb", cv.chain))
                cv._evpool.clear(); cv._save_evidence()                  # lost (a crash between writes, ...)
                c.step(); cv._start_height()
                self.assertIn(bad[0], cv._evpool, "rebuilt from the retained conflicting votes")
                self.assertEqual(cv.stats.get("ev_rebuilt"), 1)
        asyncio.run(go())

    def test_self_invalid_proposal_keeps_the_pool(self):
        from .test_slashing import K, _vote, BY

        async def go():
            with tempfile.TemporaryDirectory() as d:
                # height 5 needs no commit record (commit_every 2), so the proposer can build a block
                cv, c = _pool_harness(d, name="probe"); c.to(4); cv._start_height()
                who = BY[cv.engine.proposer(0)]; i = next(j for j, k in enumerate(K) if k[0] == who[0])
                for mode in ("evidence alone is valid", "nothing is valid"):
                    cv, c = _pool_harness(d, i=i, name=f"p{len(mode)}"); c.to(4); cv._start_height()
                    send = lambda m: cv._on_msg(json.dumps(m).encode(), m)
                    bad = K[(i + 1) % 4]
                    await send(_vote(bad, 4, 0, PRECOMMIT, "aa", cv.chain))
                    await send(_vote(bad, 4, 0, PRECOMMIT, "bb", cv.chain))
                    self.assertIn(bad[0], cv._evpool)
                    calls = []
                    def valid(bid, blk, calls=calls, mode=mode):
                        calls.append(blk); return mode.startswith("evidence") and len(calls) > 1
                    cv._proposal_valid = valid
                    cv._start_height()                                     # proposes again for height 5
                    self.assertEqual(cv.stats.get("prop_self_invalid"), 1)
                    self.assertIn(bad[0], cv._evpool, "the pool is kept (" + mode + ")")
                    props = [b for b in cv.blocks.values() if b.height == 5]
                    self.assertEqual(bool(props[-1].evidence), mode.startswith("evidence"))
        asyncio.run(go())

    def test_announced_again_with_new_bytes(self):
        from .test_slashing import K, _vote, _ev

        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, c = _pool_harness(d); c.to(5); cv._start_height()
                bad = K[3]; ev = _ev(bad, 5, cv.chain)
                raw = json.dumps({"t": "evid", "e": ev}).encode()
                await cv._on_msg(raw, json.loads(raw))
                q1, q2 = _Q(), _Q()
                cv.peers = {"a": (None, q1)}
                cv._announce_evidence(7)
                self.assertEqual([(m["t"], m["at"]) for m in q1], [("evid", 7)], "a new connection gets it")
                cv.peers["b"] = (None, q2)
                cv._announce_evidence(8)
                self.assertEqual((len(q1), len(q2)), (1, 1), "only the newcomer")
                cv._announce_evidence(cv.EVID_REANNOUNCE * 2)
                self.assertEqual((len(q1), len(q2)), (2, 2), "everyone, every EVID_REANNOUNCE heights")
                # a node that lost the item but still remembers the original bytes takes the new copy
                cv2, _c2 = _pool_harness(d, name="cv2"); _c2.to(5); cv2._start_height(); cv2.peers = {}
                await cv2._on_msg(raw, json.loads(raw)); cv2._evpool.clear()
                await cv2._on_msg(raw, json.loads(raw))
                self.assertEqual(cv2._evpool, {}, "the same bytes are a duplicate")
                again = json.dumps(q1[-1]).encode()
                await cv2._on_msg(again, json.loads(again))
                self.assertIn(bad[0], cv2._evpool)
                n = cv2.stats.get("ev_pooled")
                await cv2._on_msg(json.dumps(q2[0]).encode(), q2[0])       # held already: not taken again
                self.assertEqual(cv2.stats.get("ev_pooled"), n)
        asyncio.run(go())


if __name__ == "__main__":
    unittest.main(verbosity=2)
