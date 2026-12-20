"""
proto.test_live_sync — QC-verified incremental sync + validator catch-up (Phase IX §1-2, V-015/V-031).
Run: python -m proto.test_live_sync

These are DETERMINISTIC tests of the catch-up STATE MACHINE: a chain of genuinely finalized blocks
is built, each with a REAL >2/3 precommit finality certificate (actual ML-DSA signatures over the
canonical precommit preimage), persisted to a CertStore. A FRESH validator that missed N finalized
blocks then syncs the range, independently verifying every certificate before applying, and must
reach byte-identical state with the source chain. N = 100 / 1,000 / 10,000 (item 2).

This exercises the certificate-verify + apply + historical-validator-set path end to end. It does
NOT by itself exercise the live asyncio wire transport under faults — that is the networked
catch-up smoke in TestNetworkedCatchUp and the fault-injection suite (test_faultnet). Keeping the
two levels distinct is deliberate (item 5).
"""
import asyncio, json, os, tempfile, unittest
from .crypto_core import SuiteRegistry, address
from .consensus_min import Block, proposer_for, execute_block
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .certstore import CertStore
from .bft_net import vote_bytes, SUITE, block_id, ConsensusValidator
from .bft import PRECOMMIT
from . import finality

reg = SuiteRegistry()


def _mk_vals(n):
    vals = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen()
        vals.append((address(SUITE, pk), pk, sk))
    return vals


def _precommit_cert(h, bid, signers):
    """A genuine finality certificate: each signer's real signed precommit for (h, round 0, bid)."""
    cert = []
    for (addr_, pk, sk) in signers:
        sig = reg.sign(SUITE, "vote", sk, vote_bytes(h, 0, PRECOMMIT, bid))
        cert.append({"t": "vote", "h": h, "r": 0, "s": PRECOMMIT, "b": bid,
                     "v": addr_, "pk": pk.hex(), "sig": sig.hex()})
    return cert


def _build_chain(d, vals, n_blocks, policy, cert_signers=None, transition=None):
    """Build a finalized chain of n_blocks with real certs; persist (block, cert) to a CertStore.
    transition = (height, new_vals) schedules a validator-set change (V-031).
    Returns (certstore_path, src_root, genesis_alloc, gsupply)."""
    names = [v[0] for v in vals]
    stakes = {v[0]: 100 for v in vals}
    genesis = [(v[0], 1_000_000 * PEB // len(vals), 100) for v in vals]
    gsupply = sum(b + s for _, b, s in genesis)
    src = Node(os.path.join(d, "src.db"), stakes, reg, policy=policy)
    src.genesis(genesis)
    if transition is not None:
        th, tvals = transition
        src.set_validator_set(th, {v[0]: 100 for v in tvals})
    cs = CertStore(os.path.join(d, "src.certs"))
    signers = cert_signers if cert_signers is not None else vals
    for h in range(1, n_blocks + 1):
        src.adopt_set_for(h)
        active_names = sorted(src.validators)
        prop = proposer_for(h, active_names)
        blk = Block(h, src.stored_root(), prop, policy.permitted_reward(h), [])
        bid = block_id(blk)                         # computed PRE-apply (new_root empty)
        blk_dict = {"height": blk.height, "parent": blk.parent_root.hex(), "proposer": blk.proposer,
                    "reward": blk.reward, "txs": [], "new_root": "", "time": blk.time}
        # choose the signer set active at this height
        if transition is not None and h >= transition[0]:
            hs = transition[1]
        else:
            hs = signers
        cert = _precommit_cert(h, bid, hs)
        src.apply_block(blk)
        cs.put(h, bid, blk_dict, cert)
    root = src.stored_root(); src.close()
    cs.close()                                  # checkpoints the WAL: callers copy the file
    return cs.path, root, genesis, gsupply, (transition[0] if transition else None), \
        (transition[1] if transition else None)


class TestCatchUp(unittest.TestCase):
    def _run_recovery(self, n_blocks):
        d = tempfile.mkdtemp()
        vals = _mk_vals(4)
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        cs_path, src_root, genesis, gsupply, _, _ = _build_chain(d, vals, n_blocks, policy)
        cs = CertStore(cs_path)
        self.assertEqual(cs.count(), n_blocks)
        # a FRESH validator that missed all n_blocks
        fresh = Node(os.path.join(d, "fresh.db"), {v[0]: 100 for v in vals}, reg, policy=policy)
        fresh.genesis(genesis)
        self.assertEqual(fresh.height(), 0)
        applied = finality.sync_from_dicts(fresh, cs.get_range(1, n_blocks), reg)
        self.assertEqual(applied, n_blocks, "must apply every missed block")
        self.assertEqual(fresh.height(), n_blocks)
        self.assertEqual(fresh.stored_root(), src_root, "synced state must byte-match source")
        self.assertTrue(fresh.recover_and_verify(), "recovered state must re-hash to stored root")
        fresh.close(); cs.close()

    def test_recover_missing_100(self):   self._run_recovery(100)
    def test_recover_missing_1000(self):  self._run_recovery(1000)
    def test_recover_missing_10000(self): self._run_recovery(10000)

    def test_resume_from_partial(self):
        """A node that already has the first K blocks syncs only the remainder (contiguity)."""
        d = tempfile.mkdtemp(); vals = _mk_vals(4)
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        cs_path, src_root, genesis, gs, _, _ = _build_chain(d, vals, 300, policy)
        cs = CertStore(cs_path)
        fresh = Node(os.path.join(d, "f.db"), {v[0]: 100 for v in vals}, reg, policy=policy)
        fresh.genesis(genesis)
        a1 = finality.sync_from_dicts(fresh, cs.get_range(1, 120), reg)      # first batch
        self.assertEqual(a1, 120); self.assertEqual(fresh.height(), 120)
        a2 = finality.sync_from_dicts(fresh, cs.get_range(121, 300), reg)    # remainder
        self.assertEqual(a2, 180); self.assertEqual(fresh.height(), 300)
        self.assertEqual(fresh.stored_root(), src_root)
        fresh.close(); cs.close()


class TestSyncRefusesBadCerts(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.vals = _mk_vals(4)
        self.policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))

    def test_insufficient_quorum_refused(self):
        # certs signed by only 2 of 4 validators (== 1/2, NOT > 2/3) must be refused
        cs_path, _, genesis, gs, _, _ = _build_chain(self.d, self.vals, 10, self.policy,
                                                      cert_signers=self.vals[:2])
        cs = CertStore(cs_path)
        fresh = Node(os.path.join(self.d, "f.db"), {v[0]: 100 for v in self.vals}, reg, policy=self.policy)
        fresh.genesis(genesis)
        applied = finality.sync_from_dicts(fresh, cs.get_range(1, 10), reg)
        self.assertEqual(applied, 0, "sub-quorum certificate must apply nothing")
        self.assertEqual(fresh.height(), 0)
        fresh.close(); cs.close()

    def test_foreign_signers_refused(self):
        # certs signed by validators NOT in the set must be refused (no foreign quorum)
        outsiders = _mk_vals(4)
        cs_path, _, genesis, gs, _, _ = _build_chain(self.d, self.vals, 10, self.policy,
                                                      cert_signers=outsiders)
        cs = CertStore(cs_path)
        fresh = Node(os.path.join(self.d, "f.db"), {v[0]: 100 for v in self.vals}, reg, policy=self.policy)
        fresh.genesis(genesis)
        applied = finality.sync_from_dicts(fresh, cs.get_range(1, 10), reg)
        self.assertEqual(applied, 0, "foreign-signed certificate must apply nothing")
        fresh.close(); cs.close()

    def test_tampered_block_refused(self):
        # flip a block's reward after the cert was signed -> block_id changes -> cert no longer matches
        cs_path, _, genesis, gs, _, _ = _build_chain(self.d, self.vals, 10, self.policy)
        cs = CertStore(cs_path)
        rows = cs.get_range(1, 10)
        rows[5]["blk"]["reward"] = rows[5]["blk"]["reward"] + 1      # tamper
        fresh = Node(os.path.join(self.d, "f.db"), {v[0]: 100 for v in self.vals}, reg, policy=self.policy)
        fresh.genesis(genesis)
        applied = finality.sync_from_dicts(fresh, rows, reg)
        self.assertEqual(applied, 5, "sync must stop at the first tampered block")
        fresh.close(); cs.close()


class TestValidatorSetTransitionSync(unittest.TestCase):
    """V-031: catch-up across a validator-set transition verifies each cert against the set active
    AT THAT HEIGHT, and refuses a post-transition cert signed by the retired set."""
    def test_catchup_across_transition(self):
        d = tempfile.mkdtemp()
        setA = _mk_vals(4)
        setB = setA[:2] + _mk_vals(2)          # 2 leave-equivalent + 2 new (set changes at height K)
        K = 50
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        cs_path, src_root, genesis, gs, th, tvals = _build_chain(
            d, setA, 100, policy, transition=(K, setB))
        cs = CertStore(cs_path)
        fresh = Node(os.path.join(d, "f.db"), {v[0]: 100 for v in setA}, reg, policy=policy)
        fresh.genesis(genesis)
        fresh.set_validator_set(K, {v[0]: 100 for v in setB})     # same transition schedule
        applied = finality.sync_from_dicts(fresh, cs.get_range(1, 100), reg)
        self.assertEqual(applied, 100, "must sync across the transition")
        self.assertEqual(fresh.stored_root(), src_root)
        fresh.close(); cs.close()

    def test_post_transition_cert_by_old_set_refused(self):
        d = tempfile.mkdtemp()
        setA = _mk_vals(4)
        setB = _mk_vals(4)
        K = 20
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        # build a chain whose post-K certs are (maliciously) signed by the OLD set
        names = [v[0] for v in setA]
        stakes = {v[0]: 100 for v in setA}
        genesis = [(v[0], 1_000_000 * PEB // 4, 100) for v in setA]
        src = Node(os.path.join(d, "s.db"), stakes, reg, policy=policy); src.genesis(genesis)
        src.set_validator_set(K, {v[0]: 100 for v in setB})
        cs = CertStore(os.path.join(d, "s.certs"))
        for h in range(1, 30):
            src.adopt_set_for(h)
            prop = proposer_for(h, sorted(src.validators))
            blk = Block(h, src.stored_root(), prop, policy.permitted_reward(h), [])
            bid = block_id(blk)
            blk_dict = {"height": h, "parent": blk.parent_root.hex(), "proposer": prop,
                        "reward": blk.reward, "txs": [], "new_root": "", "time": blk.time}
            signers = setA if h < K else setA        # WRONG: old set signs post-transition too
            src.apply_block(blk)
            cs.put(h, bid, blk_dict, _precommit_cert(h, bid, signers))
        src.close()
        fresh = Node(os.path.join(d, "f.db"), {v[0]: 100 for v in setA}, reg, policy=policy)
        fresh.genesis(genesis)
        fresh.set_validator_set(K, {v[0]: 100 for v in setB})
        applied = finality.sync_from_dicts(fresh, cs.get_range(1, 29), reg)
        self.assertEqual(applied, K - 1, "must stop at the transition: old set can't certify new-set heights")
        fresh.close(); cs.close()


class TestSyncWireHandlers(unittest.TestCase):
    """Exercise the live wire handlers (_on_sync) in-process: status -> get_blocks (served from a
    populated cert store) -> blocks (applied by a behind node). This covers the networked catch-up
    code paths deterministically, without asyncio-timing flakiness."""
    def _cv(self, d, name, vals, policy):
        stakes = {v[0]: 100 for v in vals}
        nd = Node(os.path.join(d, name), stakes, reg, policy=policy)
        return nd, stakes

    def test_status_get_blocks_then_apply(self):
        async def run():
            d = tempfile.mkdtemp(); vals = _mk_vals(4)
            policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
            # SERVER: build a 60-block chain + certstore, attach to a server validator
            cs_path, src_root, genesis, gs, _, _ = _build_chain(d, vals, 60, policy)
            srv_nd, stakes = self._cv(d, "srv.db", vals, policy); srv_nd.genesis(genesis)
            # fast-forward srv node to the source height by syncing from its own certstore,
            # so get_blocks is served from a node that actually holds the history
            cs = CertStore(cs_path)
            finality.sync_from_dicts(srv_nd, cs.get_range(1, 60), reg)
            srv = ConsensusValidator(srv_nd, vals[0][0], vals[0][1], vals[0][2], stakes,
                                     "127.0.0.1", 0, [], reg, serve_sync=False)
            srv.certstore = cs                       # serve from the built store

            # status handler records the peer's height PER CONNECTION (V-039) ...
            qp = asyncio.Queue(); srv.peers["peer"] = (None, qp)
            await srv._on_sync({"t": "status", "h": 60}, qp)
            self.assertEqual(srv._best_peer_h(), 60)
            # ... and forgets it when that connection goes away
            del srv.peers["peer"]
            self.assertEqual(srv._best_peer_h(), 0)

            # get_blocks is served into a fake queue
            q = asyncio.Queue()
            await srv._on_sync({"t": "get_blocks", "frm": 1, "to": 50}, q)
            reply = q.get_nowait(); q.sync_inflight = 0     # (the writer task does this on delivery)
            self.assertEqual(reply["t"], "blocks")
            self.assertEqual(len(reply["items"]), 50)
            self.assertEqual(srv.stats["sync_reqs_served"], 1)

            # BEHIND node applies the served range via the blocks handler
            beh_nd, _ = self._cv(d, "beh.db", vals, policy); beh_nd.genesis(genesis)
            beh = ConsensusValidator(beh_nd, vals[1][0], vals[1][1], vals[1][2], stakes,
                                     "127.0.0.1", 0, [], reg, serve_sync=False)
            await beh._on_sync(reply, None)
            self.assertEqual(beh_nd.height(), 50)
            self.assertEqual(beh.stats["synced_blocks"], 50)
            # a second range finishes catch-up
            await beh._on_sync({"t": "get_blocks", "frm": 51, "to": 60}, q)  # no certstore -> no reply
            await srv._on_sync({"t": "get_blocks", "frm": 51, "to": 60}, q)
            await beh._on_sync(q.get_nowait(), None)
            self.assertEqual(beh_nd.height(), 60)
            self.assertEqual(beh_nd.stored_root(), src_root)
            srv_nd.close(); beh_nd.close(); cs.close()
        asyncio.run(run())

    def test_sync_reply_bounds_and_throttle(self):
        """V-039: one outstanding reply per connection, and replies capped in bytes."""
        async def run():
            d = tempfile.mkdtemp(); vals = _mk_vals(4)
            policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
            cs_path, _, genesis, gs, _, _ = _build_chain(d, vals, 60, policy)
            nd, stakes = self._cv(d, "s.db", vals, policy); nd.genesis(genesis)
            cs = CertStore(cs_path); finality.sync_from_dicts(nd, cs.get_range(1, 60), reg)
            srv = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes,
                                     "127.0.0.1", 0, [], reg, serve_sync=False)
            srv.certstore = cs
            q = asyncio.Queue()
            for _ in range(50):                          # attacker: many requests, never reads
                await srv._on_sync({"t": "get_blocks", "frm": 1, "to": 200}, q)
            self.assertEqual(q.qsize(), 1, "at most one outstanding sync reply per connection")
            self.assertEqual(srv.stats["sync_throttled"], 49)
            # byte cap: a small cap still yields a contiguous, non-empty prefix
            srv.MAX_SYNC_BYTES = 3 * len(json.dumps(cs.get_range(1, 1)[0]))
            q2 = asyncio.Queue()
            await srv._on_sync({"t": "get_blocks", "frm": 1, "to": 60}, q2)
            items = q2.get_nowait()["items"]
            self.assertTrue(1 <= len(items) <= 3)
            self.assertEqual([it["height"] for it in items], list(range(1, len(items) + 1)))
            nd.close(); cs.close()
        asyncio.run(run())

    def test_lagging_peer_served_and_synced_blocks_persisted(self):
        """V-038: a peer still voting at a height we committed gets that commit; V-040: the blocks it
        applies are written to ITS certstore, so it can serve them onward."""
        async def run():
            d = tempfile.mkdtemp(); vals = _mk_vals(4)
            policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
            cs_path, src_root, genesis, gs, _, _ = _build_chain(d, vals, 5, policy)
            nd, stakes = self._cv(d, "a.db", vals, policy); nd.genesis(genesis)
            cs = CertStore(cs_path); finality.sync_from_dicts(nd, cs.get_range(1, 5), reg)
            ahead = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes,
                                       "127.0.0.1", 0, [], reg, serve_sync=False)
            ahead.certstore = cs
            q = asyncio.Queue()
            ahead._serve_lagging(q, 5)                   # peer voting at h=5; we committed 5
            ahead._serve_lagging(q, 5)                   # rate-limited duplicate
            self.assertEqual(q.qsize(), 1)
            reply = q.get_nowait()
            self.assertEqual([it["height"] for it in reply["items"]], [5])
            # the lagging peer (at height 4) applies it and persists it
            bnd, _ = self._cv(d, "b.db", vals, policy); bnd.genesis(genesis)
            finality.sync_from_dicts(bnd, cs.get_range(1, 4), reg)
            beh = ConsensusValidator(bnd, vals[1][0], vals[1][1], vals[1][2], stakes,
                                     "127.0.0.1", 0, [], reg, serve_sync=False)
            beh.certstore = CertStore(os.path.join(d, "b.certs"))
            await beh._on_sync(reply, None)
            self.assertEqual(bnd.height(), 5)
            self.assertEqual(bnd.stored_root(), src_root)
            self.assertIsNotNone(beh.certstore.get(5), "synced block must be persisted (V-040)")
            nd.close(); bnd.close(); cs.close(); beh.certstore.close()
        asyncio.run(run())

    def test_equivocator_vote_not_lost_from_certificate(self):
        """V-042: an equivocator's conflicting precommit must not overwrite the one that counted
        toward the quorum, and the cert must come from the round that reached > 2/3."""
        d = tempfile.mkdtemp(); vals = _mk_vals(4)
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        nd, stakes = self._cv(d, "e.db", vals, policy)
        cv = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes,
                                "127.0.0.1", 0, [], reg, serve_sync=False)
        A, B = "aa" * 12, "bb" * 12
        mk = lambda r, v, b: {"t": "vote", "h": 1, "r": r, "s": PRECOMMIT, "b": b, "v": v}
        names = [v[0] for v in vals]
        # quorum for A in round 0 = v0, v1, v2(equivocator); then v2 also precommits B in round 0
        for v in names[:3]: cv.signed_pc[(0, v, A)] = mk(0, v, A)
        cv.signed_pc[(0, names[2], B)] = mk(0, names[2], B)
        cert = cv._finality_cert(A)
        self.assertEqual(sorted(m["v"] for m in cert), sorted(names[:3]), "equivocator's A-vote retained")
        # a round that did NOT reach quorum is skipped in favour of one that did
        cv.signed_pc.clear()
        cv.signed_pc[(0, names[0], A)] = mk(0, names[0], A)            # round 0: 1/4
        for v in names[:3]: cv.signed_pc[(2, v, A)] = mk(2, v, A)      # round 2: 3/4
        self.assertEqual({m["r"] for m in cv._finality_cert(A)}, {2})
        self.assertEqual(cv._finality_cert(B), [])
        nd.close()

    def test_oversized_certificate_bounded(self):
        """V-041: a certificate repeating one forged vote costs at most one signature check, and
        an oversized certificate is rejected outright."""
        d = tempfile.mkdtemp(); vals = _mk_vals(4)
        policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
        cs_path, _, genesis, gs, _, _ = _build_chain(d, vals, 1, policy)
        cs = CertStore(cs_path); row = cs.get(1)
        stakes = {v[0]: 100 for v in vals}
        forged = dict(row["cert"][0]); forged["sig"] = "00" * 2420
        calls = {"n": 0}
        class CountingReg:
            def verify(self, *a):
                calls["n"] += 1; return reg.verify(*a)
        self.assertFalse(finality.verify_finality_cert(1, row["bid"], [forged] * 8, stakes, CountingReg()))
        self.assertEqual(calls["n"], 1)
        self.assertFalse(finality.verify_finality_cert(1, row["bid"], [forged] * 9, stakes, CountingReg()))
        self.assertEqual(calls["n"], 1, "oversized certificate rejected before any verification")
        self.assertTrue(finality.verify_finality_cert(1, row["bid"], row["cert"], stakes, reg))
        cs.close()

    def test_blocks_handler_rejects_unverifiable(self):
        async def run():
            d = tempfile.mkdtemp(); vals = _mk_vals(4)
            policy = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
            cs_path, _, genesis, gs, _, _ = _build_chain(d, vals, 10, policy,
                                                         cert_signers=vals[:1])  # 1/4 -> sub-quorum
            cs = CertStore(cs_path)
            nd, stakes = self._cv(d, "b.db", vals, policy); nd.genesis(genesis)
            cv = ConsensusValidator(nd, vals[0][0], vals[0][1], vals[0][2], stakes,
                                    "127.0.0.1", 0, [], reg, serve_sync=False)
            await cv._on_sync({"t": "blocks", "items": cs.get_range(1, 10)}, None)
            self.assertEqual(nd.height(), 0)
            self.assertEqual(cv.stats["sync_rejects"], 1)
            nd.close(); cs.close()
        asyncio.run(run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
