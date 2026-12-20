"""
proto.test_certstore — compact certificate storage, thinning, pruned and archive nodes.
Run: python -m proto.test_certstore

Before: every certificate was stored as JSON with each vote's key and signature in hex (about
7.6 KB a vote, 0.77 MB a block at 100 validators), and nothing in the node program pruned it.
Now: rows are stored in a binary form with keys and addresses written once (proto.certstore), the
node's own certificates are reduced to a minimal quorum once they are old, and a pruned node keeps
the newest blocks plus its checkpoints, while an archive node keeps everything. Peers receive the
same bytes as before.
"""
import asyncio, json, os, shutil, sqlite3, tempfile, unittest
from . import certstore as C
from . import finality
from . import transport as T
from .bft_net import ConsensusValidator, build_blocks_frame, vote_bytes
from .certstore import CertStore, minimal_quorum
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, PRECOMMIT
from .finality import verify_finality_cert
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .test_live_sync import _mk_vals, _build_chain

reg = SuiteRegistry()
POLICY = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
CHAIN = "cd" * 32


def _cert(h, bid, signers, keys=None, rnd=0, t=False):
    """Real precommits. `keys`: {account: (consensus pk, sk)} for validators that sign with one."""
    out = []
    for a, pk, sk in signers:
        k = (keys or {}).get(a)
        spk, ssk, sv = (k[0], k[1], a) if k else (pk, sk, None)
        m = {"h": h, "r": rnd, "s": PRECOMMIT, "b": bid, "v": a, "pk": spk.hex(),
             "sig": reg.sign(SUITE, "vote", ssk, vote_bytes(h, rnd, PRECOMMIT, bid, CHAIN, sv)).hex()}
        out.append({"t": "vote", **m} if t else m)
    return out


def _blk(h, vals, commit=None):
    b = {"height": h, "parent": os.urandom(32).hex(), "proposer": vals[h % len(vals)][0], "reward": 7,
         "txs": [{"frm": vals[0][0], "to": vals[1][0], "amount": 5, "nonce": h, "fee": 1, "suite": SUITE,
                  "pk": vals[0][1].hex(), "sig": os.urandom(2420).hex()}], "new_root": "", "time": 1_767_225_600 + h}
    if commit: b["commit"] = commit
    return b


def _legacy(path, rows):
    """A certificate store as older versions wrote it: JSON rows, no other tables."""
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE certs(height INTEGER PRIMARY KEY, bid TEXT NOT NULL, blk BLOB NOT NULL, cert BLOB NOT NULL)")
    for h, bid, b, c in rows:
        db.execute("INSERT INTO certs VALUES(?,?,?,?)", (h, bid, json.dumps(b).encode(), json.dumps(c).encode()))
    db.commit(); db.close()


class TestCodec(unittest.TestCase):
    def test_round_trip_is_exact(self):
        vals = [{"a": 1}, [], {}, "", "0", "00", "0a", "AB", "ab cd", "abc", "ff" * 40, "é", "crn1xyz" * 5,
                0, 1, -1, 2 ** 70, -(2 ** 70), 127, 128, True, False, None, 1.5, [True, 1, "1"],
                {"pk": "00" * 1312, "v": "crn1" + "q" * 40, "frm": "AB" * 20, "proposer": "x", "zz-unknown": {"b": "ab" * 32}},
                {"b": "ab" * 32, "c": ["ab" * 32, "ab" * 32, "AB" * 32, "ab" * 31]}]
        ids = {}
        def intern(e): return ids.setdefault(e, len(ids))
        rev = lambda i: {v: k for k, v in ids.items()}[i]
        for v in vals:
            for it in (None, intern):
                blob = C.encode(v, it)
                back = C.decode(blob, rev)
                self.assertEqual(json.dumps(back), json.dumps(v), v)
                self.assertEqual(type(back), type(v))
        self.assertEqual(list(C.decode(C.encode({"z": 1, "a": 2, "h": 3})).keys()), ["z", "a", "h"])
        self.assertIs(C.decode(C.encode([True]))[0], True)

    def test_old_json_rows_still_decode(self):
        self.assertEqual(C.decode(b'{"a": [1, "ab"]}'), {"a": [1, "ab"]})
        self.assertEqual(C.wire_json(b'[1, 2]', None), b'[1, 2]')


class TestStore(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.vals = _mk_vals(7)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def _rows(self, n, start=1, t=False):
        rows = []
        for h in range(start, start + n):
            bid = os.urandom(32).hex()
            com = _cert(h - 2, os.urandom(32).hex(), self.vals[:5]) if h % 3 == 0 else None
            rows.append((h, bid, _blk(h, self.vals, com), _cert(h, bid, self.vals, t=t)))
        return rows

    def test_same_values_same_sync_reply_and_smaller(self):
        rows = self._rows(12, t=True)
        old_p, new_p = os.path.join(self.d, "old"), os.path.join(self.d, "new")
        _legacy(old_p, rows)
        cs = CertStore(new_p); cs.put_many(rows[:6])
        for r in rows[6:]: cs.put(*r)
        for h, bid, b, c in rows:
            g = cs.get(h)
            self.assertEqual((g["bid"], json.dumps(g["blk"]), json.dumps(g["cert"])), (bid, json.dumps(b), json.dumps(c)))
        self.assertEqual([r["height"] for r in cs.get_range(3, 8)], list(range(3, 9)))
        odb = sqlite3.connect(old_p)
        for a, b in ((1, 12), (4, 9), (12, 12)):
            fo, no = build_blocks_frame(odb, a, b, 1 << 30, rid=5)
            fn, nn = build_blocks_frame(cs.db, a, b, 1 << 30, rid=5)
            self.assertEqual((fo.raw, no), (fn.raw, nn), "peers get the same bytes as before")
        fo, no = build_blocks_frame(odb, 1, 12, 200_000); fn, nn = build_blocks_frame(cs.db, 1, 12, 200_000)
        self.assertEqual((fo.raw, no), (fn.raw, nn), "the byte cap cuts at the same block")
        # keys and addresses are stored once: 7 validators' keys + addresses
        self.assertEqual(cs.db.execute("SELECT COUNT(*) FROM ivals").fetchone()[0], 14)
        old_c = sum(len(r[0]) for r in odb.execute("SELECT cert FROM certs"))
        new_c = sum(len(r[0]) for r in cs.db.execute("SELECT cert FROM certs"))
        print(f"    certificate column: {old_c:,} B as JSON -> {new_c:,} B compact (x{old_c / new_c:.2f})")
        self.assertGreater(old_c / new_c, 2.9)
        odb.close(); cs.close()

    def test_verification_still_uses_the_key_in_force(self):
        """V-094: a vote signed with a registered consensus key verifies only against that key, after a
        round trip through the store as before."""
        ck = {a: reg.get(SUITE).keygen() for a, _pk, _sk in self.vals[:5]}
        stakes = {a: 100 for a, _pk, _sk in self.vals}
        keys = {a: address(SUITE, pk) for a, (pk, _sk) in ck.items()}
        bid = os.urandom(32).hex(); cert = _cert(9, bid, self.vals, keys=ck)
        cs = CertStore(os.path.join(self.d, "k")); cs.put(9, bid, _blk(9, self.vals), cert)
        got = CertStore(cs.path).get(9)["cert"]
        self.assertEqual(got, cert)
        self.assertTrue(verify_finality_cert(9, bid, got, stakes, reg, CHAIN, keys))
        self.assertFalse(verify_finality_cert(9, bid, got, stakes, reg, CHAIN, None), "account keys are not in force")
        other = dict(keys); other.update({a: address(SUITE, reg.get(SUITE).keygen()[0]) for a in list(keys)[:3]})
        self.assertFalse(verify_finality_cert(9, bid, got, stakes, reg, CHAIN, other), "rotated keys")
        cs.close()

    def test_migration_of_an_old_store(self):
        rows = self._rows(40, t=True)
        rows[5][3].append({"t": "vote", "h": 1, "junk": "AB"})        # pre-V-070 rows kept anything
        p = os.path.join(self.d, "chain.db.certs"); _legacy(p, rows)
        odb = sqlite3.connect(p); before = build_blocks_frame(odb, 1, 40, 1 << 30)[0].raw; odb.close()
        # interrupted after the first batch: reads work meanwhile, the next open finishes
        real = CertStore._txn; calls = []
        def boom(self, *a):
            calls.append(1)
            if len(calls) > 1: raise sqlite3.OperationalError("disk I/O error")
            return real(self, *a)
        CertStore._txn = boom
        try:
            with self.assertRaises(sqlite3.OperationalError): CertStore(p, migrate=False).migrate(batch=16)
        finally:
            CertStore._txn = real
        cs = CertStore(p, migrate=False)
        self.assertEqual(sum(C.is_compact(c) for (c,) in cs.db.execute("SELECT cert FROM certs")), 16)
        self.assertEqual(json.dumps(cs.get(30)["cert"]), json.dumps(rows[29][3]), "mixed store reads both forms")
        cs.close()
        cs = CertStore(p)
        self.assertEqual(cs.migrated, 24)
        self.assertTrue(all(C.is_compact(b) and C.is_compact(c) for b, c in cs.db.execute("SELECT blk, cert FROM certs")))
        self.assertEqual(build_blocks_frame(cs.db, 1, 40, 1 << 30)[0].raw, before, "same reply after migration")
        # rows an older version wrote are never thinned (their votes may not all have been checked)
        stakes = {a: 100 for a, _pk, _sk in self.vals}
        self.assertEqual(cs.thin(40, lambda h: stakes, 100), 0)
        cs.put_many(self._rows(3, start=41))
        self.assertEqual(cs.thin(43, lambda h: stakes, 100), 3)
        self.assertEqual(CertStore(p).migrated, 0)
        cs.close()

    def test_thinning_keeps_a_valid_minimal_quorum(self):
        stakes = {a: 100 for a, _pk, _sk in self.vals}
        stakes[self.vals[6][0]] = 400                                  # one large validator
        rows = self._rows(6)
        rows[2] = (3, rows[2][1], rows[2][2], rows[2][3][:4])          # 4 of 7 small ones: below quorum
        cs = CertStore(os.path.join(self.d, "t")); cs.put_many(rows)
        self.assertEqual(cs.thin(4, lambda h: stakes, 2), 2)           # resumes where it stopped
        self.assertEqual(cs.thin(4, lambda h: stakes, 10), 1)          # height 3 left as it was
        self.assertEqual(cs.thin(6, lambda h: stakes, 10), 2)
        for h, bid, _b, c in rows:
            got = cs.get(h)["cert"]
            if h == 3:
                self.assertEqual(got, c); continue
            # 400 + 100 * 3 = 700 > 2/3 of 1000: the large one and the three smallest addresses
            self.assertEqual([m["v"] for m in got], sorted([self.vals[6][0]] + sorted(a for a, _p, _s in self.vals[:6])[:3]))
            self.assertTrue(verify_finality_cert(h, bid, got, stakes, reg, CHAIN))
        self.assertIsNone(minimal_quorum(1, rows[0][1], rows[0][3], {"someone": 1}))
        mixed = rows[0][3][:2] + _cert(1, rows[0][1], self.vals[2:], rnd=1)
        self.assertEqual({m["r"] for m in minimal_quorum(1, rows[0][1], mixed, stakes)}, {1}, "one round only")
        cs.close()

    def test_prune_keeps_checkpoints_and_steps(self):
        cs = CertStore(os.path.join(self.d, "p"))
        cs.put_many([(h, "%064x" % h, {"height": h}, []) for h in range(1, 101)])
        self.assertEqual(cs.prune_below(60, keep=[10, 20, 70], limit=25), 25)
        self.assertEqual(cs.span(), (10, 100))
        self.assertEqual(cs.prune_below(60, keep=[10, 20, 70]), 32)
        self.assertEqual([h for (h,) in cs.db.execute("SELECT height FROM certs WHERE height < 60")], [10, 20])
        self.assertEqual(cs.bid(10), "%064x" % 10)
        cs.close()


def _node(d, name, vals, genesis):
    nd = Node(os.path.join(d, name + ".db"), {v[0]: 100 for v in vals}, reg, policy=POLICY); nd.genesis(genesis)
    return nd


class TestPrunedServing(unittest.TestCase):
    """Unit level: what a pruned node advertises and answers; upkeep in pruned and archive mode."""
    def _server(self, d, retain, n=60, checkpoints=None):
        vals = _mk_vals(4)
        cs_path, _root, genesis, _gs, _a, _b = _build_chain(d, vals, n, POLICY)
        nd = _node(d, f"s{retain}", vals, genesis)
        cs = CertStore(cs_path); finality.sync_from_dicts(nd, cs.get_range(1, n), reg); cs.close()
        shutil.copyfile(cs_path, nd.path + ".certs")
        if checkpoints: nd.checkpoints = checkpoints
        me = _mk_vals(1)[0]
        cv = ConsensusValidator(nd, me[0], me[1], me[2], {v[0]: 100 for v in vals}, "127.0.0.1", 0, [], reg,
                                cert_retain=retain)
        return cv

    def test_pruned_node_refuses_old_ranges_at_once_and_serves_its_window(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._server(d, 20, checkpoints={5: "0" * 64})
            cv.PRUNE_BATCH = 1000; cv.THIN_AGE = 10
            cv._store_upkeep(60)
            hs = [h for (h,) in cv.certstore.db.execute("SELECT height FROM certs ORDER BY height")]
            self.assertEqual(hs, [5] + list(range(41, 61)), "window + checkpoint row")
            self.assertEqual(cv._status_msg()["lo"], 41, "the checkpoint row is not advertised as a range")
            def ask(frm, to):
                q = asyncio.Queue(); q.status_h = 0
                asyncio.run(cv._serve_request(q, {"t": "get_blocks", "frm": frm, "to": to, "rid": 3}))
                return q.get_nowait()
            m = ask(5, 9)
            self.assertEqual((m["t"], m["rid"], m["nohist"]), ("busy", 3, True))
            cv._lo_cache = (float("inf"), 1)                          # a stale advertisement: still refused
            m = ask(30, 35)
            self.assertEqual((m["t"], m["nohist"]), ("busy", True))
            cv._lo_cache = (0.0, 1); cv.cert_retain = None            # (rows gone since the last status)
            m = ask(30, 35)
            self.assertEqual((m["t"], m["nohist"]), ("busy", True), "a reply with nothing in it is a refusal")
            cv.cert_retain = 20
            items = json.loads(ask(41, 60).raw)["items"]
            self.assertEqual([it["height"] for it in items], list(range(41, 61)))
            # thinned (heights <= 50): 3 of 4 equal validators; the newest keep all 4
            self.assertEqual([len(it["cert"]) for it in items], [3] * 10 + [4] * 10)
            stakes = cv.node.validator_set_at(41)
            from .evidence import block_id
            from .p2p import block_from_dict
            for it in items:
                self.assertTrue(verify_finality_cert(it["height"], block_id(block_from_dict(it["blk"])), it["cert"], stakes, reg))
            self.assertGreaterEqual(cv.stats.get("sync_nohist", 0), 3)
            cv.certstore.close(); cv.node.close()

    def test_checkpoint_startup_check_on_a_pruned_store(self):
        """The rows at checkpoints survive pruning, so the start-up check still confirms them, and
        still refuses a chain that contradicts one."""
        from . import cairn_node as CN
        with tempfile.TemporaryDirectory() as d:
            cv = self._server(d, 20)
            real = {h: cv.certstore.bid(h) for h in (5, 12)}
            cv.node.checkpoints = {5: real[5]}
            cv.PRUNE_BATCH = 1000; cv._store_upkeep(60)
            self.assertEqual(cv.certstore.span()[0], 5)
            path = cv.node.path; nd = cv.node; cv.certstore.close()
            self.assertEqual(CN.checkpoint_startup_check(nd, {5: real[5]}, path + ".certs"), [])
            with self.assertRaises(CN.NodeError):
                CN.checkpoint_startup_check(nd, {5: real[12]}, path + ".certs")
            self.assertEqual(CN.checkpoint_startup_check(nd, {12: real[12]}, path + ".certs"), [12],
                             "a checkpoint added after its block was pruned cannot be confirmed")
            nd.close()

    def test_archive_keeps_everything(self):
        with tempfile.TemporaryDirectory() as d:
            cv = self._server(d, None)
            cv.THIN_AGE = 10
            for tip in range(10, 61, 10): cv._store_upkeep(tip)
            self.assertEqual(cv.certstore.span(), (1, 60)); self.assertEqual(cv.certstore.count(), 60)
            self.assertEqual(cv._status_msg()["lo"], 1)
            self.assertEqual(cv.stats.get("cert_pruned", 0), 0)
            self.assertEqual(cv.stats.get("cert_thinned"), 50)
            cv.certstore.close(); cv.node.close()

    def test_commit_record_from_a_thinned_store_still_has_a_quorum(self):
        """After a restart a commit record falls back to the stored certificate (V-030): still > 2/3."""
        with tempfile.TemporaryDirectory() as d:
            cv = self._server(d, None)
            cv.THIN_AGE = 1; cv._store_upkeep(60)
            row = cv.certstore.get(50)
            self.assertEqual(len(row["cert"]), 3)
            stakes = cv.node.validator_set_at(50)
            self.assertGreater(sum(stakes[m["v"]] for m in row["cert"]) * 3, sum(stakes.values()) * 2)
            cv.certstore.close(); cv.node.close()


class TestNodeSettings(unittest.TestCase):
    def test_history_setting(self):
        from .cairn_node import history_setting, NodeError, MIN_KEEP_BLOCKS
        from .admission import AdmissionParams
        adm_nd = type("N", (), {"admission": AdmissionParams(unbond_delay=362_880, epoch=720, delay=2,
                                                             evidence_max_age=362_158)})()
        plain = type("N", (), {"admission": None})()
        self.assertEqual(history_setting({}, adm_nd), 362_880, "default: the weak-subjectivity window")
        self.assertIsNone(history_setting({}, plain), "no window without admission: keep everything")
        self.assertIsNone(history_setting({"archive": True}, adm_nd))
        self.assertEqual(history_setting({"prune_keep_blocks": 5000}, adm_nd), 5000)
        for bad in ({"archive": "yes"}, {"prune_keep_blocks": MIN_KEEP_BLOCKS - 1}, {"prune_keep_blocks": 1.5},
                    {"archive": True, "prune_keep_blocks": 5000}):
            with self.assertRaises(NodeError): history_setting(bad, adm_nd)


# live: ports 9800-9899 (fixed range for this suite)
PORTS = (9811, 9812, 9813, 9814)


class TestLivePrunedNetwork(unittest.TestCase):
    def test_new_node_redirected_from_pruned_peers_to_the_archive_and_recent_sync_from_pruned(self):
        N, KEEP = 400, 100

        async def run(d):
            vals = _mk_vals(4)
            cs_path, root, genesis, _gs, _a, _b = _build_chain(d, vals, N, POLICY)
            src = CertStore(cs_path); cp_bid = src.bid(50); src.close()

            def node(name, port, boot, upto, retain=None):
                nd = _node(d, name, vals, genesis)
                if upto:
                    shutil.copyfile(cs_path, nd.path + ".certs")
                    cs = CertStore(nd.path + ".certs"); finality.sync_from_dicts(nd, cs.get_range(1, upto), reg)
                    if upto < N: cs.db.execute("DELETE FROM certs WHERE height > ?", (upto,)); cs.db.commit()
                    if retain: cs.prune_below(N - retain + 1, keep=[50])
                    cs.close()
                nd.checkpoints = {50: cp_bid}
                me = _mk_vals(1)[0]; cert, key, _fp = T.generate_self_signed(name)
                t = {"mode": "open", "cert": cert, "key": key, "network": "certs-test", "allow_local_addrs": True,
                     "local_groups": True}
                return ConsensusValidator(nd, me[0], me[1], me[2], {v[0]: 100 for v in vals}, "127.0.0.1", port,
                                          boot, reg, tls=t, cert_retain=retain)

            p_arch, p_pr1, p_pr2, p_j = PORTS
            arch = node("arch", p_arch, [("127.0.0.1", p_pr2)], N)
            pr1 = node("pr1", p_pr1, [("127.0.0.1", p_pr2)], N, KEEP)
            pr2 = node("pr2", p_pr2, [("127.0.0.1", p_pr1)], N, KEEP)
            # pr1 advertises history it no longer has (as after pruning since its last status): asked
            # for it, it must refuse at once so the new node moves on to the archive node
            real = pr1._status_msg
            pr1._status_msg = lambda: {**real(), "lo": 1}
            j = node("j", p_j, [("127.0.0.1", p_pr1)], 0)
            servers = (arch, pr1, pr2)
            tasks = {c: asyncio.create_task(c.serve(200)) for c in servers}
            await asyncio.sleep(2)
            tasks[j] = asyncio.create_task(j.serve(200))
            loop = asyncio.get_running_loop(); t0 = loop.time()
            # phase 1: a new node from genesis; its only seed is a pruned node
            while j.node.height() < N and loop.time() - t0 < 100:
                await asyncio.sleep(0.5)
            out = {"j": j.node.height(), "j_root": j.node.stored_root() == root,
                   "nohist": pr1.stats.get("sync_nohist", 0), "arch_served": arch.stats.get("sync_reqs_served", 0),
                   "j_span": j.certstore.span(), "j_count": j.certstore.count(),
                   "pr_rows": [h for (h,) in pr2.certstore.db.execute("SELECT height FROM certs ORDER BY height")],
                   "arch_count": arch.certstore.count()}
            stakes = {v[0]: 100 for v in vals}
            from .evidence import block_id
            from .p2p import block_from_dict
            bad = 0
            for it in j.certstore.get_range(1, N):
                if not verify_finality_cert(it["height"], block_id(block_from_dict(it["blk"])), it["cert"], stakes, reg):
                    bad += 1
            out["j_bad"] = bad
            out["j_thin"] = sum(1 for it in j.certstore.get_range(1, N) if len(it["cert"]) == 3)
            # phase 2: only the pruned nodes run; a node offline for less than their window catches up
            for c in (arch, j): c._stop_evt.set()
            await asyncio.gather(tasks.pop(arch), tasks.pop(j), return_exceptions=True)
            before = pr1.stats.get("sync_reqs_served", 0) + pr2.stats.get("sync_reqs_served", 0)
            k = node("k", 0, [("127.0.0.1", p_pr1), ("127.0.0.1", p_pr2)], N - KEEP + 30)
            tasks[k] = asyncio.create_task(k.serve(200)); t0 = loop.time()
            while k.node.height() < N and loop.time() - t0 < 60:
                await asyncio.sleep(0.5)
            out.update({"k": k.node.height(), "k_root": k.node.stored_root() == root,
                        "pr_served": pr1.stats.get("sync_reqs_served", 0) + pr2.stats.get("sync_reqs_served", 0) - before})
            for c in tasks: c._stop_evt.set()
            await asyncio.gather(*tasks.values(), return_exceptions=True)
            for c in (*servers, j, k):
                if c.certstore is not None: c.certstore.close()
                c.node.close()
            return out

        d = tempfile.mkdtemp()
        try:
            out = asyncio.run(run(d))
        finally:
            shutil.rmtree(d, ignore_errors=True)
        print(f"    {out | {'pr_rows': f'{len(out['pr_rows'])} rows'}}")
        self.assertEqual((out["j"], out["k"]), (N, N)); self.assertTrue(out["j_root"] and out["k_root"])
        self.assertGreaterEqual(out["nohist"], 1, "the pruned node refused the old range")
        self.assertGreater(out["arch_served"], 0, "the archive node served it")
        self.assertGreater(out["pr_served"], 0, "the pruned nodes served the node offline inside their window")
        self.assertEqual((out["j_span"], out["j_count"], out["j_bad"]), ((1, N), N, 0), "the new node can serve it all again")
        self.assertGreater(out["j_thin"], 0, "synced certificates stored as a minimal quorum")
        self.assertEqual(out["pr_rows"], [50] + list(range(N - KEEP + 1, N + 1)))
        self.assertEqual(out["arch_count"], N)


if __name__ == "__main__":
    unittest.main(verbosity=2)
