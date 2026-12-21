"""
proto.test_attack_classes — fixes from the review of Cairn against the historical record of crypto
exploits (audit/SECURITY_REVIEW_HISTORICAL_ATTACKS.md, V-064 .. V-098).
Run: python -m proto.test_attack_classes

Each test sends the input the review found, or checks the rule that stops it:
- V-064 wrong-typed fields: a tx with "suite": true, a vote with a string round, malformed
  transactions and blocks are refused; a bad tx that is already in the pool is never proposed; the
  engine ignores non-integer rounds; the round timer survives an exception;
- V-065 a validator's lock survives a restart (rebuilt from its durable vote log);
- V-066 compressed frames are accepted only while we wait for a reply on that connection;
- V-067 a dialer must prove its key before we sign; unfinished handshakes are capped per IP and
  outbound dials have their own budget;
- V-068 zero-cost transactions from empty accounts are refused; blocks are filled by fee, with a
  per-sender share; V-069 a refused transaction sent again is refused from a memo, without rescanning;
- V-070 stored certificates are the verified quorum only, in strict form;
- V-071 a re-spaced copy of a vote is a duplicate and is not relayed;
- V-072 votes for far rounds or heights, and proposals outside the current/next height, are dropped;
- V-073 seeds are pinned to the identity in the network file;
- V-082 genesis entries are plain non-negative integers for small-letter addresses;
- V-084 wrong key or signature sizes fail before the library is called;
- V-088 a backup can be written where hard links are not supported (USB sticks);
- V-092 temporary copies of the TLS key are removed;
- V-098 the wallet re-reads amounts of 1,000 CRN and more.
"""
import asyncio, json, os, tempfile, unittest
from unittest import mock
from . import transport as T
from . import pqkex as PQ
from .bft import Engine, Vote, Proposal, PREVOTE, PRECOMMIT, PROPOSE
from .bft_net import ConsensusValidator
from .consensus_min import Tx, Block, sign_tx
from .evidence import SUITE, VOTE_KEYS, block_id, wire_vote_ok, wire_prop_ok
from .finality import canonical_cert
from .mempool import Mempool
from .monetary import PEB
from .node import Node
from .p2p import tx_to_dict, tx_from_dict, block_to_dict, block_from_dict
from .test_slashing import reg, K, OUT, W, _keys, _node, _vote
from .test_mempool import _Q, _cv, _msg, _relayed, _pay


def _raw(m, spaced=False):
    return json.dumps(m, separators=(", ", ": ") if spaced else (",", ":")).encode()


class TestWrongTypes(unittest.TestCase):                          # V-064
    def test_suite_true_refused_and_never_proposed(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n); F = _keys(1)[0]
                t = sign_tx(reg, Tx(F[0], F[0], 0, 1, 0, SUITE, F[1]), F[2], n.chain_id)
                bad = tx_to_dict(t); bad["suite"] = True
                m = {"t": "tx", "d": bad}
                await cv._on_msg(_raw(m), m)
                self.assertEqual(cv.stats.get("tx_malformed"), 1); self.assertEqual(len(cv.mempool), 0)
                self.assertEqual(_relayed(peer), 0)
                # had one got in anyway (a future code path), it is left out of the block, not a crash
                cv.mempool[(F[0], 1)] = Tx(F[0], F[0], 0, 1, 0, True, F[1], t.sig)
                good = _pay(K[1], OUT[0], 5, 1, n.chain_id); cv.mempool[(K[1][0], 1)] = good
                got = cv._select_txs()
                self.assertEqual([(x.frm, x.nonce) for x in got], [(K[1][0], 1)])
                block_id(Block(1, n.stored_root(), K[0][0], 0, got))          # encodes
        asyncio.run(go())

    def test_decoders_are_strict(self):
        t = sign_tx(reg, Tx(K[1][0], OUT[0], 5, 1, 0, SUITE, K[1][1]), K[1][2], "c")
        d = tx_to_dict(t)
        self.assertEqual(tx_to_dict(tx_from_dict(d)), d)
        bad = [("suite", True), ("amount", "5"), ("amount", 5.0), ("amount", -1), ("nonce", True),
               ("fee", 1 << 64), ("pk", d["pk"].upper()), ("pk", d["pk"][:-2] + " a"), ("sig", "0"),
               ("frm", 7), ("kind", ["transfer"])]
        for k, v in bad:
            with self.assertRaises(ValueError, msg=(k, v)): tx_from_dict({**d, k: v})
        with self.assertRaises(ValueError): tx_from_dict({**d, "extra": 1})
        with self.assertRaises(ValueError): tx_from_dict({k: v for k, v in d.items() if k != "fee"})
        with self.assertRaises(ValueError): tx_from_dict([d])
        b = block_to_dict(Block(3, b"\x01" * 48, K[0][0], 7, [t]))
        self.assertEqual(block_to_dict(block_from_dict(b)), b)
        for k, v in (("height", True), ("reward", "7"), ("txs", {}), ("parent", "XY"), ("commit", "x")):
            with self.assertRaises(ValueError, msg=k): block_from_dict({**b, k: v})
        with self.assertRaises(ValueError): block_from_dict({**b, "pad": "x"})

    def test_string_round_vote_refused_and_engine_unaffected(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                v = _vote(K[1], 1, 0, PRECOMMIT, "ab", n.chain_id); v["r"] = "x"
                await cv._on_msg(_raw(v), v)
                self.assertEqual(cv.stats.get("vote_malformed"), 1); self.assertEqual(_relayed(peer), 0)
        asyncio.run(go())
        stakes = {k[0]: W for k in K}
        e = Engine(K[0][0], 5, stakes, weighted=True); e.start_round(0)
        e.on_vote(Vote(5, "x", PRECOMMIT, "zz", K[3][0]))       # the input that broke every tally
        for k in K[:3]: e.on_vote(Vote(5, 0, PRECOMMIT, "B", k[0]))
        self.assertEqual(e.decision, "B")

    def test_shape_checks(self):
        v = _vote(K[1], 1, 0, PREVOTE, "ab", "c")
        self.assertTrue(wire_vote_ok({**v, "t": "vote"}))
        for k, x in (("h", True), ("r", "0"), ("r", -1), ("s", "commit"), ("b", 5), ("pk", "AB"), ("sig", 1)):
            self.assertFalse(wire_vote_ok({**v, k: x}), k)
        self.assertFalse(wire_vote_ok({**v, "pad": "x"}))
        p = {"t": "prop", "r": 0, "bid": "ab", "blk": {}, "v": K[0][0], "vr": -1, "pk": "00", "sig": "00"}
        self.assertTrue(wire_prop_ok(p))
        self.assertFalse(wire_prop_ok({**p, "vr": "0"})); self.assertFalse(wire_prop_ok({**p, "r": None}))
        self.assertFalse(wire_prop_ok({**p, "qc": {"h": 1, "r": 0, "bh": "ab", "vset": "x", "voters": [[1]]}}))
        self.assertFalse(wire_prop_ok({**p, "extra": 1}))

    def test_round_timer_survives_an_exception(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n)
                class Boom:
                    decision = None; step = PROPOSE; height = 1; round = 0
                    def on_timeout(self, s): raise RuntimeError("bad input reached the timer")
                cv.engine = Boom(); cv.running = True; cv.round_deadline = 0
                with mock.patch("builtins.print"):
                    task = asyncio.create_task(cv._timeout_loop())
                    await asyncio.sleep(0.5)
                    self.assertFalse(task.done(), "the timer task must keep running")
                    self.assertGreaterEqual(cv.stats.get("timeout_loop_errors", 0), 1)
                    cv.running = False; await asyncio.wait_for(task, 2)
        asyncio.run(go())


class TestLockAcrossRestart(unittest.TestCase):                   # V-065
    def test_lock_rebuilt_from_vote_log(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d)
                cv, _p = _cv(n)
                cv.guard.record(1, 0, PRECOMMIT, "B")                # we precommitted B, then "crashed"
                cv2, _p2 = _cv(n)                                    # restart: the log is re-read
                cv2._start_height()
                e = cv2.engine
                self.assertEqual((e.locked_value, e.locked_round), ("B", 0))
                self.assertEqual(cv2.stats.get("lock_restored"), 1)
                e.round, e.step = 1, PROPOSE
                e._enter_prevote_on_proposal(Proposal(1, 1, "C", e.proposer(1), -1, None))
                votes = [o for o in e.outbox if isinstance(o, Vote) and o.step == PREVOTE and o.round == 1]
                self.assertEqual(votes[-1].block_hash, None, "locked on B: no prevote for C without a QC")
        asyncio.run(go())


class TestNetworkLimits(unittest.TestCase):
    def test_compressed_frames_only_as_replies(self):              # V-066
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); cv, peer = _cv(n); other = _Q()
            self.assertFalse(cv._awaits_reply(peer))
            cv._reqs["r1"] = {"q": peer, "frm": 1, "to": 2, "addr": None}
            self.assertTrue(cv._awaits_reply(peer)); self.assertFalse(cv._awaits_reply(other))

    def _fake_io(self, cv, frames_for):
        sent = []
        class W:
            def __init__(self): self.wrote = []
            def write(self, b): self.wrote.append(b)
            async def drain(self): pass
            def get_extra_info(self, k): return ("203.0.113.9", 5555) if k == "peername" else None
        cv._write_frame = lambda w, obj: sent.append(obj)
        async def rf(reader, limit):
            return frames_for(sent)
        cv._read_frame = rf
        return W(), sent

    def test_dialer_proves_its_key_before_we_sign(self):           # V-067
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n)
                cv.tls = {"mode": "open", "network": "net"}; cv._my_fp = "fp"
                C = K[2]; cn = "c" * 32
                cid = T.chain_tag(n.chain_id)                         # V-105: the chain id is in the greeting
                ek, dk = PQ.kem_keygen()                                 # V-027: the dialer's ML-KEM key
                hello = {"t": "hello", "v": T.AUTH_VERSION, "net": "net", "cid": cid, "pk": C[1].hex(), "n": cn,
                         "kex": T.KEX, "ek": ek.hex()}
                def kw(sent):
                    mine = next(o for o in sent if o.get("t") == "hello")
                    return dict(chain_id=cid, pk_client=C[1], pk_server=cv.pk, kem_ek=ek,
                                hello_c=T.hello_hash(hello), hello_s=T.hello_hash(mine)), mine["n"]
                def frames(bad):
                    def f(sent):
                        if not any(o.get("t") == "hello" for o in sent): raise AssertionError
                        if f.n == 0:
                            f.n = 1; return dict(hello)
                        k, ns = kw(sent)
                        sig = reg.sign(SUITE, "p2p", C[2], T.auth_transcript("net", "fp", cn, ns, "c", **k))
                        return {"t": "auth", "sig": ("00" * 10) if bad else sig.hex()}
                    f.n = 0; return f
                async def read_finished(reader, sess):              # V-105: the dialer's finished frame
                    k, ns = kw(sent)
                    ct = bytes.fromhex(sent[-1]["ct"])
                    th = T.session_transcript_hash("net", "fp", cn, ns, kem_ct=ct, **k)
                    fr = PQ.Session(PQ.kem_decaps(dk, ct), th, dialer=True).finished_frame()
                    return sess.check_finished(fr[:4], fr[4:])
                cv._read_finished = read_finished
                signs = []
                orig = cv.reg.sign
                cv.reg = mock.Mock(wraps=cv.reg); cv.reg.sign = lambda *a: signs.append(a) or orig(*a)
                w, sent = self._fake_io(cv, frames(bad=True))
                self.assertIsNone(await cv._handshake(None, w, True))
                self.assertEqual(signs, [], "no signature for an unauthenticated peer")
                w, sent = self._fake_io(cv, frames(bad=False))
                self.assertEqual(await cv._handshake(None, w, True), C[0])
                self.assertEqual(len(signs), 1)
                self.assertEqual(len(bytes.fromhex(sent[-1]["ct"])), PQ.CT_SIZE, "the reply carries the ML-KEM ciphertext")
                self.assertEqual(w.wrote[-1][:4], (len(PQ.FIN_PREFIX) + PQ.FIN_SIZE + PQ.TAG).to_bytes(4, "big"),
                                 "followed by the listener's sealed finished frame")
        asyncio.run(go())

    def test_handshake_budgets(self):                              # V-067
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n)
                cv.tls = {"mode": "open", "network": "net"}; cv._my_fp = "fp"
                w, _s = self._fake_io(cv, lambda sent: (_ for _ in ()).throw(ValueError("x")))
                from .bft_net import _hs_keys                             # X-2 (RC8): counted per host and subnet
                cv._hs_ip[_hs_keys("203.0.113.9")[0]] = cv.HS_PER_IP
                self.assertIsNone(await cv._handshake(None, w, True))
                self.assertEqual(cv.stats.get("hs_overload"), 1)
                cv._hs_pending = cv.MAX_PENDING_HANDSHAKES               # inbound full ...
                await cv._handshake(None, w, False)                       # ... outbound still tries
                self.assertIsNone(cv.stats.get("hs_out_overload"))
                self.assertEqual(cv._hs_out, 0, "outbound budget released")
        asyncio.run(go())

    def test_peer_that_never_reads_is_dropped(self):               # V-077
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n); cv.WRITE_TIMEOUT = 0.3; cv.running = True
                class Stuck:
                    closed = False
                    def write(self, b): pass
                    async def drain(self): await asyncio.sleep(3600)
                    def close(self): self.closed = True
                w = Stuck(); q = asyncio.Queue(); q.put_nowait({"t": "x"})
                await asyncio.wait_for(cv._writer(w, q), 5)
                self.assertTrue(w.closed); self.assertEqual(cv.stats.get("writer_fail"), 1)
        asyncio.run(go())

    def test_message_budget_and_ip_bans(self):                     # V-076
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); cv, _p = _cv(n)
            cv.tls = {"mode": "open", "network": "net"}; cv.MSG_BURST = 50; cv.MSG_RATE = 0.0001
            stranger = _Q(); stranger.ident = "crn1stranger"; stranger.inbound = True; stranger.ip = "203.0.113.7"
            val = _Q(); val.ident = K[1][0]; val.inbound = True; val.ip = "203.0.113.8"
            self.assertEqual(sum(cv._msg_budget(stranger) for _ in range(80)), 50)
            self.assertTrue(all(cv._msg_budget(val) for _ in range(80)), "validators are not limited")
            cv.tls = None                                              # pinned mode: configured peers
            self.assertTrue(cv._msg_budget(stranger))
            cv.tls = {"mode": "open", "network": "net"}
            stranger.score = cv.BAN_SCORE; cv._penalize(stranger, 1, "test")
            self.assertFalse(cv._admit("crn1fresh-identity", True, "203.0.113.7"), "same address, new identity")
            self.assertEqual(cv.stats.get("admit_banned_ip"), 1)
            self.assertTrue(cv._admit(K[2][0], True, "203.0.113.7"), "a validator is admitted by stake")
            lo = _Q(); lo.ident = "crn1local"; lo.inbound = True; lo.ip = "127.0.0.1"; lo.score = cv.BAN_SCORE
            cv._penalize(lo, 1, "test"); self.assertNotIn("127.0.0.1", cv._banned_ip)

    def test_fake_announcers_cannot_crowd_out_a_validator(self):    # V-075
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n)
                fakes = []
                for i in range(9):
                    f = _Q(); f.ident = f"crn1fake{i}"; fakes.append(f)
                val = _Q(); val.ident = K[1][0]
                cv.peers = {f"p{i}": (None, x) for i, x in enumerate(fakes + [val])}
                mid = "ab" * 8
                for f in fakes: await cv._on_inv({"t": "inv", "ids": [mid]}, f)
                await cv._on_inv({"t": "inv", "ids": [mid]}, val)
                self.assertIn(val, cv._wanted[mid][2], "the validator is kept as an alternative")
                cv._retry_wants(time.monotonic() + 10)            # the first fake never delivers
                self.assertIs(cv._wanted[mid][1], val, "and is asked next")
        import time
        asyncio.run(go())

    def test_sync_claims_are_checked_and_liars_not_preferred(self):  # V-078
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n)
                q = _Q(); q.ident = "crn1x"
                for bad in ({"h": "9"}, {"h": True}, {"h": -1}, {"h": 5, "lo": "1"}, {"h": 5, "role": ["f"]}):
                    await cv._on_sync({"t": "status", **bad}, q)
                self.assertFalse(getattr(q, "status_seen", False))
                self.assertEqual(cv.stats.get("penalty_bad_status"), 5)
                await cv._on_sync({"t": "status", "h": 50, "role": "f"}, q)
                self.assertEqual(q.status_h, 50)
                liars = []
                for i in range(5):
                    x = _Q(); x.ident = f"crn1liar{i}"; x.addr = f"l{i}"; x.status_h = 10 ** 9; x.role = "f"; x.srv = True
                    liars.append(x)
                good = _Q(); good.ident = "crn1good"; good.addr = "g"; good.status_h = 50; good.role = "v"; good.srv = True
                good.sync_ok = 3
                picks = {"good": 0, "liar": 0}
                import random as _r
                _r.seed(1)
                for _ in range(200):
                    cv.peers = {x.addr: (None, x) for x in liars + [good]}
                    cv._reqs = {}; cv._todo = []; cv._next_frm = 0; cv.SYNC_PARALLEL = 1
                    for x in liars + [good]: x.sent.clear()
                    cv._request_next()
                    picks["good" if good.sent else "liar"] += 1
                self.assertGreater(picks["good"], 140, picks)          # ~80 % plus its share of the rest
        asyncio.run(go())

    def test_seen_set_is_bounded(self):                            # V-076
        from .bft_net import _Seen
        s = _Seen(100)
        for i in range(1000): s.add(i)
        self.assertLessEqual(len(s), 200); self.assertIn(999, s); self.assertIn(950, s)
        s.discard(999); self.assertNotIn(999, s)

    def test_respaced_vote_is_a_duplicate(self):                   # V-071
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                v = {"t": "vote", **_vote(K[1], 1, 0, PREVOTE, "ab", n.chain_id)}
                await cv._on_msg(_raw(v), v); self.assertEqual(_relayed(peer), 1)
                await cv._on_msg(_raw(v, spaced=True), v)
                self.assertEqual(_relayed(peer), 1); self.assertEqual(cv.stats.get("dup_content"), 1)
        asyncio.run(go())

    def test_forged_copy_cannot_suppress_the_real_vote(self):     # V-071
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                v = {"t": "vote", **_vote(K[1], 1, 0, PREVOTE, "ab", n.chain_id)}
                forged = dict(v, pk=K[3][1].hex())               # same content key, wrong key: sent first
                await cv._on_msg(_raw(forged), forged)
                self.assertEqual(cv.stats.get("bad_sig"), 1); self.assertEqual(_relayed(peer), 0)
                await cv._on_msg(_raw(v), v)
                self.assertEqual(_relayed(peer), 1, "the honest vote is still accepted and relayed")
        asyncio.run(go())

    def test_far_rounds_heights_and_proposals_dropped(self):      # V-072
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n); cv._start_height()
                far = n.height() + 2 + cv.FUTURE_VOTE_HEIGHTS
                v = {"t": "vote", **_vote(K[1], far, 0, PREVOTE, "ab", n.chain_id)}
                await cv._on_msg(_raw(v), v)
                r = {"t": "vote", **_vote(K[1], 1, cv.ROUND_AHEAD + 1, PREVOTE, "ab", n.chain_id)}
                await cv._on_msg(_raw(r), r)
                self.assertEqual(cv.stats.get("vote_out_of_window"), 2); self.assertEqual(_relayed(peer), 0)
                blk = Block(9, n.stored_root(), K[0][0], 0, [])
                p = {"t": "prop", "r": 0, "bid": block_id(blk), "blk": block_to_dict(blk), "v": K[0][0],
                     "vr": -1, "pk": K[0][1].hex(), "sig": "00"}
                before = len(cv.blocks)
                await cv._on_msg(_raw(p), p)
                self.assertEqual(cv.stats.get("prop_out_of_window"), 1); self.assertEqual(len(cv.blocks), before)
        asyncio.run(go())


class TestPoolPolicy(unittest.TestCase):
    def test_zero_cost_from_empty_account_refused(self):           # V-068
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n); F = _keys(1)[0]
                await cv._on_msg(*_msg(_pay(F, F[0], 0, 1, n.chain_id)))
                self.assertEqual(cv.stats.get("tx_refused_zero_cost_unfunded"), 1)
                self.assertEqual(len(cv.mempool), 0)
        asyncio.run(go())

    def test_blocks_filled_by_fee_with_a_per_sender_share(self):   # V-068
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); cv, _p = _cv(n)
            low, high = sorted((K[1], K[2]))                       # `low` sorts first by address
            for i in range(1, 41):
                cv.mempool[(low[0], i)] = _pay(low, OUT[0], 1, i, n.chain_id)
            cv.mempool[(high[0], 1)] = _pay(high, OUT[0], 1, 1, n.chain_id, fee=5)
            got = cv._select_txs()
            self.assertEqual(got[0].frm, high[0], "the fee-paying sender first")
            self.assertEqual(sum(1 for t in got if t.frm == low[0]), 200 // cv.PER_SENDER_SHARE)

    def test_refused_resend_does_not_rescan(self):                 # V-069
        class S:
            def nonce(self, a): return 0
            def balance(self, a): return 10 ** 12
        mp = Mempool(); mp.MAX_TXS = 2; st = S()
        mk = lambda f, fee=0: Tx(f, "to", 1, 1, fee, SUITE, b"pk", b"sig-" + f.encode())
        mp.admit(mk("a", 3), st); mp.admit(mk("b", 3), st)
        calls = []
        real = mp._eviction_candidate
        mp._eviction_candidate = lambda exclude=None: calls.append(1) or real(exclude)
        self.assertEqual(mp.admit(mk("c"), st), "pool_full"); self.assertEqual(len(calls), 1)
        self.assertEqual(mp.admit(mk("c"), st), "pool_full"); self.assertEqual(len(calls), 1, "memo, no rescan")
        self.assertEqual(mp.admit(mk("d", 9), st), "added")

    def test_eviction_heap_matches_a_full_scan(self):              # V-069
        import random
        rnd = random.Random(7)
        mp = Mempool()
        def scan(exclude):
            ends = [((f, max(ns))) for f, ns in mp._by.items() if ns and f != exclude]
            return min((mp[k].fee for k in ends), default=None)
        mk = lambda f, n, fee: Tx(f, "to", 1, n, fee, SUITE, b"pk", b"s%d" % rnd.getrandbits(40))
        for step in range(4000):
            f = "s%d" % rnd.randrange(40); op = rnd.random()
            if op < 0.6:
                mp[(f, rnd.randrange(1, 30))] = mk(f, 0, rnd.randrange(0, 50))
            elif op < 0.9 and mp:
                del mp[rnd.choice(list(mp))]
            elif mp:
                mp.pop(rnd.choice(list(mp)))
            ex = rnd.choice([None, f])
            got = mp._eviction_candidate(exclude=ex)
            self.assertEqual(None if got is None else mp[got].fee, scan(ex), step)
            if got is not None:
                self.assertEqual(got[1], max(mp._by[got[0]]), "only a queue end is evicted")
                self.assertNotEqual(got[0], ex)

    def test_full_pool_refusals_are_cheap(self):                   # V-069
        import time as _t
        class S:
            def nonce(self, a): return 0
            def balance(self, a): return 10 ** 12
        mp = Mempool(); st = S()
        for i in range(mp.MAX_TXS):
            mp[("f%d" % i, 1)] = Tx("f%d" % i, "to", 1, 1, 5, SUITE, b"pk", b"s%d" % i)
        t0 = _t.perf_counter()
        for i in range(5000):                                      # all different: no memo hits
            self.assertEqual(mp.admit(Tx("x", "to", 1, 1 + i % 64, 1, SUITE, b"pk", b"r%d" % i), st), "pool_full")
        self.assertLess(_t.perf_counter() - t0, 1.0, "5,000 refusals against a full pool")


class TestCertificates(unittest.TestCase):                        # V-070
    def test_only_the_verified_quorum_is_kept(self):
        stakes = {k[0]: W for k in K}
        good = [_vote(K[i], 7, 0, PRECOMMIT, "ab", "c") for i in range(3)]
        forged = dict(good[0]); forged["sig"] = "00" * 10
        junk = ["junk", {}, 0, {**good[1], "pad": "x" * 100}, forged,
                _vote(K[3], 7, 1, PRECOMMIT, "ab", "c")]           # another round
        out = canonical_cert(7, "ab", junk[:2] + good + junk[3:], stakes, reg, "c")   # at most 2 per validator (V-041)
        self.assertEqual([m["v"] for m in out], sorted(k[0] for k in K[:3]))
        self.assertTrue(all(set(m) == set(VOTE_KEYS) for m in out))
        self.assertIsNone(canonical_cert(7, "ab", good[:2] + junk[3:], stakes, reg, "c"), "no quorum")


class TestSmallFixes(unittest.TestCase):
    def test_seed_pins(self):                                      # V-073
        from .cairn_node import seed_pins
        net = {"seeds": [{"host": "a", "port": 1, "id": "X"}, {"host": "b", "port": "2", "id": "ME"},
                         {"host": "c", "port": 3}]}
        # X-5 (RC8): identities are compared in small letters, the spelling the handshake proves
        self.assertEqual(seed_pins(net, "ME"), {("a", 1): "x"})
        self.assertEqual(seed_pins(net, "me"), {("a", 1): "x"})

    def test_genesis_entries(self):                                # V-082
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "g.db"), {}, reg)
            with self.assertRaises(ValueError): n.genesis([(K[0][0], 10, 0), (K[1][0], -5, 0)])
        from .cairn_node import load_network, NodeError
        with tempfile.TemporaryDirectory() as d:
            for alloc in ([[K[0][0].upper(), 1, 0]], [[K[0][0], -1, 0]], [[K[0][0], 1.5, 0]], [[K[0][0], True, 0]]):
                p = os.path.join(d, "n.json")
                with open(p, "w") as f: json.dump({"network": "x", "genesis_message": "x", "genesis_time": 1_767_225_600, "alloc": alloc, "admission": {}}, f)
                with self.assertRaises(NodeError, msg=alloc): load_network(p)

    def test_key_and_signature_sizes(self):                        # V-084
        s = reg.get(SUITE); msg = b"m"
        sig = s.sign(K[0][2], msg)
        self.assertTrue(s.verify(K[0][1], msg, sig))
        for pk, sg in ((K[0][1][:-1], sig), (K[0][1], sig + b"\0"), (b"", sig), (K[0][1], b"")):
            self.assertFalse(s.verify(pk, msg, sg))

    def test_backup_without_hard_links(self):                      # V-088
        from . import wallet_core as WC
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "b.json")
            with mock.patch("os.link", side_effect=PermissionError("no hard links on this volume")):
                WC.write_new_file(p, b"{}")
                with self.assertRaises(WC.WalletError): WC.write_new_file(p, b"x")
            with open(p, "rb") as f: self.assertEqual(f.read(), b"{}")
            self.assertEqual(sorted(os.listdir(d)), ["b.json"], "no temporary file left")

    def test_cli_keystore(self):                                   # V-086, V-093
        import subprocess, sys, stat
        from . import wallet as WL
        env = dict(os.environ, CAIRN_WALLET_PW="correct horse battery", PYTHONDONTWRITEBYTECODE="1")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        run = lambda *a: subprocess.run([sys.executable, "-m", "proto.wallet", *a], env=env, cwd=root,
                                        capture_output=True, text=True, timeout=120)
        with tempfile.TemporaryDirectory() as d:
            ks, bk = os.path.join(d, "w.json"), os.path.join(d, "b.json")
            r = run("new", ks); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            data = json.load(open(ks))
            self.assertEqual(data["enc_sk"]["kdf"], "scrypt-n131072-r8-p1")
            if os.name == "posix": self.assertEqual(stat.S_IMODE(os.stat(ks).st_mode), 0o600)
            self.assertEqual(run("backup", ks, bk).returncode, 0)
            self.assertNotEqual(run("backup", ks, bk).returncode, 0, "a backup never overwrites")
            if os.name == "posix": self.assertEqual(stat.S_IMODE(os.stat(bk).st_mode), 0o600)
            self.assertEqual(run("recover", ks).returncode, 0)
            # V-093: the same encrypted key paired with another public key and address
            other = dict(data, pubkey=K[3][1].hex(), address=K[3][0])
            alt = os.path.join(d, "alt.json"); json.dump(other, open(alt, "w"))
            r = run("recover", alt); self.assertNotEqual(r.returncode, 0); self.assertIn("FAILED", r.stdout)
            sk = WL._decrypt(data["enc_sk"], "correct horse battery")
            self.assertTrue(WL.key_matches(bytes.fromhex(data["pubkey"]), sk))
            with self.assertRaises(ValueError): WL.unlock_sk(other, "correct horse battery")

    def test_tls_key_copies_removed(self):                         # V-092
        cert, key, _fp = T.generate_self_signed("node")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch("tempfile.tempdir", d):
                T.open_server_context(cert, key, "net")
                T.server_context(cert, key, [], "net")
            self.assertEqual(os.listdir(d), [])

    def test_amounts_of_a_thousand_and_more(self):                 # V-098
        from .wallet_core import plain_crn, parse_crn, format_crn
        for peb in (1000 * PEB, 1234567 * PEB + 5, 10 ** 15, 1, PEB):
            self.assertEqual(parse_crn(plain_crn(peb)), peb)
        self.assertIn(",", format_crn(1000 * PEB))                 # the display form keeps separators


class TestMinimumFee(unittest.TestCase):                          # V-068 residual: block space is not free
    def test_amount(self):
        from .mempool import suite_min_fee, DEFAULT_MIN_FEE_PER_BYTE, tx_min_fee
        self.assertEqual(DEFAULT_MIN_FEE_PER_BYTE, 25)
        self.assertEqual(suite_min_fee(reg, SUITE, 25), 96_500)           # 3,860 bytes x 25 peb
        t = _pay(K[1], OUT[0], 5, 1, "c", fee=0)
        self.assertEqual(tx_min_fee(t, 25), 96_500, "known before signing = after signing")

    def test_pool_and_relay(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                await cv._on_msg(*_msg(_pay(K[1], OUT[0], 5, 1, n.chain_id, fee=0)))
                self.assertEqual(len(cv.mempool), 1, "no minimum set: zero fee accepted (library default)")
                n2 = _node(d, "b")
                cv2 = ConsensusValidator(n2, *K[0], n2.validator_set_at(1), "127.0.0.1", 0, [], reg,
                                         min_fee_per_byte=25)
                peer2 = _Q(); cv2.peers = {"p": (None, peer2)}
                for fee in (0, 96_499):
                    await cv2._on_msg(*_msg(_pay(K[1], OUT[0], 5, 1, n2.chain_id, fee=fee)))
                self.assertEqual(cv2.stats.get("tx_refused_fee_below_minimum"), 2)
                self.assertEqual(len(cv2.mempool), 0); self.assertEqual(_relayed(peer2), 0)
                await cv2._on_msg(*_msg(_pay(K[1], OUT[0], 5, 1, n2.chain_id, fee=96_500)))
                self.assertEqual(len(cv2.mempool), 1); self.assertEqual(_relayed(peer2), 1)
                with self.assertRaises(ValueError):
                    ConsensusValidator(n2, *K[0], n2.validator_set_at(1), "127.0.0.1", 0, [], reg, min_fee_per_byte=-1)
        asyncio.run(go())

    def test_node_announces_its_minimum(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d)
                cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg, min_fee_per_byte=25)
                cv.tls = {"mode": "open", "network": "net"}; cv._my_fp = "fp"
                w, sent = TestNetworkLimits._fake_io(None, cv, lambda sent: (_ for _ in ()).throw(ValueError("x")))
                await cv._handshake(None, w, True)
                self.assertEqual(sent[0]["mf"], 25)
        asyncio.run(go())

    def test_node_setting(self):
        from .cairn_node import min_fee_setting, NodeError
        self.assertEqual(min_fee_setting({}), 25, "nodes set up before the setting get the default")
        self.assertEqual(min_fee_setting({"min_fee_per_byte": 0}), 0)
        for bad in (-1, 2.5, "25", True):
            with self.assertRaises(NodeError): min_fee_setting({"min_fee_per_byte": bad})


class TestExpiry(unittest.TestCase):                              # V-091
    def _tx(self, exp, nonce=1, chain=None, amount=5):
        return sign_tx(reg, Tx(K[1][0], OUT[0], amount, nonce, 0, SUITE, K[1][1], exp=exp), K[1][2], chain)

    def test_chain_rule(self):
        from .consensus_min import apply_tx, overlay, execute_block, verify_tx
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); t = self._tx(10)
            self.assertTrue(verify_tx(reg, t))
            apply_tx(reg, overlay(n.state), t, 10, K[0][0])                   # the last block allowed
            with self.assertRaises(ValueError) as e: apply_tx(reg, overlay(n.state), t, 11, K[0][0])
            self.assertIn("expired", str(e.exception))
            with self.assertRaises(ValueError):                                # a block carrying it is invalid
                execute_block(reg, overlay(n.state), Block(11, b"", K[0][0], 0, [t], time=n.next_block_time()), {K[0][0]})
            execute_block(reg, overlay(n.state), Block(10, b"", K[0][0], 0, [t], time=n.next_block_time()), {K[0][0]})
            apply_tx(reg, overlay(n.state), self._tx(0), 10**9, K[0][0])      # 0: no limit, as before

    def test_signed_and_one_encoding(self):
        from .consensus_min import verify_tx
        t = self._tx(10)
        later = Tx(t.frm, t.to, t.amount, t.nonce, t.fee, t.suite_id, t.pubkey, t.sig, exp=10**9)
        self.assertFalse(verify_tx(reg, later), "nobody can extend the limit")
        gone = Tx(t.frm, t.to, t.amount, t.nonce, t.fee, t.suite_id, t.pubkey, t.sig)
        self.assertFalse(verify_tx(reg, gone), "or remove it")
        d = tx_to_dict(t); self.assertEqual(d["exp"], 10); self.assertEqual(tx_from_dict(d), t)
        self.assertNotIn("exp", tx_to_dict(self._tx(0)), "earlier encodings (and block ids) are unchanged")
        for bad in (0, -1, "10", True, 1.5):
            with self.assertRaises(ValueError): tx_from_dict(dict(d, exp=bad))

    def test_pool(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                self.assertEqual(Mempool().precheck(self._tx(3), n.state, 5), "expired")
                self.assertIsNone(Mempool().precheck(self._tx(5), n.state, 5))
                h = 6; n.height = lambda: h - 1              # a chain at height 5
                await cv._on_msg(*_msg(self._tx(h - 1, chain=n.chain_id)))
                self.assertEqual(cv.stats.get("tx_refused_expired"), 1); self.assertEqual(len(cv.mempool), 0)
                await cv._on_msg(*_msg(self._tx(h, chain=n.chain_id)))
                self.assertEqual(len(cv.mempool), 1, "still includable in the next block")
                self.assertEqual(cv.mempool.drop_expired(h), 0)
                self.assertEqual(cv.mempool.drop_expired(h + 1), 1)
        asyncio.run(go())

    def test_proposer_leaves_expired_out(self):
        with tempfile.TemporaryDirectory() as d:
            n = _node(d); cv, _peer = _cv(n)
            n.height = lambda: 5                                # a chain at height 5
            t = self._tx(5, chain=n.chain_id)                   # valid up to the current block only
            cv.mempool[(t.frm, t.nonce)] = t
            self.assertEqual(cv._select_txs(), [])
            self.assertEqual(cv.stats.get("tx_skipped_invalid"), 1)


class TestAddressPoisoning(unittest.TestCase):                    # V-090
    def test_look_alikes(self):
        from .wallet_core import looks_alike
        from .crypto_core import address
        a = "crn1qqq" + "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz"
        def mod(i, c="q"): return a[:i] + c + a[i + 1:]
        self.assertTrue(looks_alike(a, mod(30)), "same start and end, different middle")
        self.assertTrue(looks_alike(a, mod(7 + 6)), "first 6 of the body equal")
        self.assertTrue(looks_alike(a, mod(len(a) - 7)), "last 6 equal")
        self.assertFalse(looks_alike(a, a))
        self.assertFalse(looks_alike(a, mod(8, "z")[:-1] + "q"), "only 1 + 0 characters in common")
        rand = [address(SUITE, os.urandom(1312)) for _ in range(400)]
        hits = sum(looks_alike(x, y) for i, x in enumerate(rand) for y in rand[i + 1:])
        self.assertEqual(hits, 0, "unrelated addresses are not flagged")

    def test_check_group_is_random_and_in_the_middle(self):
        from . import wallet_core as WC
        seen = set()
        for _ in range(300):
            p = WC.Prepared("transfer", OUT[0], 1, 0, 1, check_at=WC.RETYPE * WC.secrets.choice(WC.CHECK_GROUPS))
            self.assertTrue(8 <= p.check_at <= 48); self.assertEqual(len(p.check_chars()), 8)
            self.assertNotEqual(p.check_chars(), OUT[0][-8:])
            seen.add(p.check_at)
        self.assertEqual(seen, {8, 16, 24, 32, 40, 48})

    def test_zero_amount_to_others_not_relayed(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n)
                await cv._on_msg(*_msg(_pay(K[1], OUT[0], 0, 1, n.chain_id, fee=10)))
                self.assertEqual(cv.stats.get("tx_refused_zero_amount_transfer"), 1)
                self.assertEqual(_relayed(peer), 0)
                await cv._on_msg(*_msg(_pay(K[1], K[1][0], 0, 1, n.chain_id, fee=10)))
                self.assertEqual(len(cv.mempool), 1, "to yourself (a cancel) is still fine")
        asyncio.run(go())


class TestProposalBinding(unittest.TestCase):                     # V-079, V-083
    def _setup(self, d, rnd):
        from .test_slashing import BY
        for i in range(len(K)):
            n = _node(d, f"pb{i}")
            cv = ConsensusValidator(n, *K[i], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
            cv._start_height(); cv.engine.outbox.clear()
            if cv.engine.proposer(rnd) != cv.me: return cv, BY[cv.engine.proposer(rnd)]
        raise AssertionError("no validator other than the proposer")

    def _sign(self, cv, k, blk, r, vr, qc=None, sigs=None):
        from .evidence import proposal_bytes, qc_digest
        bid = block_id(blk); h = blk.height
        m = {"t": "prop", "r": r, "bid": bid, "blk": block_to_dict(blk), "v": k[0], "vr": vr, "pk": k[1].hex()}
        q = None
        if qc is not None:
            m["qc"] = qc; m["qc_sigs"] = sigs; q = qc_digest(qc, sigs)
        m["sig"] = reg.sign(SUITE, "vote", k[2], proposal_bytes(h, r, bid, vr, cv.chain, q)).hex()
        return m

    def test_new_block_names_its_signer(self):                        # V-083
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, pk = self._setup(d, 0); h = cv.node.height() + 1
                other = next(k[0] for k in K if k[0] != pk[0])
                bad = Block(h, cv.node.stored_root(), other, cv.node.policy.permitted_reward(h), time=cv.node.next_block_time())
                m = self._sign(cv, pk, bad, 0, -1)
                await cv._on_msg(_raw(m), m)
                self.assertEqual(cv.stats.get("prop_wrong_proposer"), 1)
                self.assertNotIn(m["bid"], cv.blocks); self.assertEqual(cv.engine.proposals, {})
                good = Block(h, cv.node.stored_root(), pk[0], cv.node.policy.permitted_reward(h), time=cv.node.next_block_time())
                m = self._sign(cv, pk, good, 0, -1)
                await cv._on_msg(_raw(m), m)
                self.assertIn(m["bid"], cv.blocks)
        asyncio.run(go())

    def test_reproposal_certificate_is_signed(self):                  # V-079
        from .evidence import strict_vote
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, pk = self._setup(d, 1); h = cv.node.height() + 1
                orig = next(k for k in K if k[0] != pk[0])       # proposed in round 0 by someone else
                blk = Block(h, cv.node.stored_root(), orig[0], cv.node.policy.permitted_reward(h), time=cv.node.next_block_time())
                bid = block_id(blk)
                sigs = [strict_vote(_vote(K[i], h, 0, PREVOTE, bid, cv.chain)) for i in range(3)]
                qc = {"h": h, "r": 0, "bh": bid, "vset": cv.engine.vset,
                      "voters": [s_["v"] for s_ in sigs]}
                honest = self._sign(cv, pk, blk, 1, 0, qc, sigs)
                for forged in ({k_: v_ for k_, v_ in honest.items() if k_ not in ("qc", "qc_sigs")},  # stripped
                               dict(honest, qc_sigs=sigs[:1]),                                     # thinned
                               dict(honest, qc=dict(qc, voters=qc["voters"][:1]))):                # edited
                    await cv._on_msg(_raw(forged), forged)
                self.assertEqual(cv.stats.get("prop_bad_sig"), 3, "a relay cannot alter the certificate")
                self.assertNotIn(bid, cv.blocks)
                await cv._on_msg(_raw(honest), honest)
                self.assertEqual(cv.stats.get("prop_bad_sig"), 3)
                self.assertIn(bid, cv.blocks, "the original proposer is kept on a re-proposal")
                self.assertIsNone(cv.stats.get("prop_wrong_proposer"))
        asyncio.run(go())

    def test_real_reproposal_round_trips(self):
        """The sender's own path (_emit_all) and the receiver's check agree on the signed certificate
        after the message has been through JSON, as on the wire."""
        from .evidence import strict_vote
        from .bft import QC
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cv, pk = self._setup(d, 1)                         # cv receives; pk proposes round 1
                n2 = _node(d, "sender")
                snd = ConsensusValidator(n2, *pk, n2.validator_set_at(1), "127.0.0.1", 0, [], reg)
                snd._start_height(); snd.engine.outbox.clear(); h = n2.height() + 1
                orig = next(k for k in K if k[0] != pk[0])
                blk = Block(h, n2.stored_root(), orig[0], n2.policy.permitted_reward(h), time=n2.next_block_time()); bid = block_id(blk)
                snd.blocks[bid] = blk
                for i in range(3):
                    snd.signed_pv[(0, K[i][0], bid)] = strict_vote(_vote(K[i], h, 0, PREVOTE, bid, snd.chain))
                out = []
                async def grab(m): out.append(json.loads(json.dumps(m)))
                snd._bcast = grab
                await snd._emit_all([Proposal(h, 1, bid, pk[0], 0,
                                              QC(h, 0, bid, snd.engine.vset, tuple(K[i][0] for i in range(3))))])
                m = out[0]; self.assertEqual(len(m["qc_sigs"]), 3)
                await cv._on_msg(_raw(m), m)
                self.assertIsNone(cv.stats.get("prop_bad_sig")); self.assertIn(bid, cv.blocks)
                self.assertEqual(cv.engine.proposals[1].valid_round, 0)
        asyncio.run(go())


if __name__ == "__main__":
    unittest.main()
