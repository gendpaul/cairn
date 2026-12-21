"""
proto.test_rc8_net: RC8 fixes to transport, connection management and time policy (review findings
X-1 .. X-9 of workstream 4, U-6 of workstream 5, T-1 .. T-6 of workstream 2).
Run: python -m proto.test_rc8_net            (no live network: in-memory links and unit checks only)

The reviewer's own tests (proto.test_review_transport, proto.test_review_time) cover X-1 .. X-5, T-1
and T-6 as they were found; this file adds tests for the parts of the fixes they do not reach:
- U-6: a release can accept two greeting versions; a simulated 3 + 4 pair connects at version 3, a
  version-4-only node and a version-3-only node refuse each other, and the version is signed;
- X-2: handshake slots grouped per IPv4 /24 and IPv6 /64 and /48; a full budget makes room by
  displacing the least advanced pending handshake, never one whose peer proved a validator key;
- X-3: a banned address claiming a validator key is checked (validators are never IP-banned);
- X-5 / X-7: node identities in small letters, malformed ones refused before connecting; the wallet
  and faucet say when the node's identity was not checked;
- X-6: pinned and plaintext transport refused on a chain with a chain id unless loopback or opted in;
  `wallet --plain` refused for a remote node on such a chain;
- X-8: peer records sign and carry the chain id; records of another chain or of the old format are
  refused without blaming the sender; a saved address table of another chain is not loaded;
- MAX_FUTURE = 600 s; T-6 (invalid time, not early); T-4 (clock-skew status); T-2 (genesis age notes).
"""
import asyncio, io, json, os, tempfile, time, types, unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

from . import blocktime as bt
from . import cairn_node as CN
from . import checkpoints as CP
from . import peerbook as PB
from . import transport as T
from . import wallet
from .bft_net import ConsensusValidator, _hs_keys
from .crypto_core import address
from .test_onboarding import reg, SUITE, _keys
from .test_pq_transport import _Greeting, _rewrite


# ====================================================================== U-6: accepted versions
class TestVersionTransition(_Greeting, unittest.TestCase):
    """A transport change ships as: accept {N, N+1} and send N; then send N+1; then accept only N+1.
    Simulated with this release's version 3 and a hypothetical version 4 that differs only in number."""

    def _set(self, cv, send, accept):
        cv.auth_version = send; cv.accepted_versions = frozenset(accept)

    def test_rc8_accepts_version_3_only(self):
        self.assertEqual((T.AUTH_VERSION, T.ACCEPTED_VERSIONS), (3, frozenset({3})))
        h = {"t": "hello", "v": 4, "net": "n", "cid": "", "pk": "ab", "n": "ab" * 16, "kex": T.KEX}
        with self.assertRaises(ValueError): T.check_hello(h, dialer=False)
        self.assertIs(T.check_hello(h, dialer=False, accepted={3, 4}), h)

    def test_transition_release_talks_to_both(self):
        """Listener a: next release (sends 4, accepts 3 and 4). Dialer b: this release (sends 3,
        accepts 3 and 4, a transition release). The link runs version 3 on both ends."""
        self._set(self.a, 4, {3, 4}); self._set(self.b, 3, {3, 4})
        ra, rb, link = self.greet()
        self.assertEqual((ra, rb), (self.b.me, self.a.me))
        self.assertEqual((link.l._cairn_v, link.d._cairn_v), (3, 3))
        self.assertEqual((json.loads(link.l.wire[0][4:])["v"], json.loads(link.d.wire[0][4:])["v"]), (4, 3))
        # both on the next release: version 4
        self._set(self.b, 4, {3, 4})
        ra, rb, link = self.greet()
        self.assertEqual((ra, rb, link.l._cairn_v, link.d._cairn_v), (self.b.me, self.a.me, 4, 4))

    def test_old_and_final_release_refuse_each_other(self):
        """A node accepting only 3 and one sending 4: the old one refuses the greeting (and counts it)."""
        self._set(self.a, 3, {3}); self._set(self.b, 4, {4})
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, rb, _link = self.greet()
        self.assertEqual((ra, rb), (None, None))
        self.assertEqual(self.a.stats.get("hs_wrong_version"), 1)
        self.assertEqual(self.b.stats.get("hs_wrong_version"), 1)

    def test_version_cannot_be_lowered_on_the_way(self):
        """A relay that rewrites the next-release greeting to version 3 (a downgrade) is caught: each
        greeting is hashed whole into both signatures."""
        self._set(self.a, 4, {3, 4}); self._set(self.b, 4, {3, 4})
        def down(who, data):
            return _rewrite(data, lambda m: dict(m, v=3)) if who == "listener" and b'"hello"' in data else data
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, rb, _link = self.greet(down)
        self.assertEqual((ra, rb), (None, None))

    def test_transcripts_bind_the_link_version(self):
        kw = dict(chain_id="", pk_client=b"c", pk_server=b"s", kem_ek=b"e", hello_c=bytes(32), hello_s=bytes(32))
        self.assertNotEqual(T.auth_transcript("n", "fp", "a", "b", "c", **kw),
                            T.auth_transcript("n", "fp", "a", "b", "c", version=4, **kw))
        self.assertNotEqual(T.session_transcript_hash("n", "fp", "a", "b", kem_ct=b"x", **kw),
                            T.session_transcript_hash("n", "fp", "a", "b", kem_ct=b"x", version=4, **kw))
        self.assertEqual(T.link_version(4, 3), 3)


# ====================================================================== X-2 / X-3: the handshake budget
class _W:
    """A pending connection's writer stand-in (closed when displaced)."""
    def __init__(self): self.closed = False
    def close(self): self.closed = True


class TestHandshakeBudget(_Greeting, unittest.TestCase):
    def test_groups(self):
        self.assertEqual(_hs_keys("203.0.113.5"), ("h:203.0.113.5", "n:203.0.113"))
        self.assertEqual(_hs_keys("::ffff:203.0.113.5"), _hs_keys("203.0.113.5"))
        a, b = _hs_keys("2001:db8:1:2::1"), _hs_keys("2001:db8:1:2:ffff::9")
        self.assertEqual(a, b, "one /64 is one host")
        c = _hs_keys("2001:db8:1:3::1")
        self.assertNotEqual(a[0], c[0]); self.assertEqual(a[1], c[1], "same /48")

    def test_per_host_and_subnet_limits(self):
        cv = self.a
        ok = [cv._hs_enter("2001:db8:1:2::%x" % i, _W()) for i in range(1, 7)]
        self.assertEqual(sum(e is not None for e in ok), cv.HS_PER_IP, "addresses of one /64 share 4 slots")
        more = [cv._hs_enter("203.0.113.%d" % i, _W()) for i in range(1, 12)]
        self.assertEqual(sum(e is not None for e in more), cv.HS_PER_NET, "one /24 holds at most 8")
        for e in ok + more:
            if e is not None: cv._hs_leave(e)
        self.assertEqual((cv._hs_pending, cv._hs_ip, cv._hs_tab), (0, {}, {}))
        lo = [cv._hs_enter("127.0.0.1", _W()) for _ in range(10)]
        self.assertTrue(all(lo), "loopback (single-machine test networks) is exempt")
        for e in lo: cv._hs_leave(e)

    def test_full_budget_displaces_the_least_advanced(self):
        cv = self.a; cv.MAX_PENDING_HANDSHAKES = 4; cv.HS_EVICT_MIN_AGE = 0.0
        es = [cv._hs_enter("198.51.%d.1" % i, _W()) for i in range(4)]
        es[0]["stage"] = 2; es[0]["val"] = True                # a proven validator: never displaced
        es[1]["stage"] = 2                                       # proven key, not a validator
        es[2]["stage"] = 1                                       # greeting received
        # es[3]: nothing received yet (stage 0): the first to go
        order = []
        for i in range(3):
            n = cv._hs_enter("192.0.2.%d" % (i + 1), _W())
            self.assertIsNotNone(n)
            n["stage"] = 2; n["val"] = True                      # newcomers here prove validator keys
            order.append([j for j, e in enumerate(es) if e["dying"]])
        self.assertEqual(order, [[3], [2, 3], [1, 2, 3]], "least advanced first")
        self.assertTrue(all(es[j]["w"].closed for j in (1, 2, 3)))
        self.assertIsNone(cv._hs_enter("192.0.2.9", _W()), "only validators' handshakes left: no room")
        self.assertFalse(es[0]["dying"]); self.assertEqual(cv.stats["hs_evicted"], 3)

    def test_eviction_prefers_the_crowded_subnet(self):
        cv = self.a; cv.MAX_PENDING_HANDSHAKES = 4; cv.HS_EVICT_MIN_AGE = 0.0
        lone = cv._hs_enter("198.51.100.1", _W())
        crowd = [cv._hs_enter("203.0.113.%d" % i, _W()) for i in range(1, 4)]
        cv._hs_enter("192.0.2.1", _W())
        self.assertFalse(lone["dying"], "older, but alone in its subnet")
        self.assertTrue(crowd[0]["dying"])

    def test_young_handshakes_are_not_displaced(self):
        cv = self.a; cv.MAX_PENDING_HANDSHAKES = 2
        for i in range(2): self.assertIsNotNone(cv._hs_enter("198.51.%d.1" % i, _W()))
        self.assertIsNone(cv._hs_enter("192.0.2.1", _W()), "both younger than HS_EVICT_MIN_AGE")

    def test_banned_address_claiming_a_validator_key_is_checked(self):
        """X-3: an address ban never refuses a validator (validators are not IP-banned), so a greeting
        that names a validator's key goes on to its signature check; any other is refused before it."""
        self.a._banned_ip["127.0.0.1"] = time.monotonic() + 3600
        ra, _rb, _l = self.greet()
        self.assertIsNone(ra); self.assertEqual(self.a.stats.get("hs_banned_ip"), 1)
        self.a.stakes[self.b.me] = 100                           # b's key is now in the validator set
        ra, rb, _l = self.greet()
        self.assertEqual((ra, rb), (self.b.me, self.a.me)); self.assertEqual(self.a.stats.get("hs_banned_ip"), 1)


# ====================================================================== X-5 / X-6 / X-7: identities, modes
class TestIdentities(unittest.TestCase):
    def test_canonical_node_id(self):
        (k,) = _keys(1)
        self.assertEqual(wallet.canonical_node_id(k[0].upper()), k[0])
        self.assertEqual(wallet.canonical_node_id(" " + k[0] + " "), k[0])
        for bad in ("", "crn1xyz", k[0][:-1] + ("q" if k[0][-1] != "q" else "p"), None, 5):
            with self.assertRaises(ValueError, msg=repr(bad)): wallet.canonical_node_id(bad)

    def test_wallet_option_lowers_and_refuses(self):
        (k,) = _keys(1)
        old = dict(wallet.CONN)
        try:
            rest = wallet._take_options(["send", "--node-id", k[0].upper()])
            self.assertEqual((rest, wallet.CONN["node_id"]), (["send"], k[0]))
            with redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
                wallet._take_options(["send", "--node-id", "crn1notanaddress"])
            self.assertIn("--node-id", out.getvalue())
        finally:
            wallet.CONN.clear(); wallet.CONN.update(old)

    def test_submit_open_refuses_malformed_id_before_connecting(self):
        async def go():
            with mock.patch.object(wallet.asyncio, "open_connection", side_effect=AssertionError("dialed")):
                await wallet.submit_open(None, "127.0.0.1", 1, "n", node_id="crn1bad", chain_id="")
        with self.assertRaises(wallet.SubmitError) as cm: asyncio.run(go())
        self.assertIn("not a valid address", str(cm.exception))

    def test_unchecked_identity_is_said(self):
        info = {"mode": "tls", "net": "n", "node": "crn1x", "height": 3}
        self.assertIn("identity was not checked", wallet._delivered(dict(info, node_checked=False), "h", 1))
        self.assertNotIn("not checked", wallet._delivered(dict(info, node_checked=True), "h", 1))

    def test_faucet_lowers_and_refuses_node_id(self):
        from . import faucet as F
        (k,) = _keys(1)
        ks = {"address": k[0], "pubkey": k[1].hex()}
        chain = types.SimpleNamespace(chain_id=None)
        with tempfile.TemporaryDirectory() as d:
            st = os.path.join(d, "s.json")
            f = F.Faucet({"node_id": k[0].upper(), "state": st}, k[2], ks, chain)
            self.assertEqual(f.cfg["node_id"], k[0])
            with self.assertRaises(ValueError): F.Faucet({"node_id": "crn1nope", "state": st}, k[2], ks, chain)

    def test_seed_ids_lowered_by_load_network(self):
        (k,) = _keys(1)
        net = {"network": "rc8-net", "genesis_message": "rc8 net test", "genesis_time": 1_767_225_600,
               "admission": {"epoch": 20, "delay": 2, "unbond_delay": 200, "min_bond": 100},
               "alloc": [[k[0], 0, 1000]], "seeds": [{"host": "203.0.113.5", "port": 7200, "id": k[0].upper()}]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "n.json")
            with open(p, "w") as fh: json.dump(net, fh)
            n = CN.load_network(p)
            self.assertEqual(n["seeds"][0]["id"], k[0])
            self.assertEqual(CN.seed_pins(n, None), {("203.0.113.5", 7200): k[0]})
            self.assertEqual(CN.seed_pins(n, k[0]), {}, "a node never pins itself")
            net["seeds"] = [{"host": "203.0.113.5", "port": 7200}]
            with open(p, "w") as fh: json.dump(net, fh)
            with self.assertRaises(CN.NodeError) as cm: CN.load_network(p)
            self.assertIn("identity", str(cm.exception))


class TestTestTransportGuard(unittest.TestCase):
    """X-6: pinned (classical TLS only) and plaintext transport on a chain with a chain id."""

    def _node(self, d):
        from .test_slashing import _node
        return _node(d, "g.db")

    def test_plaintext_refused_off_loopback(self):
        from .test_slashing import K, reg as sreg
        with tempfile.TemporaryDirectory() as d:
            n = self._node(d)
            try:
                self.assertTrue(n.chain_id)
                for host, boot in (("192.0.2.1", []), ("127.0.0.1", [("192.0.2.9", 7200)]), ("0.0.0.0", [])):
                    with self.assertRaises(ValueError, msg=host) as cm:
                        ConsensusValidator(n, *K[0], n.validator_set_at(1), host, 0, boot, sreg)
                    self.assertIn("open-mode", str(cm.exception))
                pinned = {"mode": "pinned", "cert": b"", "key": b"", "network": "x", "peer_certs": {}}
                with self.assertRaises(ValueError):
                    ConsensusValidator(n, *K[0], n.validator_set_at(1), "192.0.2.1", 0, [], sreg, tls=pinned)
                for kw in ({"test_transport": True}, {}):
                    host = "192.0.2.1" if kw else "127.0.0.1"
                    cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), host, 0, [("127.0.0.1", 1)], sreg, **kw)
                    if cv.certstore is not None: cv.certstore.close()
            finally:
                n.close()

    def test_wallet_plain_refused_for_a_remote_node_on_a_chain_with_an_id(self):
        old = dict(wallet.CONN)
        try:
            wallet.CONN["mode"] = "plain"
            with redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit):
                wallet._submit(None, "192.0.2.1", 7200, chain="ab" * 32)
            self.assertIn("--plain", out.getvalue()); self.assertIn("chain id", out.getvalue())
            sent = []
            with mock.patch.object(wallet, "_submit_plain", lambda *a: sent.append(a) or {"mode": "plain"}), \
                    redirect_stderr(io.StringIO()) as err:
                wallet._submit(None, "127.0.0.1", 7200, chain="ab" * 32)       # a test node on this machine
                wallet._submit(None, "192.0.2.1", 7200, chain="")               # a chain without an id
            self.assertEqual(len(sent), 2); self.assertIn("WARNING", err.getvalue())
        finally:
            wallet.CONN.clear(); wallet.CONN.update(old)


# ====================================================================== X-8: peer records
class TestPeerRecordChain(unittest.TestCase):
    NET = "rc8-records"

    def setUp(self):
        self.pk, self.sk = reg.get(SUITE).keygen(); self.ident = address(SUITE, self.pk)
        self.cid = "ab" * 32; self.now = time.time()

    def _rec(self, cid=None, **kw):
        return PB.make_record(reg, SUITE, self.sk, self.pk, self.NET, "93.184.216.7", 7200, self.now,
                              cid=self.cid if cid is None else cid, **kw)

    def test_chain_bound(self):
        r = self._rec()
        self.assertEqual((r["v"], r["cid"]), (2, self.cid))
        self.assertEqual(PB.check_record(reg, SUITE, r, self.NET, self.now, cid=self.cid), (self.ident, None))
        self.assertEqual(PB.check_record(reg, SUITE, r, self.NET, self.now, cid="cd" * 32)[1], "chain",
                         "a record of another chain with the same network name: refused, nobody blamed")
        self.assertEqual(PB.check_record(reg, SUITE, dict(r, cid="cd" * 32), self.NET, self.now, cid="cd" * 32)[1],
                         "bad_sig", "the chain id is signed")
        self.assertEqual(PB.check_record(reg, SUITE, self._rec(cid=""), self.NET, self.now, cid="")[0], self.ident)

    def test_old_format_refused_without_blame(self):
        r = self._rec()
        v1 = {k: r[k] for k in ("pk", "host", "port", "ts", "sig")}
        self.assertEqual(PB.check_record(reg, SUITE, v1, self.NET, self.now, cid=self.cid)[1], "version")
        self.assertEqual(PB.check_record(reg, SUITE, dict(r, v=1), self.NET, self.now, cid=self.cid)[1], "version")
        self.assertEqual(PB.check_record(reg, SUITE, dict(r, v=True), self.NET, self.now, cid=self.cid)[1], "version")
        self.assertEqual(PB.check_record(reg, SUITE, dict(r, cid=5), self.NET, self.now, cid=self.cid)[1], "shape")

    def test_saved_table_of_another_chain_not_loaded(self):
        book = PB.AddrBook(reg, SUITE, self.NET, allow_local=False, cid=self.cid)
        self.assertEqual(book.add(self._rec(), "198.51.100.1", self.now), "added")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "peers"); book.save(p)
            self.assertEqual(len(PB.AddrBook.load(p, reg, SUITE, self.NET, cid=self.cid)), 1)
            self.assertEqual(len(PB.AddrBook.load(p, reg, SUITE, self.NET, cid="cd" * 32)), 0)
            with open(p) as f: old = json.load(f)
            old["v"] = 1; old.pop("cid")
            with open(p, "w") as f: json.dump(old, f)
            self.assertEqual(len(PB.AddrBook.load(p, reg, SUITE, self.NET, cid=self.cid)), 0, "the RC7 format")


# ====================================================================== time policy
class TestTimePolicy(unittest.TestCase):
    def test_max_future_ten_minutes(self):
        self.assertEqual(bt.MAX_FUTURE, 600)
        bt.check_future(1, 1_000_600, 1_000_000.0)
        with self.assertRaises(bt.BlockFromFuture) as cm: bt.check_future(1, 1_000_601, 1_000_000.0)
        self.assertEqual(cm.exception.wait, 1.0)

    def test_T6_impossible_times_are_invalid_not_early(self):
        for t in (2 ** 63, bt.MAX_TIME + 1, -1, 1.5, True, "1"):
            with self.assertRaises(ValueError, msg=repr(t)) as cm: bt.check_future(5, t, 1_000_000.0)
            self.assertNotIsInstance(cm.exception, bt.BlockFromFuture)
        with self.assertRaises(bt.BlockFromFuture): bt.check_future(5, bt.MAX_TIME, 1_000_000.0)


class TestClockStatus(_Greeting, unittest.TestCase):
    """T-4: clock-skew signals in status (the node in _Greeting has no admission: stand one in)."""

    def test_offsets_and_warning(self):
        cv = self.a
        cv.node.admission = object()
        now = 1_800_000_000.0; cv.node.clock = lambda: now
        cv.node.block_time = lambda: int(now) - 5
        st = cv.clock_status()
        self.assertEqual((st["proposal_offset_s"], st["proposal_samples"], st["warning"]), (None, 0, None))
        self.assertEqual((st["clock_minus_block_time_s"], st["max_future_s"]), (5.0, 600))
        blk = lambda h, dt, p="crn1other": types.SimpleNamespace(height=h, time=int(now + dt), proposer=p)
        for h in range(1, 5): cv._note_proposal_time(blk(h, 30))
        cv._note_proposal_time(blk(9, 999, p=cv.me))           # our own proposals do not count
        cv._note_proposal_time(blk(4, 30))                       # the same proposal again: counted once
        st = cv.clock_status()
        self.assertEqual((st["proposal_offset_s"], st["proposal_samples"], st["warning"]), (30.0, 4, None))
        for h in range(5, 12): cv._note_proposal_time(blk(h, 400))
        st = cv.clock_status()
        self.assertEqual(st["proposal_offset_s"], 400.0); self.assertIn("NTP", st["warning"])
        with redirect_stderr(io.StringIO()) as err:
            cv._clock_say(1000.0); cv._clock_say(1001.0)
        self.assertEqual(err.getvalue().count("CLOCK:"), 1, "rate-limited")
        cv.node.admission = None


class TestGenesisAge(unittest.TestCase):
    """T-2: an old genesis_time is reported where it can be fixed (network-id, init) and where it bites
    (run, a fresh node). The node-side judgement itself is unchanged, by design."""
    DAY = 86_400

    def test_notes(self):
        now = 1_800_000_000
        net = {"genesis_time": now - 30 * self.DAY}
        trusting = 20 * self.DAY
        n = CN.genesis_age_note(net, now, 0, trusting)
        self.assertIn("out of date", n); self.assertIn("--checkpoint", n); self.assertIn("launch time", n)
        self.assertIsNone(CN.genesis_age_note(net, now, 5, trusting), "a node past genesis has newer trusted points")
        self.assertIn("launch time", CN.genesis_age_note({"genesis_time": now - 2 * self.DAY}, now, 0, trusting))
        self.assertIsNone(CN.genesis_age_note({"genesis_time": now - 3600}, now, 0, trusting))
        self.assertIsNone(CN.genesis_age_note({"genesis_time": now + 3600}, now, 0, trusting))


if __name__ == "__main__":
    unittest.main()
