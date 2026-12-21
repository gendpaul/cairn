"""
proto.test_review_transport — RC7 pre-publication review, workstream 4 (transport security, V-105).
Run: python -m proto.test_review_transport          (live parts use ports 9260-9279 only)

Adversarial tests of the open-mode handshake (proto.transport, proto.pqkex, ConsensusValidator.
_handshake / _handle, proto.wallet.submit_open). They add to proto.test_pq_transport:

1. Man in the middle over real TLS: a relay that terminates TLS with its own certificate is refused
   by node and wallet (the signed certificate fingerprint); a relay that holds the server's own TLS
   certificate and key gets the connection through but sees only sealed frames, and cannot alter one.
2. Reflection: a finished frame reflected back, a finished frame from another session, a greeting
   mirrored back to its sender.
3. Application data before establishment: plaintext messages in place of greetings, a sealed message
   in place of the listener's finished frame (node dialer and wallet).
4. Framing: empty, oversized, truncated, non-JSON and deeply nested greetings; an oversized finished
   header. Pending-handshake counters return to zero in every case.
5. Version confusion (v=4, float, string, other KEM names).
6. Property tests (hypothesis): every transcript field changes the signed bytes and the session hash;
   the greeting hash survives JSON re-encoding and is injective; hex fields have one spelling.
7. Concurrent handshakes (simultaneous open, duplicate dials).
8. Findings X-1 .. X-6 of the review. In the RC7 review these were expectedFailure (the test states the
   property we want and the RC7 code did not have it); RC8 fixes them and they are ordinary tests now.
   See the review report.
"""
import asyncio, json, os, tempfile, time, unittest
from unittest import mock

from hypothesis import given, settings, strategies as st, HealthCheck

from . import codec
from . import pqkex as PQ
from . import transport as T
from . import wallet
from . import cairn_node as CN
from .crypto_core import parse_address
from .test_onboarding import reg, SUITE, _setup, _keys, _cv, _open_tls, NET
from .test_pq_transport import _Greeting, _Link, _End, _SSL, _rewrite, _signed_tx

P0 = 9260                          # this file's ports: 9260-9279


def _sealed(data):
    """A write that is a sealed frame, not a JSON greeting frame. (Testing data[4:5] != b"{", as
    proto.test_pq_transport does, misses the 1 in 256 sealed frames whose first byte is "{".)"""
    try:
        return not isinstance(json.loads(data[4:]), dict)
    except ValueError:
        return True


# ====================================================================== in-memory adversarial greetings
class TestReflection(_Greeting, unittest.TestCase):
    def test_listener_finished_reflected_back(self):
        """The listener's own finished frame sent back to it in place of the dialer's."""
        seen = {}
        def hook(who, data):
            if who == "listener" and _sealed(data) and "fin" not in seen:
                seen["fin"] = data
            if who == "dialer" and _sealed(data):
                return seen["fin"]
            return data
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, rb, link = self.greet(hook)
        self.assertIsNone(ra)
        self.assertEqual(self.a.stats.get("hs_bad_finished"), 1)
        self.assertFalse(hasattr(link.l, "_cairn_pq"))

    def test_finished_from_another_session(self):
        """A finished frame recorded on one connection does not verify on the next."""
        rec = {}
        def record(who, data):
            if who == "dialer" and _sealed(data): rec["old"] = data
            return data
        ra, rb, _l = self.greet(record)
        self.assertEqual((ra, rb), (self.b.me, self.a.me))
        def replay(who, data):
            return rec["old"] if who == "dialer" and _sealed(data) else data
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, rb, link = self.greet(replay)
        self.assertIsNone(ra)
        self.assertFalse(hasattr(link.l, "_cairn_pq"))

    def test_greeting_mirrored_to_sender(self):
        """An attacker that echoes a side's own bytes back (talking to itself) gets nothing."""
        class _Mirror(_End):
            def write(self, data):
                self.wire.append(bytes(data)); self.reader.feed_data(bytes(data))
            def close(self):
                self.closed = True; self.reader.feed_eof()
        async def go(cv, inbound):
            link = _Link(self.der)
            m = _Mirror(link, "dialer" if not inbound else "listener", _SSL(self.der))
            return await cv._handshake(m.reader, m, inbound), m
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 1.0):
            rb, mb = asyncio.run(go(self.b, False))     # dialer sees a greeting with "ek": not a listener's
            ra, ma = asyncio.run(go(self.a, True))      # listener sees a greeting without "ek"
        self.assertEqual((ra, rb), (None, None))
        self.assertEqual(len(mb.wire), 1, "the dialer sent its greeting only, no signature")
        self.assertEqual(len(ma.wire), 1, "the listener sent its greeting only")

    def test_same_direction_reflection_in_session(self):
        """Key separation: a side's own finished frame never verifies as the peer's, and a dialer
        frame never opens under the dialer's own receive key."""
        ss, th = os.urandom(32), os.urandom(32)
        d, l = PQ.Session(ss, th, dialer=True), PQ.Session(ss, th, dialer=False)
        fd = d.finished_frame()
        self.assertFalse(PQ.Session(ss, th, dialer=True).check_finished(fd[:4], fd[4:]))
        d2, l2 = PQ.Session(ss, th, dialer=True), PQ.Session(ss, th, dialer=False)
        fl = l2.finished_frame()
        self.assertTrue(d2.check_finished(fl[:4], fl[4:]))
        self.assertTrue(l.check_finished(fd[:4], fd[4:]))
        # same secret, another transcript hash: nothing verifies
        d3 = PQ.Session(ss, os.urandom(32), dialer=True)
        f3 = d3.finished_frame()
        self.assertFalse(PQ.Session(ss, th, dialer=False).check_finished(f3[:4], f3[4:]))


class TestEarlyData(_Greeting, unittest.TestCase):
    def test_plaintext_message_instead_of_greeting(self):
        """An application message sent before any greeting is refused; nothing reaches _on_msg."""
        seen = []
        async def on_msg(raw, m, q=None): seen.append(m)
        self.a._on_msg = on_msg; self.a.running = True
        for msg in ({"t": "tx", "d": {}}, {"t": "status", "h": 5}, {"t": "auth", "sig": "ab"}):
            async def go(msg=msg):
                link = _Link(self.der)
                d = json.dumps(msg).encode()
                link.l.reader.feed_data(len(d).to_bytes(4, "big") + d)
                await asyncio.wait_for(self.a._handle(link.l.reader, link.l, inbound=True), 10)
                return link
            link = asyncio.run(go())
            self.assertTrue(link.l.closed)
        self.assertEqual(seen, []); self.assertEqual(self.a.peers, {})
        self.assertEqual((self.a._hs_pending, self.a._hs_ip), (0, {}))

    def test_listener_sends_message_instead_of_finished(self):
        """The dialer side of V-105: a sealed application frame where the listener's finished frame
        belongs makes the dialer refuse (the existing suite tests the listener side)."""
        real = PQ.Session.finished_frame
        def fake(sess):
            return sess.channel.seal(b'{"t":"status","h":9}') if not hold[sess] else real(sess)
        hold = {}
        real_init = PQ.Session.__init__
        def init(sess, ss, th, dialer, **kw):
            real_init(sess, ss, th, dialer, **kw); hold[sess] = dialer
        with mock.patch.object(PQ.Session, "finished_frame", fake), \
                mock.patch.object(PQ.Session, "__init__", init), mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, rb, link = self.greet()
        self.assertIsNone(rb)
        self.assertEqual(self.b.stats.get("hs_bad_finished"), 1)
        self.assertFalse(hasattr(link.d, "_cairn_pq"))


class TestFraming(_Greeting, unittest.TestCase):
    def _listener_gets(self, raw, eof=True):
        async def go():
            link = _Link(self.der)
            link.l.reader.feed_data(raw)
            if eof: link.l.reader.feed_eof()
            return await asyncio.wait_for(self.a._handshake(link.l.reader, link.l, True), 10)
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 1.0):
            r = asyncio.run(go())
        self.assertIsNone(r)
        self.assertEqual((self.a._hs_pending, self.a._hs_ip), (0, {}), "pending counters released")

    def test_bad_greeting_frames(self):
        frame = lambda b: len(b).to_bytes(4, "big") + b
        self._listener_gets(b"\x00\x00\x00\x00")                          # empty frame
        self._listener_gets((T.HELLO_MAX + 1).to_bytes(4, "big"))         # oversized length: not read
        self._listener_gets((2 ** 32 - 1).to_bytes(4, "big"))
        self._listener_gets(frame(b'{"t":"hello"')[:-3])                   # truncated, then EOF
        self._listener_gets(b"\x00\x00")                                   # truncated header
        self._listener_gets(frame(b"\xff\xfe not json"))
        self._listener_gets(frame(b"[1,2,3]"))
        self._listener_gets(frame(b"[" * 8000 + b"]" * 8000))              # deep nesting (RecursionError)
        self._listener_gets(frame(b'{"t":"hello","v":3e999}'))
        self._listener_gets(frame(b'{"t":"hello","v":' + b"9" * 5000 + b"}"))   # int-string limit
        self._listener_gets(b"", eof=False)                                # silence: per-step timeout
        self.assertGreaterEqual(self.a.stats.get("auth_fail", 0), 11)

    def test_oversized_finished_header(self):
        """A finished frame whose header announces a huge length is refused without reading it."""
        def hook(who, data):
            if who == "dialer" and _sealed(data):
                return (2 ** 31).to_bytes(4, "big") + data[4:]
            return data
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 2.0):
            ra, _rb, _l = self.greet(hook)
        self.assertIsNone(ra)
        self.assertEqual(self.a.stats.get("hs_bad_finished"), 1)


class TestVersionConfusion(_Greeting, unittest.TestCase):
    def test_versions_and_kex_names(self):
        cases = [("dialer", lambda m: dict(m, v=4)), ("listener", lambda m: dict(m, v=4)),
                 ("dialer", lambda m: dict(m, v=3.0)), ("listener", lambda m: dict(m, v="3")),
                 ("dialer", lambda m: dict(m, kex="ML-KEM-1024")), ("listener", lambda m: dict(m, kex="ml-kem-768")),
                 ("dialer", lambda m: dict(m, net=NET + "\u200b")), ("listener", lambda m: dict(m, cid="ab" * 32))]
        for side, fn in cases:
            def hook(who, data, side=side, fn=fn):
                return _rewrite(data, fn) if who == side and b'"hello"' in data else data
            with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 1.0):
                ra, rb, link = self.greet(hook)
            self.assertIsNone(ra if side == "dialer" else rb, (side, fn({"v": 3})))
            self.assertFalse(hasattr(link.l, "_cairn_pq") and hasattr(link.d, "_cairn_pq"))

    def test_transcripts_carry_version_and_algorithms(self):
        kw = dict(chain_id="", pk_client=b"c", pk_server=b"s", kem_ek=b"e", hello_c=bytes(32), hello_s=bytes(32))
        t = codec.decode(T.auth_transcript(NET, "fp", "n1", "n2", "c", **kw))
        self.assertEqual((t["v"], t["kex"], t["aead"], t["role"]), (3, "ML-KEM-768", "ChaCha20-Poly1305", "c"))


class TestKnownMitmInMemory(_Greeting, unittest.TestCase):
    def test_dialer_shown_another_certificate(self):
        """The dialer sees a relay's certificate (as through a TLS-terminating relay): its signature
        names that fingerprint, so the listener refuses before signing anything itself."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        mcert, _mk, _fp = T.generate_self_signed("relay")
        mder = x509.load_pem_x509_certificate(mcert).public_bytes(serialization.Encoding.DER)
        calls = []
        real_sign = self.a.reg.sign
        def sign(*a, **k):
            if a[2] is self.a.sk: calls.append(1)                 # the listener's own signatures only
            return real_sign(*a, **k)
        async def go():
            link = _Link(self.der); link.d.ssl_obj = _SSL(mder)
            with mock.patch.object(self.a.reg, "sign", sign), mock.patch.object(T, "HANDSHAKE_TIMEOUT", 1.0):
                async def side(cv, end, inbound):
                    r = await cv._handshake(end.reader, end, inbound)
                    if r is None: end.close()
                    return r
                return await asyncio.gather(side(self.a, link.l, True), side(self.b, link.d, False))
        ra, rb = asyncio.run(go())
        self.assertEqual((ra, rb), (None, None))
        self.assertEqual(calls, [], "the listener never signed for an unproven dialer")


# ====================================================================== property tests
_hexb = st.binary(min_size=1, max_size=64)
_txt = lambda **k: st.text(alphabet=st.characters(blacklist_categories=("Cs",)), **k)   # encodable text
_FIELDS = ("net", "cid", "fp", "nc", "ns", "pkc", "pks", "ek", "hc", "hs")


def _tkw(f):
    return dict(chain_id=f["cid"], pk_client=f["pkc"], pk_server=f["pks"], kem_ek=f["ek"],
                hello_c=f["hc"], hello_s=f["hs"])


class TestTranscriptProperties(unittest.TestCase):
    @settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
    @given(st.fixed_dictionaries({
        "net": _txt(min_size=1, max_size=20), "cid": st.sampled_from(["", "ab" * 32, "cd" * 8]),
        "fp": st.text(alphabet="0123456789abcdef", min_size=64, max_size=64),
        "nc": st.text(alphabet="0123456789abcdef", min_size=32, max_size=32),
        "ns": st.text(alphabet="0123456789abcdef", min_size=32, max_size=32),
        "pkc": _hexb, "pks": _hexb, "ek": _hexb, "ct": _hexb,
        "hc": st.binary(min_size=32, max_size=32), "hs": st.binary(min_size=32, max_size=32)}),
        st.sampled_from(_FIELDS + ("ct",)), st.data())
    def test_every_field_is_bound(self, f, which, data):
        def all_of(g):
            c = T.auth_transcript(g["net"], g["fp"], g["nc"], g["ns"], "c", **_tkw(g))
            s = T.auth_transcript(g["net"], g["fp"], g["nc"], g["ns"], "s", kem_ct=g["ct"], **_tkw(g))
            h = T.session_transcript_hash(g["net"], g["fp"], g["nc"], g["ns"], kem_ct=g["ct"], **_tkw(g))
            return c, s, h
        g = dict(f)
        old = g[which]
        if isinstance(old, bytes):
            new = data.draw(st.binary(min_size=32, max_size=32) if which in ("hc", "hs") else _hexb)
        elif which == "cid":
            new = data.draw(st.sampled_from(["", "ab" * 32, "cd" * 8, "ef" * 20]))
        else:
            new = data.draw(_txt(min_size=1, max_size=70))
        if new == old: return
        g[which] = new
        c0, s0, h0 = all_of(f); c1, s1, h1 = all_of(g)
        if which != "ct": self.assertNotEqual(c0, c1, which)
        self.assertNotEqual(s0, s1, which); self.assertNotEqual(h0, h1, which)
        self.assertNotEqual(c0, s0); self.assertNotEqual(PQ.transcript_hash(s0), h0)

    @settings(max_examples=200, deadline=None)
    @given(st.fixed_dictionaries({"t": st.just("hello"), "v": st.just(3), "net": _txt(min_size=1, max_size=40),
                                  "cid": st.sampled_from(["", "ab" * 32]),
                                  "pk": st.binary(min_size=1, max_size=40).map(bytes.hex),
                                  "n": st.binary(min_size=16, max_size=16).map(bytes.hex), "kex": st.just(T.KEX)},
                                 optional={"sw": st.text(alphabet=[chr(c) for c in range(33, 127)], min_size=1, max_size=32),
                                           "mf": st.integers(0, T.MF_MAX)}),
           st.booleans())
    def test_greeting_hash_reencoding_and_injectivity(self, h, ascii_only):
        T.check_hello(h, dialer=False)
        wire = json.dumps(h, ensure_ascii=ascii_only, indent=None if ascii_only else 2)
        back = json.loads(wire)
        self.assertEqual(T.hello_hash(back), T.hello_hash(h), "JSON spelling never changes the hash")
        for k in ("sw", "mf", "n", "net"):
            g = dict(h)
            if k == "mf": g["mf"] = (h.get("mf", 0) + 1) % (T.MF_MAX + 1)
            elif k == "sw": g["sw"] = "A" if h.get("sw") != "A" else "B"
            elif k == "n": g["n"] = ("0" if h["n"][0] != "0" else "1") + h["n"][1:]
            else: g["net"] = h["net"] + "x"
            if g != h: self.assertNotEqual(T.hello_hash(g), T.hello_hash(h), k)

    @settings(max_examples=100, deadline=None)
    @given(st.binary(min_size=1, max_size=64))
    def test_hex_has_one_spelling(self, b):
        lo = b.hex(); up = lo.upper()
        self.assertTrue(T._hexfield(lo, 2, 200))
        if up != lo:
            self.assertFalse(T._hexfield(up, 2, 200), "bytes.fromhex would accept it; the check must not")
        self.assertFalse(T._hexfield(lo + " ", 2, 200)); self.assertFalse(T._hexfield(lo + "\n", 2, 200))

    @settings(max_examples=200, deadline=None)
    @given(st.dictionaries(st.text(max_size=6), st.one_of(st.text(max_size=8), st.integers(0, 2 ** 70),
                                                          st.binary(max_size=8)), max_size=5),
           st.dictionaries(st.text(max_size=6), st.one_of(st.text(max_size=8), st.integers(0, 2 ** 70),
                                                          st.binary(max_size=8)), max_size=5))
    def test_codec_injective_on_flat_maps(self, a, b):
        try:
            ea, eb = codec.encode(a), codec.encode(b)
        except UnicodeEncodeError:
            return                                     # lone surrogates: refused by the codec
        self.assertEqual(ea == eb, a == b)
        self.assertEqual(codec.decode(ea), a)


# ====================================================================== live: real TLS on 9260-9279
async def _serve(cv, port):
    cv._my_fp = T.cert_fingerprint(cv.tls["cert"]); cv.running = True
    ctx = T.open_server_context(cv.tls["cert"], cv.tls["key"], cv.tls["network"])
    return await asyncio.start_server(cv._handle, "127.0.0.1", port, ssl=ctx)


async def _relay(listen_port, target_port, cert, key, log, tamper=None):
    """A man in the middle that terminates TLS on both sides and relays the plaintext (logging it)."""
    sctx = T.open_server_context(cert, key, NET)
    async def h(r, w):
        try:
            tr, tw = await asyncio.open_connection("127.0.0.1", target_port, ssl=T.open_client_context(NET),
                                                   server_hostname="cairn")
        except Exception:
            w.close(); return
        async def pump(src, dst, tag):
            try:
                while True:
                    d = await src.read(65536)
                    if not d: break
                    log.append((tag, d))
                    if tamper is not None: d = tamper(tag, d)
                    dst.write(d); await dst.drain()
            except Exception:
                pass
            finally:
                try: dst.close()
                except Exception: pass
        await asyncio.gather(pump(r, tw, "c2s"), pump(tr, w, "s2c"))
    return await asyncio.start_server(h, "127.0.0.1", listen_port, ssl=sctx)


class _LiveBase(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory(); d = self._d.name
        _vals, stakes, genesis = _setup()
        ka, kb, kc = _keys(3)
        self.a = _cv(d, "a", ka, stakes, genesis, P0 + 0, [], _open_tls("a"))
        self.b = _cv(d, "b", kb, stakes, genesis, P0 + 1, [], _open_tls("b"))
        self.c = _cv(d, "c", kc, stakes, genesis, P0 + 2, [], _open_tls("c"))
        for cv in (self.a, self.b, self.c): cv.IDLE_TIMEOUT = 30.0

    def tearDown(self):
        for cv in (self.a, self.b, self.c):
            cv.running = False
            for (w, _q) in list(cv.peers.values()):
                try: w.close()
                except Exception: pass
            cv.node.db.close()
        self._d.cleanup()


class TestLiveMitm(_LiveBase):
    def test_tls_terminating_relay_refused_by_node(self):
        mcert, mkey, _ = T.generate_self_signed("relay")
        log = []
        async def go():
            sb = await _serve(self.b, P0 + 1); sm = await _relay(P0 + 3, P0 + 1, mcert, mkey, log)
            try:
                r, w = await self.a._open_conn("127.0.0.1", P0 + 3)
                self.a.running = True
                await asyncio.wait_for(self.a._handle(r, w, inbound=False), 30)
                await asyncio.sleep(0.3)
            finally:
                sb.close(); sm.close()
        asyncio.run(go())
        self.assertEqual((self.a.peers, self.b.peers), ({}, {}))
        self.assertGreaterEqual(self.b.stats.get("auth_fail", 0), 1)
        self.assertGreaterEqual(self.a.stats.get("auth_fail", 0), 1)
        self.assertFalse(any(b'"ct"' in d for tag, d in log if tag == "s2c"), "the listener never encapsulated")

    def test_tls_terminating_relay_refused_by_wallet(self):
        mcert, mkey, _ = T.generate_self_signed("relay")
        tx, _p = _signed_tx(None)
        seen = []
        async def on_msg(raw, m, q=None): seen.append(m)
        self.b._on_msg = on_msg
        async def go():
            sb = await _serve(self.b, P0 + 1); sm = await _relay(P0 + 4, P0 + 1, mcert, mkey, [])
            try:
                with self.assertRaises(wallet.SubmitError) as cm:
                    await wallet.submit_open(tx, "127.0.0.1", P0 + 4, NET, chain_id="")
                return str(cm.exception)
            finally:
                sb.close(); sm.close()
        msg = asyncio.run(go())
        self.assertIn("interception", msg)
        self.assertEqual(seen, [])

    def test_relay_with_the_servers_own_tls_key_sees_only_sealed_frames(self):
        """If the TLS layer is fully compromised (the relay holds B's certificate AND key, so the
        fingerprint matches), the ML-DSA/ML-KEM layer still holds: the relay can pass frames on, but
        reads nothing after the greeting and cannot alter a frame unnoticed."""
        log = []; state = {"flip": False}
        def tamper(tag, d):
            if state["flip"] and tag == "c2s":
                b = bytearray(d); b[-1] ^= 1; state["flip"] = False; return bytes(b)
            return d
        got = []
        async def on_msg(raw, m, q=None): got.append(m)
        self.b._on_msg = on_msg
        marker = "MARKER-" + os.urandom(8).hex()
        async def go():
            sb = await _serve(self.b, P0 + 1)
            sm = await _relay(P0 + 5, P0 + 1, self.b.tls["cert"], self.b.tls["key"], log, tamper)
            try:
                r, w = await self.a._open_conn("127.0.0.1", P0 + 5)
                self.a.running = True
                ta = asyncio.create_task(self.a._handle(r, w, inbound=False))
                for _ in range(100):
                    await asyncio.sleep(0.05)
                    if self.a.peers and self.b.peers: break
                (wq,) = [q for (_w, q) in self.a.peers.values()]
                self.a._send(wq, {"t": "getaddr", "x": marker}, "test")
                for _ in range(60):
                    await asyncio.sleep(0.05)
                    if got: break
                state["flip"] = True
                self.a._send(wq, {"t": "getaddr", "x": marker + "2"}, "test")
                for _ in range(60):
                    await asyncio.sleep(0.05)
                    if self.b.stats.get("pq_frame_refused"): break
                ta.cancel()
            finally:
                sb.close(); sm.close()
        asyncio.run(go())
        self.assertEqual([m.get("x") for m in got if m.get("t") == "getaddr"], [marker], "first frame delivered")
        self.assertEqual(self.b.stats.get("pq_frame_refused"), 1, "the altered frame closed the link")
        wire = b"".join(d for _t, d in log)
        self.assertNotIn(marker.encode(), wire, "the relay never saw a payload")
        self.assertIn(b'"hello"', wire, "(the greeting itself is readable to whoever breaks TLS)")


class TestLiveConcurrency(_LiveBase):
    def test_simultaneous_open_and_duplicate_dials(self):
        async def dial(src, port):
            r, w = await src._open_conn("127.0.0.1", port)
            src.running = True
            return asyncio.create_task(src._handle(r, w, inbound=False))
        async def go():
            sa = await _serve(self.a, P0 + 0); sb = await _serve(self.b, P0 + 1)
            try:
                tasks = await asyncio.gather(dial(self.a, P0 + 1), dial(self.b, P0 + 0), dial(self.a, P0 + 1))
                await asyncio.sleep(2.0)
                snap = {"a": [(q.ident, q.inbound) for (_w, q) in self.a.peers.values()],
                        "b": [(q.ident, q.inbound) for (_w, q) in self.b.peers.values()]}
                for t in tasks: t.cancel()
                return snap
            finally:
                sa.close(); sb.close()
        snap = asyncio.run(go())
        print(f"\n[concurrency] A: {sorted(inb for i, inb in snap['a'])}  B: {sorted(inb for i, inb in snap['b'])}")
        self.assertLessEqual(sum(1 for i, inb in snap["a"] if i == self.b.me and not inb), 1)
        self.assertLessEqual(sum(1 for i, inb in snap["b"] if i == self.a.me and inb), 1)
        self.assertIn((self.b.me, True), snap["a"], "B's dial to A was admitted alongside A's dial to B")
        self.assertGreaterEqual(self.a.stats.get("admit_duplicate", 0) + self.b.stats.get("admit_duplicate", 0), 1)


class TestLiveWalletIdentity(_LiveBase):
    def test_wrong_node_identity_nothing_sent(self):
        tx, _p = _signed_tx(None)
        seen = []
        async def on_msg(raw, m, q=None): seen.append(m)
        self.b._on_msg = on_msg
        async def go():
            sb = await _serve(self.b, P0 + 6)
            try:
                with self.assertRaises(wallet.SubmitError) as cm:
                    await wallet.submit_open(tx, "127.0.0.1", P0 + 6, NET, node_id=self.c.me, chain_id="")
                await asyncio.sleep(0.3)
                return str(cm.exception)
            finally:
                sb.close()
        msg = asyncio.run(go())
        self.assertIn("not the expected", msg)
        self.assertEqual(seen, [], "no transaction or other message reached the node")

    def test_wallet_refuses_message_in_place_of_finished(self):
        tx, _p = _signed_tx(None)
        real = PQ.Session.finished_frame
        hold = {}
        real_init = PQ.Session.__init__
        def init(sess, ss, th, dialer, **kw):
            real_init(sess, ss, th, dialer, **kw); hold[sess] = dialer
        def fake(sess):
            return sess.channel.seal(b'{"t":"status","h":1}') if not hold[sess] else real(sess)
        async def go():
            sb = await _serve(self.b, P0 + 7)
            try:
                with mock.patch.object(PQ.Session, "finished_frame", fake), mock.patch.object(PQ.Session, "__init__", init):
                    with self.assertRaises(wallet.SubmitError) as cm:
                        await wallet.submit_open(tx, "127.0.0.1", P0 + 7, NET, chain_id="", timeout=3.0)
                return str(cm.exception)
            finally:
                sb.close()
        self.assertIn("did not confirm the connection keys", asyncio.run(go()))


# ====================================================================== findings
class TestFindingDialBackoff(_LiveBase):
    """X-1: _dial_loop resets its backoff as soon as TLS connects and re-dials every ~1 s, whatever
    happens after: a seed that refuses us after the handshake (other identity, full, banned) gets a
    full post-quantum handshake from every such node every second, forever."""
    # X-1: fixed in RC8 (was an expected failure in the RC7 review)
    def test_refused_seed_is_backed_off(self):
        self.a.tls["expect"] = {("127.0.0.1", P0 + 8): self.c.me}          # the seed "changed identity"
        times = []
        real = self.a._admit
        def admit(ident, inbound, ip, expected=None):
            times.append(time.monotonic()); return real(ident, inbound, ip, expected)
        self.a._admit = admit
        async def go():
            sb = await _serve(self.b, P0 + 8)
            self.a.running = True
            t = asyncio.create_task(self.a._dial_loop("127.0.0.1", P0 + 8))
            await asyncio.sleep(8.0)
            self.a.running = False; t.cancel(); sb.close()
        asyncio.run(go())
        gaps = [b - a for a, b in zip(times, times[1:])]
        print(f"\n[X-1] {len(times)} refused handshakes in 8 s; gaps {[round(g, 2) for g in gaps]}")
        self.assertGreaterEqual(self.a.stats.get("admit_wrong_identity", 0), 2)
        self.assertGreaterEqual(max(gaps), 2.0, "backoff should grow after repeated refusals")

    # X-1 (second form): fixed in RC8 (was an expected failure in the RC7 review)
    def test_slow_handshake_is_not_dialed_again(self):
        """A seed that completes TLS but answers the greeting slowly: the loop opens a new connection
        every second while the first is still pending, each holding an outbound handshake slot."""
        cert, key, _ = T.generate_self_signed("stall")
        async def stall(r, w):
            async def drain_all():
                while await r.read(65536): pass
            try: await asyncio.wait_for(drain_all(), 15)
            except Exception: pass
            w.close()
        peak = [0]
        async def go():
            srv = await asyncio.start_server(stall, "127.0.0.1", P0 + 9, ssl=T.open_server_context(cert, key, NET))
            self.a.running = True
            t = asyncio.create_task(self.a._dial_loop("127.0.0.1", P0 + 9))
            for _ in range(60):
                await asyncio.sleep(0.1); peak[0] = max(peak[0], self.a._hs_out)
            self.a.running = False; t.cancel(); srv.close()
        asyncio.run(go())
        print(f"\n[X-1b] peak concurrent outbound handshakes to one seed in 6 s: {peak[0]}")
        self.assertLessEqual(peak[0], 1)


class TestFindingHandshakeDeadline(_Greeting, unittest.TestCase):
    """X-2: HANDSHAKE_TIMEOUT bounds each read, not the handshake: an unauthenticated dialer that
    trickles its messages holds a pending-handshake slot about three timeouts (hello, auth, finished)."""
    # X-2: fixed in RC8 (was an expected failure in the RC7 review)
    def test_slot_held_at_most_one_timeout(self):
        pk, _sk = reg.get(SUITE).keygen()
        ek, _dk = PQ.kem_keygen()
        hello = {"t": "hello", "v": 3, "net": NET, "cid": "", "pk": pk.hex(), "n": "ab" * 16, "kex": T.KEX,
                 "ek": ek.hex()}
        async def go():
            link = _Link(self.der)
            async def attacker():
                await asyncio.sleep(0.9)
                d = json.dumps(hello).encode(); link.l.reader.feed_data(len(d).to_bytes(4, "big") + d)
            t0 = time.monotonic()
            r, _ = await asyncio.gather(self.a._handshake(link.l.reader, link.l, True), attacker())
            return r, time.monotonic() - t0
        with mock.patch.object(T, "HANDSHAKE_TIMEOUT", 1.0):
            r, dt = asyncio.run(go())
        print(f"\n[X-2] slot held {dt:.2f} s with HANDSHAKE_TIMEOUT = 1.0 s")
        self.assertIsNone(r)
        self.assertLessEqual(dt, 1.2)


class TestFindingPendingSlots(_LiveBase):
    """X-2 consequence: idle TLS connections fill MAX_PENDING_HANDSHAKES; an honest peer (a validator
    too: its identity is unknown before the handshake) is refused while they are held."""
    # X-2: fixed in RC8 (was an expected failure in the RC7 review)
    def test_honest_peer_admitted_while_idle_connections_held(self):
        self.b.MAX_PENDING_HANDSHAKES = 8                       # the default is 32; smaller for the test
        async def go():
            sb = await _serve(self.b, P0 + 10)
            idle = []
            try:
                for _ in range(8):
                    idle.append(await asyncio.open_connection("127.0.0.1", P0 + 10, ssl=T.open_client_context(NET),
                                                              server_hostname="cairn"))
                await asyncio.sleep(0.3)
                r, w = await self.a._open_conn("127.0.0.1", P0 + 10)
                self.a.running = True
                t = asyncio.create_task(self.a._handle(r, w, inbound=False))
                await asyncio.sleep(2.0)
                ok = any(q.ident == self.b.me for (_w, q) in self.a.peers.values())
                t.cancel(); return ok
            finally:
                for (_r, w) in idle: w.close()
                sb.close()
        ok = asyncio.run(go())
        print(f"\n[X-2b] honest dial admitted while 8/8 slots idle: {ok}; hs_overload={self.b.stats.get('hs_overload')}")
        self.assertTrue(ok)


class TestFindingBannedPaysHandshake(_Greeting, unittest.TestCase):
    """X-3: a banned address is refused only after the full handshake (verify, ML-KEM encapsulation
    and an ML-DSA signature by the node); it could be refused at accept time."""
    # X-3: fixed in RC8 (was an expected failure in the RC7 review)
    def test_banned_ip_refused_before_signing(self):
        self.a._banned_ip["127.0.0.1"] = time.monotonic() + 3600
        n = [0]; real = self.a.reg.sign
        def sign(*a, **k):
            if a[2] is self.a.sk: n[0] += 1                       # the node's own signatures only
            return real(*a, **k)
        with mock.patch.object(self.a.reg, "sign", sign):
            ra, _rb, _l = self.greet()
        admitted = ra is not None and self.a._admit(ra, True, "127.0.0.1")
        self.assertFalse(admitted)
        self.assertEqual(n[0], 0, "the node signed for a banned address")


class TestFindingPeerKeyCollision(_Greeting, unittest.TestCase):
    """X-4: self.peers is keyed by the remote "ip:port". An inbound connection whose source address
    equals an outbound peer's address (same host or NAT, source port = that peer's listening port)
    replaces the outbound entry; the outbound link keeps running unlisted, and when the inbound one
    closes it removes the entry, so the dial loop and broadcasts lose the outbound peer."""
    # X-4: fixed in RC8 (was an expected failure in the RC7 review)
    def test_inbound_cannot_displace_outbound(self):
        _vals, stakes, genesis = _setup()
        (kc,) = _keys(1)
        c = _cv(self._d.name, "c", kc, stakes, genesis, 0, [], _open_tls("c"))
        self.a.running = True; self.a.IDLE_TIMEOUT = 30.0
        class _At(_End):
            def get_extra_info(self, k):
                return ("10.9.9.9", 7200) if k == "peername" else super().get_extra_info(k)
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        bder = x509.load_pem_x509_certificate(self.b.tls["cert"]).public_bytes(serialization.Encoding.DER)
        self.b._my_fp = T.cert_fingerprint(self.b.tls["cert"])
        async def go():
            l1 = _Link(bder); l1.d.__class__ = _At                  # A dials B at 10.9.9.9:7200
            t1 = asyncio.create_task(self.a._handle(l1.d.reader, l1.d, inbound=False))
            rb = await self.b._handshake(l1.l.reader, l1.l, True)
            await asyncio.sleep(0.2)
            out_q = self.a.peers["10.9.9.9:7200"][1]
            l2 = _Link(self.der); l2.l.__class__ = _At              # C dials A from 10.9.9.9:7200
            t2 = asyncio.create_task(self.a._handle(l2.l.reader, l2.l, inbound=True))
            rc = await c._handshake(l2.d.reader, l2.d, False)
            await asyncio.sleep(0.2)
            l2.d.close(); await asyncio.sleep(0.2)                  # C goes away
            listed = any(q is out_q for (_w, q) in self.a.peers.values())
            t1.cancel(); t2.cancel()
            return rb, rc, listed
        try:
            rb, rc, listed = asyncio.run(go())
        finally:
            c.node.db.close()
        self.assertEqual((rb, rc), (self.a.me, self.a.me))
        self.assertTrue(listed, "the outbound link to B is still a listed peer")


class TestFindingSeedIdCase(unittest.TestCase):
    """X-5: the network file's seed "id" (and the wallet's --node-id) is validated with parse_address,
    which accepts the all-capitals spelling, but compared as text with the lower-case identity the
    handshake proves: a seed written in capitals is never connected to (fail-closed, silent)."""
    # X-5: fixed in RC8 (was an expected failure in the RC7 review)
    def test_capitalised_seed_id_matches(self):
        (k,) = _keys(1)
        up = k[0].upper()
        self.assertEqual(parse_address(up), parse_address(k[0]), "accepted by validation")
        pins = CN.seed_pins({"seeds": [{"host": "203.0.113.5", "port": 7200, "id": up}]}, None)
        self.assertEqual(pins[("203.0.113.5", 7200)], k[0])


class TestProductionModes(unittest.TestCase):
    """Item 10 evidence: cairn_node builds only open-mode transport; the library accepts pinned and
    plaintext configurations without a guard (X-6, hardening)."""
    def test_cairn_node_only_builds_open_mode(self):
        import inspect, re
        src = inspect.getsource(CN)
        modes = re.findall(r'"mode"\s*:\s*"([a-z]+)"', src)
        self.assertEqual(set(modes), {"open"})
        self.assertNotIn("tls=None", src)
        self.assertNotIn("peer_certs", src)

    def test_library_accepts_plaintext_on_a_chain_with_an_id(self):
        with tempfile.TemporaryDirectory() as d:
            _vals, stakes, genesis = _setup()
            (k,) = _keys(1)
            cv = _cv(d, "p", k, stakes, genesis, 0, [], None)
            cv.node.chain_id = "ab" * 32
            self.assertFalse(cv._open_mode(), "constructed without complaint: plaintext, no chain binding")
            cv.node.db.close()


if __name__ == "__main__":
    unittest.main()
