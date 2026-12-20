"""
proto.test_pq_transport — the post-quantum layer of the open-mode transport (V-027).
Run: python -m proto.test_pq_transport

1. ML-KEM-768 wrappers: round trip on the chosen backend; OpenSSL (`cryptography`) and `pqcrypto`
   interoperate in both directions (two independent FIPS 203 implementations agree); the FIPS 203
   encapsulation-key check; wrong sizes refused; an altered ciphertext gives an unrelated secret.
2. Key schedule: direction keys differ; every transcript field and the shared secret change them.
3. Frame channel: round trip; altered body or length, replayed, reordered, reflected frames and
   frames under the wrong keys are refused, and the channel stays dead afterwards; frame and byte limits.
4. The greeting between two ConsensusValidators, over an in-memory link whose "attacker" can read and
   rewrite every greeting message (standing for someone who has broken TLS): honest run; substituted
   KEM key; substituted or altered ciphertext; downgrade attempts (layer stripped, version 1 peer).
5. A node's read loop closes the connection on a replayed frame and at the frame limit.
6. The wallet refuses a version-1 node with a clear message.
7. Live (ports 9500-9599): four validators and a joining full node finalize blocks with every link
   sealed, and the wallet delivers a transfer that is finalized.
"""
import asyncio, hashlib, json, os, ssl, tempfile, unittest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from . import pqkex as PQ
from . import transport as T
from . import wallet
from .bft_net import ConsensusValidator
from .consensus_min import Tx, sign_tx
from .test_onboarding import reg, SUITE, _setup, _keys, _cv, _open_tls, NET

PORT0 = 9500                                   # this suite's live and loopback ports: 9500-9599


def _impls():
    out = []
    for cls in (PQ._OpenSSL, PQ._PQClean):
        try: out.append(cls())
        except Exception: pass
    return out


class TestKem(unittest.TestCase):
    def test_backend_and_round_trip(self):
        print(f"\n    ML-KEM-768 backend: {PQ.backend_name()}")
        self.assertNotEqual(PQ.backend_name(), "none")
        for _ in range(20):
            ek, dk = PQ.kem_keygen()
            self.assertEqual(len(ek), PQ.EK_SIZE); self.assertTrue(PQ.ek_valid(ek))
            ct, ss = PQ.kem_encaps(ek)
            self.assertEqual((len(ct), len(ss)), (PQ.CT_SIZE, PQ.SS_SIZE))
            self.assertEqual(PQ.kem_decaps(dk, ct), ss)

    def test_two_implementations_interoperate(self):
        impls = _impls()
        if len(impls) < 2: self.skipTest("only one ML-KEM implementation installed")
        for a in impls:
            for b in impls:
                for _ in range(10):
                    ek, dk = PQ.kem_keygen(impl=a)
                    ct, ss = PQ.kem_encaps(ek, impl=b)
                    self.assertEqual(PQ.kem_decaps(dk, ct, impl=a), ss, (a.name, b.name))

    def test_altered_ciphertext_gives_unrelated_secret(self):
        for impl in _impls():
            ek, dk = PQ.kem_keygen(impl=impl)
            ct, ss = PQ.kem_encaps(ek, impl=impl)
            bad = bytearray(ct); bad[100] ^= 1
            ss2 = PQ.kem_decaps(dk, bytes(bad), impl=impl)
            self.assertNotEqual(ss2, ss, impl.name)       # implicit rejection: no error, different secret
            th = hashlib.sha256(b"t").digest()
            a = PQ.channel_for(ss, th, dialer=True); b = PQ.channel_for(ss2, th, dialer=False)
            f = a.seal(b"hello")
            with self.assertRaises(PQ.ChannelError): b.open(f[:4], f[4:])

    def test_size_and_fips203_key_checks(self):
        ek, dk = PQ.kem_keygen()
        for bad in (ek[:-1], ek + b"\x00", b"", "00" * 1184, None):
            self.assertFalse(PQ.ek_valid(bad))
            with self.assertRaises((ValueError, TypeError)): PQ.kem_encaps(bad)
        # a coefficient >= q = 3329 fails the FIPS 203 modulus check, and encapsulation refuses the key
        b = bytearray(ek); b[0] = 0xFF; b[1] |= 0x0F     # first coefficient = 4095
        self.assertFalse(PQ.ek_valid(bytes(b)))
        with self.assertRaises(ValueError): PQ.kem_encaps(bytes(b))
        b = bytearray(ek); b[0] = 0x01; b[1] = (b[1] & 0xF0) | 0x0D   # first coefficient = 0xD01 = 3329
        self.assertFalse(PQ.ek_valid(bytes(b)))
        b = bytearray(ek); b[0] = 0x00; b[1] = (b[1] & 0xF0) | 0x0D   # 0xD00 = 3328 = q - 1 is fine
        self.assertTrue(PQ.ek_valid(bytes(b)))
        b = bytearray(ek); b[1151] = 0xFF; b[1150] |= 0xF0            # last coefficient = 4095
        self.assertFalse(PQ.ek_valid(bytes(b)))
        self.assertTrue(PQ.ek_valid(ek[:1152] + b"\xff" * 32), "the 32-byte seed rho is not range-checked")
        ct, _ss = PQ.kem_encaps(ek)
        for bad in (ct[:-1], ct + b"\x00", b""):
            with self.assertRaises(ValueError): PQ.kem_decaps(dk, bad)


class TestKeySchedule(unittest.TestCase):
    F = dict(pk_client=b"A" * 1312, pk_server=b"B" * 1312, kem_ek=b"E" * 1184, kem_ct=b"C" * 1088)

    def _th(self, **ch):
        f = dict(self.F); args = {"net": NET, "fp": "ab" * 32, "nc": "11" * 16, "ns": "22" * 16}
        for k in list(ch):
            if k in args: args[k] = ch.pop(k)
        f.update(ch)
        return T.session_transcript_hash(args["net"], args["fp"], args["nc"], args["ns"], **f)

    def test_keys(self):
        ss = b"s" * 32; th = self._th()
        c2s, s2c = PQ.session_keys(ss, th)
        self.assertNotEqual(c2s, s2c)
        self.assertEqual(PQ.session_keys(ss, th), (c2s, s2c), "deterministic")
        self.assertNotEqual(PQ.session_keys(b"t" * 32, th), (c2s, s2c))
        for ch in ({"net": "other"}, {"fp": "cd" * 32}, {"nc": "33" * 16}, {"ns": "44" * 16},
                   {"pk_client": b"X" * 1312}, {"pk_server": b"X" * 1312}, {"kem_ek": b"X" * 1184},
                   {"kem_ct": b"X" * 1088}):
            th2 = self._th(**ch)
            self.assertNotEqual(th2, th, ch)
            k2 = PQ.session_keys(ss, th2)
            self.assertNotIn(k2[0], (c2s, s2c)); self.assertNotIn(k2[1], (c2s, s2c))
        with self.assertRaises(ValueError): PQ.session_keys(b"s" * 31, th)
        with self.assertRaises(ValueError): T.session_transcript_hash(NET, "f", "n", "m", **dict(self.F, kem_ct=b""))

    def test_transcript_roles(self):
        f = {k: v for k, v in self.F.items() if k != "kem_ct"}
        with self.assertRaises(ValueError): T.auth_transcript(NET, "f", "n", "m", "c", kem_ct=b"C", **f)
        with self.assertRaises(ValueError): T.auth_transcript(NET, "f", "n", "m", "s", **f)
        with self.assertRaises(ValueError): T.auth_transcript(NET, "f", "n", "m", "x", **f)
        with self.assertRaises(TypeError): T.auth_transcript(NET, "f", "n", "m", "c")   # key-exchange fields required
        c = T.auth_transcript(NET, "f", "n", "m", "c", **f)
        self.assertIn(T.KEX.encode(), c); self.assertIn(b"E" * 1184, c)


def _pair():
    c2s, s2c = os.urandom(32), os.urandom(32)
    return PQ.Channel(c2s, s2c), PQ.Channel(s2c, c2s)


class TestChannel(unittest.TestCase):
    def test_round_trip_both_directions(self):
        a, b = _pair()
        for i in range(50):
            p = os.urandom(1 + i * 37)
            f = a.seal(p); self.assertEqual(len(f), 4 + len(p) + PQ.TAG)
            if len(p) >= 16: self.assertNotIn(p, f)   # a short plaintext can occur in random bytes by chance
            self.assertEqual(b.open(f[:4], f[4:]), p)
            g = b.seal(p[::-1]); self.assertEqual(a.open(g[:4], g[4:]), p[::-1])
        self.assertEqual(a.counters["sent"], 50); self.assertEqual(b.counters["received"], 50)
        with self.assertRaises(ValueError): a.seal(b"")

    def _dead_after(self, b, a):
        """A failed channel refuses even a valid next frame."""
        self.assertTrue(b.dead)
        f = a.seal(b"next")
        with self.assertRaises(PQ.ChannelError): b.open(f[:4], f[4:])

    def test_altered_body_and_length_refused(self):
        for where in ("body", "tag", "len"):
            a, b = _pair()
            f = bytearray(a.seal(b'{"t":"vote"}'))
            if where == "body": f[6] ^= 0x01
            elif where == "tag": f[-1] ^= 0x80
            else: f[3] -= 1
            hdr, body = bytes(f[:4]), bytes(f[4:]) if where != "len" else bytes(f[4:-1])
            with self.assertRaises(PQ.ChannelError): b.open(hdr, body)
            self._dead_after(b, a)

    def test_replay_and_reorder_refused(self):
        a, b = _pair()
        f0, f1 = a.seal(b"zero"), a.seal(b"one")
        self.assertEqual(b.open(f0[:4], f0[4:]), b"zero")
        with self.assertRaises(PQ.ChannelError): b.open(f0[:4], f0[4:])          # replay
        a, b = _pair()
        f0, f1 = a.seal(b"zero"), a.seal(b"one")
        with self.assertRaises(PQ.ChannelError): b.open(f1[:4], f1[4:])          # reordered (or f0 dropped)
        self._dead_after(b, a)

    def test_reflected_and_wrong_keys_refused(self):
        a, b = _pair()
        f = a.seal(b"to b")
        with self.assertRaises(PQ.ChannelError): a.open(f[:4], f[4:])            # sent back to its sender
        c, d = _pair()
        g = c.seal(b"other session")
        with self.assertRaises(PQ.ChannelError): b.open(g[:4], g[4:])            # another connection's keys
        k = os.urandom(32)
        with self.assertRaises(ValueError): PQ.Channel(k, k)                     # one key for both directions

    def test_limits(self):
        c2s, s2c = os.urandom(32), os.urandom(32)
        a = PQ.Channel(c2s, s2c, max_frames=3); b = PQ.Channel(s2c, c2s, max_frames=3)
        fs = [a.seal(b"x") for _ in range(3)]
        with self.assertRaises(PQ.LimitReached): a.seal(b"x")
        self.assertTrue(a.dead)
        for f in fs: b.open(f[:4], f[4:])
        a2 = PQ.Channel(c2s, s2c)                                                # sender without the limit
        for _ in range(3): a2.seal(b"x")
        f = a2.seal(b"x")
        with self.assertRaises(PQ.LimitReached): b.open(f[:4], f[4:])
        a = PQ.Channel(c2s, s2c, max_bytes=100); b = PQ.Channel(s2c, c2s, max_bytes=100)
        f = a.seal(b"y" * 60); b.open(f[:4], f[4:])
        with self.assertRaises(PQ.LimitReached): a.seal(b"y" * 41)
        self.assertEqual(PQ.Channel(c2s, s2c, max_frames=2 ** 70).max_frames, PQ.MAX_FRAMES, "never above the cap")
        self.assertLess(PQ.MAX_FRAMES, 2 ** 64, "the 64-bit nonce counter cannot wrap")


# ------------------------------------------------------------------ greeting over an in-memory link
class _SSL:
    def __init__(self, der): self.der = der
    def getpeercert(self, binary_form=False): return self.der


class _End:
    """One end of an in-memory link. Writes go through `hook(direction, data)` (the attacker)."""
    def __init__(self, link, name, ssl_obj=None):
        self.link, self.name, self.ssl_obj = link, name, ssl_obj
        self.reader = asyncio.StreamReader(); self.closed = False; self.wire = []
    def write(self, data):
        data = self.link.hook(self.name, bytes(data))
        self.wire.append(data)
        if data: self.link.other(self).reader.feed_data(data)
    async def drain(self): pass
    def close(self):
        self.closed = True
        self.link.other(self).reader.feed_eof()
    def is_closing(self): return self.closed
    async def wait_closed(self): pass
    def get_extra_info(self, k):
        if k == "peername": return ("127.0.0.1", 40000 if self.name == "dialer" else 9599)
        if k == "ssl_object": return self.ssl_obj
        return None


class _Link:
    def __init__(self, server_der, hook=None):
        self.d = _End(self, "dialer", _SSL(server_der)); self.l = _End(self, "listener")
        self.hook = hook or (lambda who, data: data)
    def other(self, e): return self.l if e is self.d else self.d


def _rewrite(data, fn):
    """Rewrite one length-prefixed JSON greeting frame."""
    m = json.loads(data[4:]); m = fn(m)
    d = json.dumps(m).encode(); return len(d).to_bytes(4, "big") + d


class _Greeting:
    def setUp(self):
        self._d = tempfile.TemporaryDirectory(); d = self._d.name
        vals, stakes, genesis = _setup()
        fa, fb = _keys(2)
        self.a = _cv(d, "a", fa, stakes, genesis, PORT0 + 90, [], _open_tls("a"))    # listener
        self.b = _cv(d, "b", fb, stakes, genesis, PORT0 + 91, [], _open_tls("b"))    # dialer
        self.a._my_fp = T.cert_fingerprint(self.a.tls["cert"])
        self.der = x509.load_pem_x509_certificate(self.a.tls["cert"]).public_bytes(serialization.Encoding.DER)

    def tearDown(self):
        for cv in (self.a, self.b): cv.node.db.close()
        self._d.cleanup()

    def greet(self, hook=None):
        async def side(cv, end, inbound):
            r = await cv._handshake(end.reader, end, inbound)
            if r is None: end.close()                       # as _handle does
            return r
        async def go():
            link = _Link(self.der, hook)                    # StreamReaders need the running loop
            ra, rb = await asyncio.gather(side(self.a, link.l, True), side(self.b, link.d, False))
            return ra, rb, link
        return asyncio.run(asyncio.wait_for(go(), 30))


class TestGreeting(_Greeting, unittest.TestCase):
    def test_honest(self):
        ra, rb, link = self.greet()
        self.assertEqual((ra, rb), (self.b.me, self.a.me))
        ca, cb = link.l._cairn_pq, link.d._cairn_pq
        f = cb.seal(b'{"t":"status","h":7}'); self.assertEqual(ca.open(f[:4], f[4:]), b'{"t":"status","h":7}')
        g = ca.seal(b"reply"); self.assertEqual(cb.open(g[:4], g[4:]), b"reply")
        self.assertNotIn(b"status", f, "the payload is not readable inside TLS either")
        hello = json.loads(link.d.wire[0][4:])
        self.assertEqual((hello["v"], hello["kex"]), (2, "ML-KEM-768"))
        self.assertTrue(PQ.ek_valid(bytes.fromhex(hello["ek"])))
        self.assertNotIn("ek", json.loads(link.l.wire[0][4:]), "only the dialer sends a key")
        auth = json.loads(link.l.wire[-1][4:]); self.assertEqual(len(bytes.fromhex(auth["ct"])), PQ.CT_SIZE)
        # a second connection gets unrelated keys (fresh ML-KEM key pair and nonces)
        _ra, _rb, link2 = self.greet()
        f2 = link2.d._cairn_pq.seal(b'{"t":"status","h":7}')
        self.assertNotEqual(f2, f)
        with self.assertRaises(PQ.ChannelError): ca.open(f2[:4], f2[4:])

    def test_substituted_kem_key_detected(self):
        evil_ek, _evil_dk = PQ.kem_keygen()                # attacker's own key: it could decapsulate
        def hook(who, data):
            if who == "dialer" and b'"hello"' in data:
                return _rewrite(data, lambda m: dict(m, ek=evil_ek.hex()))
            return data
        ra, rb, link = self.greet(hook)
        self.assertIsNone(ra, "the dialer's signature does not cover the attacker's key")
        self.assertIsNone(rb)
        self.assertFalse(any(b'"ct"' in w for w in link.l.wire), "no ciphertext sent for an unproven key")
        self.assertGreaterEqual(self.a.stats.get("auth_fail", 0), 1)

    def test_substituted_ciphertext_detected(self):
        seen = {}
        def hook(who, data):
            if who == "dialer" and b'"hello"' in data:
                seen["ek"] = bytes.fromhex(json.loads(data[4:])["ek"])
            if who == "listener" and b'"ct"' in data:
                ct, ss = PQ.kem_encaps(seen["ek"])      # attacker's own encapsulation: it knows ss
                seen["ss"] = ss
                return _rewrite(data, lambda m: dict(m, ct=ct.hex()))
            return data
        ra, rb, link = self.greet(hook)
        self.assertEqual(ra, self.b.me)                    # the listener saw an honest dialer ...
        self.assertIsNone(rb, "... but the dialer refuses a ciphertext the listener did not sign")
        self.assertFalse(hasattr(link.d, "_cairn_pq"))

    def test_altered_ciphertext_detected(self):
        def hook(who, data):
            if who == "listener" and b'"ct"' in data:
                def flip(m):
                    c = bytearray(bytes.fromhex(m["ct"])); c[0] ^= 1; return dict(m, ct=c.hex())
                return _rewrite(data, flip)
            return data
        ra, rb, _link = self.greet(hook)
        self.assertIsNone(rb)

    def test_layer_cannot_be_stripped(self):
        cases = {
            "dialer drops ek": ("dialer", lambda m: {k: v for k, v in m.items() if k != "ek"}),
            "dialer drops kex": ("dialer", lambda m: {k: v for k, v in m.items() if k != "kex"}),
            "dialer claims version 1": ("dialer", lambda m: dict({k: v for k, v in m.items() if k not in ("ek", "kex")}, v=1)),
            "listener claims version 1": ("listener", lambda m: dict({k: v for k, v in m.items() if k != "kex"}, v=1)),
            "listener drops kex": ("listener", lambda m: {k: v for k, v in m.items() if k != "kex"}),
            "listener names another kex": ("listener", lambda m: dict(m, kex="X25519")),
            "listener omits ct": ("listener-auth", lambda m: {k: v for k, v in m.items() if k != "ct"}),
        }
        for name, (side, fn) in cases.items():
            def hook(who, data, side=side, fn=fn):
                if side == "listener-auth":
                    return _rewrite(data, fn) if who == "listener" and b'"auth"' in data else data
                return _rewrite(data, fn) if who == side and b'"hello"' in data else data
            ra, rb, link = self.greet(hook)
            self.assertTrue(ra is None or rb is None, name)
            self.assertIsNone(rb if side.startswith("listener") else ra, name)
            self.assertFalse(hasattr(link.d, "_cairn_pq") and hasattr(link.l, "_cairn_pq"), name)
        self.assertGreaterEqual(self.a.stats.get("hs_wrong_version", 0), 1)
        self.assertGreaterEqual(self.b.stats.get("hs_wrong_version", 0), 1)

    def test_old_version_peer_refused(self):
        """A version-1 node (no ML-KEM) talking to an upgraded one, without any attacker."""
        async def old_dialer(link):
            r, w = link.d.reader, link.d
            pk, sk = reg.get(SUITE).keygen()
            hello = {"t": "hello", "v": 1, "net": NET, "pk": pk.hex(), "n": "ab" * 16}
            d = json.dumps(hello).encode(); w.write(len(d).to_bytes(4, "big") + d)
            n = int.from_bytes(await r.readexactly(4), "big"); await r.readexactly(n)
            return "sent"
        async def go():
            link = _Link(self.der)
            return await asyncio.gather(self.a._handshake(link.l.reader, link.l, True), old_dialer(link))
        ra, _ = asyncio.run(asyncio.wait_for(go(), 30))
        self.assertIsNone(ra)
        self.assertEqual(self.a.stats.get("hs_wrong_version"), 1)


class TestReadLoop(_Greeting, unittest.TestCase):
    """The node's per-connection read loop (_handle) on a sealed link."""
    def _run(self, frames_fn, limits=None):
        if limits: self.a.pq_limits = limits
        self.a.running = True; self.a.IDLE_TIMEOUT = 5.0
        async def go():
            link = _Link(self.der)
            async def dial():
                ident = await self.b._handshake(link.d.reader, link.d, False)
                assert ident == self.a.me
                for f in frames_fn(link.d._cairn_pq): link.d.write(f)
                await asyncio.sleep(0.3)
            await asyncio.wait_for(asyncio.gather(self.a._handle(link.l.reader, link.l, inbound=True), dial()), 20)
            return link
        return asyncio.run(go())

    def test_replayed_frame_closes_connection(self):
        def frames(ch):
            f = ch.seal(b"not json")                    # passes the seal, then fails to parse (penalty only)
            return [f, f]                               # the second copy is a replay
        link = self._run(frames)
        self.assertEqual(self.a.stats.get("penalty_bad_frame"), 1, "the first copy was opened and read")
        self.assertEqual(self.a.stats.get("pq_frame_refused"), 1, "the replay was refused")
        self.assertTrue(link.l.closed)
        self.assertEqual(self.a.peers, {})

    def test_unsealed_frame_closes_connection(self):
        def frames(ch):
            body = b'{"t":"getaddr"}' + b"\x00" * PQ.TAG     # plaintext JSON where a sealed frame belongs
            return [len(body).to_bytes(4, "big") + body]
        link = self._run(frames)
        self.assertEqual(self.a.stats.get("pq_frame_refused"), 1); self.assertTrue(link.l.closed)

    def test_frame_limit_closes_connection(self):
        def frames(ch):
            return [ch.seal(b"x%d" % i) for i in range(3)]
        link = self._run(frames, limits={"max_frames": 2})
        self.assertEqual(self.a.stats.get("penalty_bad_frame"), 2)
        self.assertEqual(self.a.stats.get("pq_limit_close"), 1); self.assertTrue(link.l.closed)


class TestWalletOldNode(unittest.TestCase):
    def test_wallet_refuses_version_1_node(self):
        cert, key, _ = T.generate_self_signed("old-node")
        port = PORT0 + 80
        async def old_node(r, w):
            pk, _sk = reg.get(SUITE).keygen()
            d = json.dumps({"t": "hello", "v": 1, "net": NET, "pk": pk.hex(), "n": "cd" * 16}).encode()
            w.write(len(d).to_bytes(4, "big") + d); await w.drain()
            try: await asyncio.wait_for(r.read(65536), 3)
            except Exception: pass
            w.close()
        async def go():
            srv = await asyncio.start_server(old_node, "127.0.0.1", port, ssl=T.open_server_context(cert, key, NET))
            try:
                with self.assertRaises(wallet.SubmitError) as cm:
                    await wallet.submit_open(None, "127.0.0.1", port, NET)
                return str(cm.exception)
            finally:
                srv.close()
        msg = asyncio.run(go())
        self.assertIn("older software without the post-quantum connection layer", msg)


# ------------------------------------------------------------------ live
class TestLive(unittest.TestCase):
    def test_sealed_network_and_wallet(self):
        vals, stakes, genesis = _setup()
        payer = _keys(1)[0]; dest = _keys(1)[0][0]
        from .monetary import PEB
        genesis = genesis + [(payer[0], 1000 * PEB, 0)]
        ports = [PORT0 + i for i in range(4)]
        boot = [("127.0.0.1", p) for p in ports]
        joiner = _keys(1)[0]
        log = {}

        async def go(d):
            cvs = [_cv(d, f"v{i}", v, stakes, genesis, ports[i], boot, _open_tls(f"v{i}"), block_interval=0.3)
                   for i, v in enumerate(vals)]
            j = _cv(d, "j", joiner, stakes, genesis, PORT0 + 4, boot, _open_tls("j"), block_interval=0.3)
            async def late():
                await asyncio.sleep(3.0); await j.serve(14.0)
            async def operator():
                v0 = cvs[0]
                while v0.node.height() < 3: await asyncio.sleep(0.2)
                tx = sign_tx(reg, Tx(payer[0], dest, 4321, 1, 0, SUITE, payer[1]), payer[2], v0.node.chain_id)
                log["submit"] = await wallet.submit_open(tx, "127.0.0.1", ports[1], NET, vals[1][0])
                h = v0.node.height()
                while v0.node.finalized_height() < h + 4: await asyncio.sleep(0.2)
                log["bal"] = v0.node.state.balance(dest)
                await asyncio.sleep(3.0)
                log["links"] = [[(getattr(q, "chan", None) is not None, q.chan.counters if q.chan else None)
                                 for (_w, q) in cv.peers.values()] for cv in cvs + [j]]
            await asyncio.gather(*(cv.serve(17.0) for cv in cvs), late(), operator())
            return cvs, j

        with tempfile.TemporaryDirectory() as d:
            cvs, j = asyncio.run(go(d))
            vh = min(cv.node.height() for cv in cvs)
            print(f"\n    validator height {vh}; joiner {j.node.height()}; wallet: {log.get('submit')}")
            self.assertGreaterEqual(vh, 8)
            self.assertGreaterEqual(j.node.height(), vh - 4, "the joiner followed over sealed links")
            self.assertEqual(log["submit"]["node"], vals[1][0])
            self.assertEqual(log["bal"], 4321, "the wallet's transfer was finalized")
            for links in log["links"]:
                self.assertTrue(links, "every node had peers")
                for sealed, ctr in links:
                    self.assertTrue(sealed)
                    self.assertGreater(ctr["sent"], 0); self.assertGreater(ctr["received"], 0)
            for cv in cvs + [j]:
                self.assertEqual(cv.stats.get("pq_frame_refused", 0), 0)
                self.assertEqual(cv.stats.get("auth_fail", 0), 0, cv.stats)


if __name__ == "__main__":
    unittest.main(verbosity=2)
