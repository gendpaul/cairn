"""
proto.test_transport — authenticated TLS 1.3 transport tests (Phase VIII §4, V-014).
Run: python -m proto.test_transport
"""
import asyncio, ssl, unittest
from . import transport as T

NET = "cairn-testnet-1"


async def _echo_server(ctx, host, port, got):
    async def handle(r, w):
        got["fp"] = T.peer_fingerprint(w.get_extra_info("ssl_object"))
        got["alpn"] = w.get_extra_info("ssl_object").selected_alpn_protocol()
        data = await r.readexactly(5); w.write(data); await w.drain(); w.close()
    srv = await asyncio.start_server(handle, host, port, ssl=ctx)
    return srv


class TestTransport(unittest.IsolatedAsyncioTestCase):
    async def _pair(self, server_trusts, client_trusts_server):
        # server identity A, client identity B
        a_cert, a_key, a_fp = T.generate_self_signed("node-A")
        b_cert, b_key, b_fp = T.generate_self_signed("node-B")
        sctx = T.server_context(a_cert, a_key, server_trusts, NET)
        cctx = T.client_context(b_cert, b_key, client_trusts_server, NET)
        return (a_cert, a_fp), (b_cert, b_fp), sctx, cctx

    async def test_mutual_auth_success_and_encrypted(self):
        a_cert, a_key, a_fp = T.generate_self_signed("node-A")
        b_cert, b_key, b_fp = T.generate_self_signed("node-B")
        sctx = T.server_context(a_cert, a_key, [b_cert], NET)   # server pins client B
        cctx = T.client_context(b_cert, b_key, a_cert, NET)     # client pins server A
        got = {}
        srv = await _echo_server(sctx, "127.0.0.1", 0, got)
        port = srv.sockets[0].getsockname()[1]
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=cctx)
        # negotiated TLS 1.3 + ALPN network id
        self.assertEqual(w.get_extra_info("ssl_object").version(), "TLSv1.3")
        self.assertEqual(w.get_extra_info("ssl_object").selected_alpn_protocol(), T.ALPN_PREFIX + NET)
        w.write(b"hello"); await w.drain()
        self.assertEqual(await r.readexactly(5), b"hello")
        w.close()
        await asyncio.sleep(0.05)
        self.assertEqual(got["fp"], b_fp)                       # server authenticated client B by pinned cert
        srv.close()

    async def test_unpinned_client_rejected(self):
        a_cert, a_key, _ = T.generate_self_signed("node-A")
        b_cert, b_key, _ = T.generate_self_signed("node-B")
        intruder_cert, intruder_key, _ = T.generate_self_signed("intruder")
        sctx = T.server_context(a_cert, a_key, [b_cert], NET)   # server trusts ONLY B
        cctx = T.client_context(intruder_cert, intruder_key, a_cert, NET)  # intruder presents its own cert
        got = {}
        srv = await _echo_server(sctx, "127.0.0.1", 0, got)
        port = srv.sockets[0].getsockname()[1]
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError, asyncio.IncompleteReadError, EOFError)):
            r, w = await asyncio.open_connection("127.0.0.1", port, ssl=cctx)
            w.write(b"hello"); await w.drain(); await r.readexactly(5)
        srv.close()

    async def test_wrong_server_cert_rejected(self):
        a_cert, a_key, _ = T.generate_self_signed("node-A")
        other_cert, _, _ = T.generate_self_signed("node-A-impostor")
        b_cert, b_key, _ = T.generate_self_signed("node-B")
        sctx = T.server_context(a_cert, a_key, [b_cert], NET)
        cctx = T.client_context(b_cert, b_key, other_cert, NET)   # client pins the WRONG server cert
        got = {}
        srv = await _echo_server(sctx, "127.0.0.1", 0, got)
        port = srv.sockets[0].getsockname()[1]
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError, asyncio.IncompleteReadError, EOFError)):
            r, w = await asyncio.open_connection("127.0.0.1", port, ssl=cctx)
            w.write(b"x"); await w.drain(); await r.readexactly(1)
        srv.close()

    async def test_tls13_enforced(self):
        a_cert, a_key, _ = T.generate_self_signed("node-A")
        sctx = T.server_context(a_cert, a_key, [a_cert], NET)
        self.assertEqual(sctx.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(sctx.maximum_version, ssl.TLSVersion.TLSv1_3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
