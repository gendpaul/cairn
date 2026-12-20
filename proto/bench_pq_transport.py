"""
proto.bench_pq_transport — cost of the open-mode connection handshake and of sending frames over it.
Run: python -m proto.bench_pq_transport

Two ConsensusValidator objects (no consensus running) connect over loopback TLS 1.3 on ports the OS
picks. Measures:
  * handshake: TCP + TLS + the Cairn greeting (and, from AUTH_VERSION 2, the ML-KEM-768 exchange);
  * frames: round-trip latency (frame out, 4-byte ack back) and one-way throughput, for a vote-sized,
    a small-block, a block-sized and a maximum-sized frame.
Works on code with or without the post-quantum frame layer (it uses the layer only if the handshake
set one), so the same script gives the before and after numbers.
"""
import asyncio, os, statistics, sys, tempfile, time
from . import transport as T
from .test_onboarding import _setup, _keys, _cv, _open_tls

SIZES = [("vote 300 B", 300, 400, 40), ("10 KB", 10_000, 300, 40), ("block 1 MB", 1_000_000, 40, 40),
         ("max 8 MB", 8_000_000, 8, 8)]


def _wire(w, d):
    ch = getattr(w, "_cairn_pq", None)
    return ch.seal(d) if ch is not None else len(d).to_bytes(4, "big") + d


async def _read(r, ch):
    hdr = await r.readexactly(4)
    body = await r.readexactly(int.from_bytes(hdr, "big"))
    return ch.open(hdr, body) if ch is not None else body


async def main(n_hs=40):
    with tempfile.TemporaryDirectory() as d:
        vals, stakes, genesis = _setup()
        fa, fb = _keys(2)
        a = _cv(d, "a", fa, stakes, genesis, 0, [], _open_tls("a"))
        b = _cv(d, "b", fb, stakes, genesis, 0, [], _open_tls("b"))
        a._my_fp = T.cert_fingerprint(a.tls["cert"])
        mode = {"frames": False}

        async def handler(r, w):
            ident = await a._handshake(r, w, True)
            if ident is None: w.close(); return
            if mode["frames"]:
                ch = getattr(w, "_cairn_pq", None)
                try:
                    while True:
                        await _read(r, ch)
                        w.write(_wire(w, b"ack!")); await w.drain()
                except Exception:
                    pass
            w.close()

        srv = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=T.open_server_context(
            a.tls["cert"], a.tls["key"], a.tls["network"]))
        port = srv.sockets[0].getsockname()[1]
        tot, hs = [], []
        for _ in range(n_hs):
            t0 = time.perf_counter()
            r, w = await asyncio.open_connection("127.0.0.1", port, ssl=T.open_client_context(b.tls["network"]),
                                                 server_hostname="cairn")
            t1 = time.perf_counter()
            ident = await b._handshake(r, w, False)
            t2 = time.perf_counter()
            assert ident == a.me, b.stats
            tot.append(t2 - t0); hs.append(t2 - t1)
            w.close()
        layer = "ML-KEM-768 + ChaCha20-Poly1305 frames" if getattr(w, "_cairn_pq", None) else "none (TLS only)"
        print(f"python {sys.version.split()[0]}; AUTH_VERSION {T.AUTH_VERSION}; extra frame layer: {layer}")
        print(f"handshake over {n_hs} connections: connect+TLS+greeting median {statistics.median(tot)*1e3:.1f} ms; "
              f"greeting alone median {statistics.median(hs)*1e3:.1f} ms (p90 {sorted(hs)[int(.9*n_hs)]*1e3:.1f} ms)")

        mode["frames"] = True
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=T.open_client_context(b.tls["network"]),
                                             server_hostname="cairn")
        assert await b._handshake(r, w, False) == a.me
        ch = getattr(w, "_cairn_pq", None)
        for name, size, n_rt, n_tp in SIZES:
            payload = os.urandom(size)
            lat = []
            for _ in range(n_rt):
                t0 = time.perf_counter()
                w.write(_wire(w, payload)); await w.drain()
                assert await _read(r, ch) == b"ack!"
                lat.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            for _ in range(n_tp):
                w.write(_wire(w, payload))
            await w.drain()
            for _ in range(n_tp):
                assert await _read(r, ch) == b"ack!"
            dt = time.perf_counter() - t0
            print(f"  {name:>11}: round trip median {statistics.median(lat)*1e3:7.2f} ms; "
                  f"throughput {size * n_tp / dt / 1e6:8.1f} MB/s")
        w.close(); srv.close()
        # the sealing alone, without the network
        if ch is not None:
            from . import pqkex
            s, o = pqkex.Channel(b"k" * 32, b"x" * 32), pqkex.Channel(b"x" * 32, b"k" * 32)
            for name, size, _a, _b in SIZES:
                p = os.urandom(size); n = max(4, int(4e7 // max(size, 1)) if size < 1e6 else 10)
                t0 = time.perf_counter()
                for _ in range(n):
                    f = s.seal(p); o.open(f[:4], f[4:])
                print(f"  seal+open alone, {name:>11}: {(time.perf_counter()-t0)/n*1e6:9.1f} us per frame")
            def per_op(label, fn, n=200):
                t0 = time.perf_counter()
                for _ in range(n): fn()
                print(f"  {label}: {(time.perf_counter()-t0)/n*1e6:8.1f} us")
            ek, dk = pqkex.kem_keygen(); ct, ss = pqkex.kem_encaps(ek)
            print(f"  ML-KEM-768 backend: {pqkex.backend_name()}")
            per_op("ML-KEM keygen      ", pqkex.kem_keygen)
            per_op("ML-KEM encaps (+key check)", lambda: pqkex.kem_encaps(ek))
            per_op("FIPS 203 key check ", lambda: pqkex.ek_valid(ek))
            per_op("ML-KEM decaps      ", lambda: pqkex.kem_decaps(dk, ct))
            per_op("HKDF key schedule  ", lambda: pqkex.session_keys(ss, b"h" * 32))
            from .bft_net import SUITE
            sig = a.reg.sign(SUITE, "p2p", a.sk, b"m" * 6000)
            per_op("ML-DSA-44 sign, for scale", lambda: a.reg.sign(SUITE, "p2p", a.sk, b"m" * 6000), 50)
            per_op("ML-DSA-44 verify, for scale", lambda: a.reg.verify(SUITE, "p2p", a.pk, b"m" * 6000, sig), 50)


if __name__ == "__main__":
    asyncio.run(main())
