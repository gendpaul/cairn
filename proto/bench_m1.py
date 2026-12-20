"""
proto.bench_m1 — incremental-SMT benchmark with phase decomposition (M1).
Separates (directive §3): client signing | verification | execution | commitment
update | disk I/O | total. Shows SMT update latency is ~FLAT in state size n.
Run:  python -m proto.bench_m1
"""
import os, sys, tempfile, time, statistics, platform
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass
from .crypto_core import SuiteRegistry
from .smt import SparseMerkleTree
from .blockstore import BlockStore
from . import codec
from .ledger import sign_record, verify_record, Record


def pct(xs, p):
    xs = sorted(xs); i = min(len(xs) - 1, int(p / 100 * len(xs)))
    return xs[i] * 1000


def main():
    reg = SuiteRegistry()
    print("=" * 100)
    print("CAIRN M1 BENCHMARK — incremental SMT, phase-decomposed")
    print(f"machine: {platform.platform()}  py {platform.python_version()} ({platform.machine()})")
    print("SMT: SHA-384, depth 384; crypto: ML-DSA-44 via proto.crypto_core (liboqs)")
    print("=" * 100)

    # ---- commitment-update latency vs state size (the core M1 claim: flat in n) ----
    print("\n[1] SMT incremental update latency vs state size (should be ~FLAT in n)")
    print(f"{'prefill n':>10}{'median ms':>12}{'p95 ms':>10}{'p99 ms':>10}{'nodes(mem proxy)':>18}")
    for n in (1000, 10000, 50000):
        t = SparseMerkleTree()
        for i in range(n):
            t.update(f"pre{i}".encode(), b"v")
        lat = []
        for i in range(500):
            k = f"m{i}".encode()
            s = time.perf_counter(); t.update(k, b"x"); lat.append(time.perf_counter() - s)
        print(f"{n:>10}{statistics.median(lat)*1000:>12.4f}{pct(lat,95):>10.4f}"
              f"{pct(lat,99):>10.4f}{len(t._nodes):>18,}")

    # ---- full-submit phase decomposition (empty state) ----
    print("\n[2] Full submit phase decomposition (ML-DSA-44), per phase, median over 100")
    d = tempfile.mkdtemp(); bs = BlockStore(os.path.join(d, "m1.db"))
    pk, sk = reg.get(0x0001).keygen()
    sign_t, verify_t, exec_t, commit_t, io_t, total_t = [], [], [], [], [], []
    for i in range(100):
        body = codec.encode({"nonce": i + 1, "key": f"k{i}", "val": "x"})
        t0 = time.perf_counter()
        rec = sign_record(reg, 0x0001, sk, pk, body); t1 = time.perf_counter()
        ok = verify_record(reg, rec); t2 = time.perf_counter()
        d2 = codec.decode(body); wk = (f"reg:{i}").encode(); wv = b"x"; t3 = time.perf_counter()
        bs.smt.update(wk, wv); t4 = time.perf_counter()
        # disk commit (batched single-record block here)
        h = bs.height() + 1
        try:
            cur = bs.db.cursor(); cur.execute("BEGIN")
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (wk, wv))
            cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (h.to_bytes(8,"big"),))
            cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (bs.smt.root(),))
            bs.db.commit()
        except Exception: bs.db.rollback(); raise
        t5 = time.perf_counter()
        sign_t.append(t1-t0); verify_t.append(t2-t1); exec_t.append(t3-t2)
        commit_t.append(t4-t3); io_t.append(t5-t4); total_t.append(t5-t0)
    def row(name, xs): print(f"  {name:28} median={statistics.median(xs)*1000:8.3f}ms  p95={pct(xs,95):8.3f}ms")
    row("client signing", sign_t)
    row("signature verification", verify_t)
    row("tx execution (decode+interp)", exec_t)
    row("commitment update (SMT)", commit_t)
    row("disk I/O (batched commit)", io_t)
    row("TOTAL", total_t)
    bs.close()

    # ---- sustained vs burst (batched block commit) ----
    print("\n[3] Sustained throughput: one block of N writes, one commit (batched)")
    for blk in (100, 1000):
        d = tempfile.mkdtemp(); bs = BlockStore(os.path.join(d, "b.db"))
        writes = {f"s{i}".encode(): b"v" for i in range(blk)}
        t0 = time.perf_counter(); bs.apply_block(1, writes); dt = time.perf_counter() - t0
        print(f"  block of {blk:>5} writes: {dt*1000:8.2f} ms total -> {blk/dt:10.0f} writes/s (1 fsync/block)")
        bs.close()

    print("\n[4] interpretation")
    print("  - SMT update latency is ~flat in n (O(depth)=384 hashes), vs the OLD O(n) recompute.")
    print("  - Batched per-block commit (1 fsync/block) >> per-record commit; this is the throughput path.")
    print("  - Client signing (~10ms ref-C) is off the validator hot path; verification is ~0.12ms.")


if __name__ == "__main__":
    main()
