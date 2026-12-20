"""
proto.bench_certstore — disk cost of the certificate store, old JSON rows vs the compact form.

Store-level measurement, no consensus. N validators with real ML-DSA-44 keys sign a real precommit
for every block (every validator votes: the worst case; a certificate needs only > 2/3). Every
COMMIT_EVERY-th block carries a commit record (V-030), the full vote list of a block two heights
earlier, as on mainnet (commit_every 10). Blocks hold no transactions, so the numbers are the
consensus overhead alone. The same rows are written in the old format (JSON, keys and signatures in
hex), through CertStore (compact, every vote), and compact with each certificate reduced to a
minimal quorum (what a node holds for all but its newest THIN_AGE heights: CertStore.thin). The
files are compared after a WAL checkpoint. It also checks that the old and the compact store give
the same `blocks` sync reply, byte for byte.

Run: python -m proto.bench_certstore [BLOCKS] [N ...]        e.g. python -m proto.bench_certstore 1000 4 21 100
"""
import json, os, sqlite3, sys, tempfile, time
from .bft_net import build_blocks_frame
from .certstore import CertStore, minimal_quorum
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE, PRECOMMIT, vote_bytes

COMMIT_EVERY = 10
BLOCKS_PER_DAY = 17_280                     # 5 s blocks
CHAIN = "ab" * 32                           # a chain id: votes on admission chains sign it


def _legacy_put(db, h, bid, blk, cert):
    db.execute("INSERT INTO certs(height,bid,blk,cert) VALUES(?,?,?,?)",
               (h, bid, json.dumps(blk).encode(), json.dumps(cert).encode()))


def _size(path):
    db = sqlite3.connect(path); db.execute("PRAGMA wal_checkpoint(TRUNCATE)"); db.close()
    return os.path.getsize(path) + (os.path.getsize(path + "-wal") if os.path.exists(path + "-wal") else 0)


def run(n_val, n_blocks, d):
    reg = SuiteRegistry(); s = reg.get(SUITE)
    vals = []
    for _ in range(n_val):
        pk, sk = s.keygen(); vals.append((address(SUITE, pk), pk, sk))
    vals.sort()
    old_p = os.path.join(d, f"old{n_val}.certs"); new_p = os.path.join(d, f"new{n_val}.certs")
    old = sqlite3.connect(old_p); old.execute("PRAGMA journal_mode=WAL"); old.execute("PRAGMA synchronous=NORMAL")
    old.execute("CREATE TABLE certs(height INTEGER PRIMARY KEY, bid TEXT NOT NULL, blk BLOB NOT NULL, cert BLOB NOT NULL)")
    new = CertStore(new_p); thin_p = os.path.join(d, f"thin{n_val}.certs"); thin = CertStore(thin_p)
    stakes = {a: 100 for a, _pk, _sk in vals}
    certs = {}; t_sign = t_old = t_new = 0.0; cert_json = cert_new = 0
    for h in range(1, n_blocks + 1):
        bid = os.urandom(32).hex()
        t0 = time.perf_counter()
        cert = [{"h": h, "r": 0, "s": PRECOMMIT, "b": bid, "v": a, "pk": pk.hex(),
                 "sig": reg.sign(SUITE, "vote", sk, vote_bytes(h, 0, PRECOMMIT, bid, CHAIN, a)).hex()}
                for a, pk, sk in vals]
        t_sign += time.perf_counter() - t0
        blk = {"height": h, "parent": os.urandom(32).hex(), "proposer": vals[h % n_val][0],
               "reward": 0, "txs": [], "new_root": "", "time": 1_767_225_600 + h}
        if h % COMMIT_EVERY == 0 and h - 2 in certs:
            blk["commit"] = certs[h - 2]
        certs[h] = cert; certs.pop(h - 3, None)
        t0 = time.perf_counter(); _legacy_put(old, h, bid, blk, cert); old.commit(); t_old += time.perf_counter() - t0
        t0 = time.perf_counter(); new.put(h, bid, blk, cert); t_new += time.perf_counter() - t0
        thin.put(h, bid, blk, minimal_quorum(h, bid, cert, stakes))
        if h == 1:
            cert_json = len(json.dumps(cert).encode())
            cert_new = len(new.db.execute("SELECT cert FROM certs WHERE height=1").fetchone()[0])
    # the sync reply is the same from both stores
    t0 = time.perf_counter(); fo, n_o = build_blocks_frame(old, 1, min(n_blocks, 50), 1 << 40); t_fo = time.perf_counter() - t0
    t0 = time.perf_counter(); fn, n_n = build_blocks_frame(new.db, 1, min(n_blocks, 50), 1 << 40); t_fn = time.perf_counter() - t0
    same = fo.raw == fn.raw and n_o == n_n
    old.close(); new.close(); thin.close()
    so, sn, st = _size(old_p), _size(new_p), _size(thin_p)
    return {"validators": n_val, "blocks": n_blocks, "cert_bytes_json": cert_json, "cert_bytes_compact": cert_new,
            "vote_bytes_json": cert_json / n_val, "vote_bytes_compact": cert_new / n_val,
            "db_old": so, "db_new": sn, "per_block_old": so / n_blocks, "per_block_new": sn / n_blocks,
            "gb_day_old": so / n_blocks * BLOCKS_PER_DAY / 1e9, "gb_day_new": sn / n_blocks * BLOCKS_PER_DAY / 1e9,
            "ratio": so / sn, "db_thin": st, "per_block_thin": st / n_blocks,
            "gb_day_thin": st / n_blocks * BLOCKS_PER_DAY / 1e9, "ratio_thin": so / st, "same_wire": same, "serve50_old_s": t_fo, "serve50_new_s": t_fn,
            "put_old_ms": t_old / n_blocks * 1e3, "put_new_ms": t_new / n_blocks * 1e3, "sign_s": t_sign}


def main(argv):
    n_blocks = int(argv[0]) if argv else 1000
    ns = [int(x) for x in argv[1:]] or [4, 21, 100]
    with tempfile.TemporaryDirectory() as d:
        for n in ns:
            r = run(n, n_blocks, d)
            print(json.dumps(r))
            print(f"  {n:>3} validators: certificate {r['cert_bytes_json']:,} B -> {r['cert_bytes_compact']:,} B "
                  f"({r['vote_bytes_json']:,.0f} -> {r['vote_bytes_compact']:,.0f} B per vote); per 1,000 blocks "
                  f"{r['per_block_old'] * 1000 / 1e6:,.1f} MB -> {r['per_block_new'] * 1000 / 1e6:,.1f} MB "
                  f"(x{r['ratio']:.2f}), thinned {r['per_block_thin'] * 1000 / 1e6:,.1f} MB (x{r['ratio_thin']:.2f}); "
                  f"per day at 5 s {r['gb_day_old']:.2f} GB -> {r['gb_day_new']:.2f} GB, thinned {r['gb_day_thin']:.2f} GB; "
                  f"same sync reply: {r['same_wire']}", flush=True)


if __name__ == "__main__":
    main(sys.argv[1:])
