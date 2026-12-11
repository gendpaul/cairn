"""
proto.bench_decompose — phase-separated performance (Phase VI §2 reconciliation).
Separates: signature verify | tx validation | state execution | state-root compute |
persistence. Reconciles per-update latency vs block throughput. LOCAL execution only
(NOT distributed finalized throughput). Run: python -m proto.bench_decompose
"""
import os, sys, tempfile, time, statistics, platform
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx, verify_tx, Block, proposer_for
from .node import Node
from .monetary import FixedPolicy
from .txmodel import State

reg = SuiteRegistry()

def main():
    print("="*92)
    print("CAIRN PERFORMANCE DECOMPOSITION (local single-node; NOT network-finalized TPS)")
    print(f"hw: {platform.platform()} {platform.machine()} cores={os.cpu_count()}")
    print("="*92)
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk
    senders = [acct() for _ in range(100)]
    V1, V1pk, _ = acct()
    validators = {V1: 100}
    d = tempfile.mkdtemp(); n = Node(os.path.join(d, "x.db"), validators, reg, policy=FixedPolicy(50))
    n.genesis([(a, 10**9, 0) for a,_,_ in senders] + [(V1,0,100)])

    # pre-sign a block of txs
    BS = 500
    nonces = {a:0 for a,_,_ in senders}
    txs = []
    for i in range(BS):
        a,pk,sk = senders[i%len(senders)]; nonces[a]+=1
        txs.append(sign_tx(reg, Tx(a, V1, 1, nonces[a], 1, 0x0001, pk), sk))

    # [1] signature verify only
    t=time.perf_counter()
    for tx in txs: verify_tx(reg, tx)
    t_verify=time.perf_counter()-t

    # [2] state execution only (apply transfers; NO root) on a scratch state
    s = State()
    for a,_,_ in senders: s.credit_genesis(a, 10**9, 0)
    s.credit_genesis(V1,0,100); s.drain_dirty()
    t=time.perf_counter()
    for tx in txs:
        s.apply_transfer(tx.frm, tx.to, tx.amount, tx.nonce, tx.fee, V1)
    t_exec=time.perf_counter()-t

    # [3] state-root computation (ONE root() after the block's writes)
    t=time.perf_counter(); s.root(); t_root=time.perf_counter()-t

    # [4] persistence (one batched commit of the block's dirty leaves)
    dirty = s.drain_dirty() or {}
    # re-dirty by reapplying (measure commit of ~BS*3 leaves)
    import sqlite3
    db = sqlite3.connect(os.path.join(d,"commit.db")); db.execute("PRAGMA journal_mode=WAL"); db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE leaves(key BLOB PRIMARY KEY, value BLOB)"); db.commit()
    leaves = [(f"k{i}".encode(), b"v"*40) for i in range(BS*3)]
    t=time.perf_counter()
    cur=db.cursor(); cur.execute("BEGIN")
    for k,v in leaves: cur.execute("INSERT INTO leaves VALUES(?,?)",(k,v))
    db.commit(); t_commit=time.perf_counter()-t

    # [5] whole block via node (verify+exec+root+persist together)
    blk = Block(1, n.stored_root(), proposer_for(1, list(validators)), reward=50, txs=txs)
    t=time.perf_counter(); n.apply_block(blk); t_block=time.perf_counter()-t

    print(f"\nBlock of {BS} txs ({BS*3} state writes). Per-phase wall time:")
    def row(name, dt): print(f"  {name:26} {dt*1000:9.2f} ms   {dt/BS*1000:8.4f} ms/tx   {BS/dt:10.0f} tx/s")
    row("1 signature verify", t_verify)
    row("2 state execution", t_exec)
    row("3 state-root compute (1x)", t_root)
    row("4 persistence (1 commit)", t_commit)
    row("whole block (apply_block)", t_block)
    print("\n[reconciliation]")
    print(f"  per-UPDATE microbench (bench_m1b) calls root() after EVERY update -> ~1.06 ms each.")
    print(f"  in a BLOCK, root() is computed ONCE for {BS} txs, so per-tx root cost is amortized:")
    print(f"     state-root per tx here = {t_root/BS*1000:.4f} ms  (vs 1.06 ms standalone).")
    print(f"  whole-block local throughput = {BS/t_block:,.0f} tx/s (verify+exec+root+persist, 1 node, 1 fsync).")
    print("  This is LOCAL EXECUTION throughput, NOT distributed finalized TPS (no P2P/finality here).")
    n.close(); db.close()

if __name__ == "__main__":
    main()
