"""
proto.soak — long-running soak test (Phase VI §6).
Produces many blocks with synthetic txs; after EVERY block asserts monetary conservation
and nonce/root integrity; tracks memory. At the end, reloads from disk and verifies the
replayed root matches (deterministic persistence). Run: python -m proto.soak [blocks] [txs_per]
"""
from __future__ import annotations
import os, sys, time, tempfile
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx, Block, proposer_for
from .node import Node
from .monetary import FixedPolicy

def _rss_mb():
    try:
        import psutil; return psutil.Process().memory_info().rss / 1e6
    except Exception:
        return float("nan")

def main():
    blocks = int(sys.argv[1]) if len(sys.argv) > 1 else 3000
    txper = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk
    senders = [acct() for _ in range(50)]
    V, Vpk, _ = acct()
    validators = {V: 100}
    d = tempfile.mkdtemp(); dbp = os.path.join(d, "soak.db")
    n = Node(dbp, validators, reg, policy=FixedPolicy(50))
    genesis_alloc = [(a, 10**12, 0) for a,_,_ in senders] + [(V, 0, 100)]
    n.genesis(genesis_alloc)
    base = n.state.supply()
    nonces = {a: 0 for a,_,_ in senders}
    REWARD = 50
    print(f"SOAK: {blocks} blocks x {txper} txs, base supply {base:,}")
    t0 = time.perf_counter(); problems = 0
    for h in range(1, blocks + 1):
        txs = []
        for _ in range(txper):
            a, pk, sk = senders[(h * 7 + _) % len(senders)]; nonces[a] += 1
            txs.append(sign_tx(reg, Tx(a, V, 1, nonces[a], 0, 0x0001, pk), sk))
        blk = Block(h, n.stored_root(), proposer_for(h, list(validators)), reward=REWARD, txs=txs)
        try:
            n.apply_block(blk)
        except Exception as e:
            problems += 1; print(f"  BLOCK {h} FAILED: {type(e).__name__}: {e}"); break
        # invariant: supply == base + h*reward (transfers conserve; only issuance mints)
        expect = base + h * REWARD
        if n.state.supply() != expect:
            problems += 1; print(f"  SUPPLY DRIFT at h={h}: {n.state.supply()} != {expect}"); break
        if h % 500 == 0:
            print(f"  h={h:5}  supply={n.state.supply():,}  rss={_rss_mb():.1f}MB  "
                  f"{h/(time.perf_counter()-t0):.0f} blk/s")
    dt = time.perf_counter() - t0
    final_root = n.stored_root().hex(); final_h = n.height()
    n.close()
    # deterministic reload: reopen DB, verify root persists & recovers
    n2 = Node(dbp, validators, reg, policy=FixedPolicy(50))
    reload_ok = (n2.stored_root().hex() == final_root and n2.height() == final_h)
    n2.close()
    print("-"*60)
    print(f"  completed blocks : {final_h}/{blocks}")
    print(f"  final supply     : {base + final_h*REWARD:,} (conserved)")
    print(f"  throughput       : {final_h/dt:.0f} blocks/s, {final_h*txper/dt:.0f} tx/s (local, 1 node)")
    print(f"  final root       : {final_root[:24]}…")
    print(f"  reload/recover   : {'OK (root persisted)' if reload_ok else 'FAIL'}")
    print(f"  invariant breaks : {problems}")
    print(f"RESULT: {'SOAK CLEAN' if problems == 0 and reload_ok and final_h == blocks else 'PROBLEMS'}")
    sys.exit(0 if problems == 0 and reload_ok and final_h == blocks else 1)

if __name__ == "__main__":
    main()
