"""
proto.bench_e2e — end-to-end throughput of the integrated node (Phase V §11 perf).
Measures sustained block-processing tx/s (verify+execute+commit) + receipt verify.
Run: python -m proto.bench_e2e
"""
import os, sys, tempfile, time
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx, Block, proposer_for
from .node import Node
from .monetary import FixedPolicy
from .receipts import make_receipt, verify_receipt

def main():
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk
    senders = [acct() for _ in range(50)]
    V1, V1pk, _ = acct(); V2, V2pk, _ = acct()
    validators = {V1: 100, V2: 100}
    d = tempfile.mkdtemp(); n = Node(os.path.join(d, "e2e.db"), validators, reg, policy=FixedPolicy(50))
    n.genesis([(a, 1_000_000, 0) for a, _, _ in senders] + [(V1,0,100),(V2,0,100)])

    print("="*88); print("CAIRN END-TO-END NODE PERFORMANCE"); print("="*88)
    nonces = {a: 0 for a, _, _ in senders}   # continuous across the whole run
    for block_size in (50, 200):
        # PRE-SIGN all txs OUTSIDE the timer (client signing is off the validator hot path)
        pre = []
        for _ in range(5):
            txs = []
            for i in range(block_size):
                a, pk, sk = senders[i % len(senders)]; nonces[a] += 1
                txs.append(sign_tx(reg, Tx(a, V1, 1, nonces[a], 1, 0x0001, pk), sk))
            pre.append(txs)
        # time ONLY block application (verify + execute + persist)
        t0 = time.perf_counter(); total_tx = 0
        for txs in pre:
            h = n.height() + 1
            blk = Block(h, n.stored_root(), proposer_for(h, list(validators)), reward=50, txs=txs)
            n.apply_block(blk); total_tx += len(txs)
        dt = time.perf_counter() - t0
        print(f"  block_size={block_size:>4}: {total_tx} tx in {dt*1000:7.1f} ms -> {total_tx/dt:8.0f} tx/s (verify+exec+commit, signing excluded)")

    # receipt: make, verify, and verify AFTER 'pruning' (only root kept)
    a, pk, sk = senders[0]
    rc = make_receipt(n.state.t, b"acct:"+a.encode(), n.height())
    ok = verify_receipt(rc)
    # simulate pruning: keep ONLY the receipt (root+proof), drop the tree
    import pickle; blob = pickle.dumps(rc); rc2 = pickle.loads(blob)
    ok_after_prune = verify_receipt(rc2)
    print(f"\n  receipt verify: {ok} ; verify after pruning (root-only, tree discarded): {ok_after_prune}")
    print(f"  receipt size (pickled): {len(blob):,} bytes (proof compresses: only ~log2(N) non-default sibs)")
    n.close()

if __name__ == "__main__":
    main()
