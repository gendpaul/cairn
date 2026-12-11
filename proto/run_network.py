"""
proto.run_network — local multi-node network of INDEPENDENT OS PROCESSES (Phase V §11).

The orchestrator builds a deterministic block sequence, then launches N independent
`python -m proto.run_network worker ...` processes, each with its OWN SQLite database.
Each process applies the same blocks and writes its final (height, root). The
orchestrator verifies ALL independent processes converged on the SAME state root.

Usage:
  python -m proto.run_network run [N] [BLOCKS]
  python -m proto.run_network worker <config.pkl> <db_path> <out.txt>   (internal)
"""
from __future__ import annotations
import os, sys, pickle, subprocess, tempfile
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx, Block, proposer_for
from .node import Node
from .monetary import FixedPolicy


def _worker(config_path, db_path, out_path):
    with open(config_path, "rb") as f:
        cfg = pickle.load(f)
    reg = SuiteRegistry()
    n = Node(db_path, cfg["validators"], reg, policy=FixedPolicy(50))
    if n.height() == 0:
        n.genesis(cfg["genesis"])
    for blk in cfg["blocks"]:
        n.apply_block(blk)
    with open(out_path, "w") as f:
        f.write(f"{n.height()} {n.stored_root().hex()} supply={n.state.supply()}")
    n.close()


def _build_config(n_blocks):
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk
    A, Apk, Ask = acct(); B, Bpk, Bsk = acct()
    V1, V1pk, _ = acct(); V2, V2pk, _ = acct()
    validators = {V1: 100, V2: 100}
    genesis = [(A, 1_000_000, 0), (B, 0, 0), (V1, 0, 100), (V2, 0, 100)]
    # build blocks deterministically against a scratch node so parent roots are correct
    scratch = Node(os.path.join(tempfile.mkdtemp(), "s.db"), validators, reg, policy=FixedPolicy(50))
    scratch.genesis(genesis)
    blocks = []
    for h in range(1, n_blocks + 1):
        prop = proposer_for(h, list(validators))
        tx = sign_tx(reg, Tx(A, B, 7, h, 1, 0x0001, Apk), Ask)
        blk = Block(h, scratch.stored_root(), prop, reward=50, txs=[tx])
        scratch.apply_block(blk)
        blocks.append(blk)
    scratch.close()
    return {"validators": validators, "genesis": genesis, "blocks": blocks}


def run(N=3, n_blocks=20):
    d = tempfile.mkdtemp()
    cfg = _build_config(n_blocks)
    cfg_path = os.path.join(d, "config.pkl")
    with open(cfg_path, "wb") as f:
        pickle.dump(cfg, f)
    procs, outs = [], []
    for i in range(N):
        out = os.path.join(d, f"node{i}.out"); outs.append(out)
        db = os.path.join(d, f"node{i}.db")
        p = subprocess.Popen([sys.executable, "-m", "proto.run_network", "worker", cfg_path, db, out],
                             cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        procs.append(p)
    rc = [p.wait() for p in procs]
    print(f"launched {N} independent node processes, {n_blocks} blocks each")
    print(f"exit codes: {rc}")
    results = []
    for i, o in enumerate(outs):
        with open(o) as f:
            line = f.read().strip(); results.append(line)
            print(f"  node{i}: {line}")
    roots = {r.split()[1] for r in results}
    heights = {r.split()[0] for r in results}
    print(f"\nCROSS-PROCESS AGREEMENT: {len(roots)==1 and len(heights)==1} "
          f"({len(roots)} distinct root(s), {len(heights)} distinct height(s) across {N} processes)")
    return len(roots) == 1 and all(c == 0 for c in rc)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "worker":
        _worker(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 3
        B = int(sys.argv[3]) if len(sys.argv) > 3 else 20
        ok = run(N, B)
        sys.exit(0 if ok else 1)
