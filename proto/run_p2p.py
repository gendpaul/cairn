"""
proto.run_p2p — launch a real-TCP multi-node network of independent processes (M-net).

Orchestrator builds config, launches N node processes on localhost ports (first K are
validators), injects signed txs into one node over TCP, lets them gossip + produce
blocks, then verifies all processes converged on the same height+root.

  python -m proto.run_p2p run [N] [VALIDATORS] [DURATION]
  python -m proto.run_p2p node <cfg.pkl> <port> <bootstrap> <is_val> <val_addr> <dur> <out>
"""
from __future__ import annotations
import asyncio, json, os, pickle, subprocess, sys, tempfile, time
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx
from .node import Node
from .monetary import FixedPolicy
from .p2p import P2PNode, tx_to_dict


def _node_proc(cfg_path, port, bootstrap_s, is_val, val_addr, dur, out):
    cfg = pickle.load(open(cfg_path, "rb"))
    reg = SuiteRegistry()
    d = tempfile.mkdtemp()
    nd = Node(os.path.join(d, f"n{port}.db"), cfg["validators"], reg, policy=FixedPolicy(50))
    nd.genesis(cfg["genesis"])
    boot = [(h, int(p)) for h, p in (x.split(":") for x in bootstrap_s.split(",") if x)]
    pn = P2PNode(nd, "127.0.0.1", port, boot, is_validator=(is_val == "1"))
    val_addr = None if val_addr == "-" else val_addr
    asyncio.run(pn.serve(validators=cfg["validators"], val_addr=val_addr, duration=float(dur)))
    open(out, "w").write(json.dumps({"height": nd.height(), "root": nd.stored_root().hex(),
                                     "supply": nd.state.supply(), "stats": pn.stats}))
    nd.close()
    os._exit(0)      # force prompt termination (asyncio leftovers can delay normal exit)


async def _inject(port, txs, delay=1.0):
    await asyncio.sleep(delay)
    r, w = await asyncio.open_connection("127.0.0.1", port)
    for t in txs:
        obj = {"t": "tx", "d": tx_to_dict(t)}
        data = json.dumps(obj).encode()
        w.write(len(data).to_bytes(4, "big") + data); await w.drain()
        await asyncio.sleep(0.002)
    w.close()


def run(N=4, n_val=2, duration=8.0):
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk, sk
    vals = [acct() for _ in range(n_val)]
    senders = [acct() for _ in range(20)]
    validators = {v[0]: 100 for v in vals}
    genesis = [(a, 10**9, 0) for a,_,_ in senders] + [(v[0], 0, 100) for v in vals]
    # signed txs to inject
    txs = []
    for i in range(60):
        a, pk, sk = senders[i % len(senders)]
        txs.append(sign_tx(reg, Tx(a, vals[0][0], 1, i // len(senders) + 1, 1, 0x0001, pk), sk))
    d = tempfile.mkdtemp(); cfg_path = os.path.join(d, "cfg.pkl")
    pickle.dump({"validators": validators, "genesis": genesis}, open(cfg_path, "wb"))
    base = 7200
    ports = [base + i for i in range(N)]
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    procs, outs = [], []
    for i, port in enumerate(ports):
        out = os.path.join(d, f"n{i}.out"); outs.append(out)
        is_val = "1" if i < n_val else "0"
        val_addr = vals[i][0] if i < n_val else "-"
        p = subprocess.Popen([sys.executable, "-m", "proto.run_p2p", "node", cfg_path, str(port),
                              bootstrap, is_val, val_addr, str(duration), out], cwd=root)
        procs.append(p)
    # inject txs into node0 over TCP
    try:
        asyncio.run(_inject(ports[0], txs, delay=1.5))
    except Exception as e:
        print("inject error:", e)
    for p in procs:
        try:
            p.wait(timeout=duration + 15)
        except subprocess.TimeoutExpired:
            p.terminate()            # terminate only our own spawned child
    print(f"launched {N} real-TCP node processes ({n_val} validators), {duration}s, 60 txs injected")
    results = []
    for i, o in enumerate(outs):
        try:
            r = json.load(open(o)); results.append(r)
            print(f"  node{i}: h={r['height']} root={r['root'][:16]}… supply={r['supply']} "
                  f"recv={r['stats']['recv']} dup_dropped={r['stats']['dropped_dup']} bad={r['stats']['dropped_bad']}")
        except Exception as e:
            print(f"  node{i}: NO OUTPUT ({e})"); results.append(None)
    ok = [r for r in results if r]
    roots = {r["root"] for r in ok}; heights = {r["height"] for r in ok}
    conv = len(roots) == 1 and len(heights) == 1 and len(ok) == N
    print(f"\nCONVERGENCE over real TCP: {conv} ({len(roots)} root(s), heights={heights}, {len(ok)}/{N} reported)")
    return conv


if __name__ == "__main__":
    if sys.argv[1] == "node":
        _node_proc(*sys.argv[2:9])
    else:
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        V = int(sys.argv[3]) if len(sys.argv) > 3 else 2
        D = float(sys.argv[4]) if len(sys.argv) > 4 else 8.0
        sys.exit(0 if run(N, V, D) else 1)
