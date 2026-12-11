"""
proto.run_bft_net — launch a live networked-BFT validator set over real TCP (Phase VII §5/§6).
Finalizes blocks via authenticated prevote/precommit QCs and measures finality latency.

  python -m proto.run_bft_net run [N] [DURATION]
  python -m proto.run_bft_net node <cfg.pkl> <idx> <port> <bootstrap> <dur> <out>
"""
from __future__ import annotations
import asyncio, json, os, pickle, subprocess, sys, tempfile, statistics
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx
from .node import Node
from .monetary import ScheduleGPolicy, PEB
from .bft_net import ConsensusValidator
from .p2p import tx_to_dict


def _worker(cfg_path, idx, port, bootstrap_s, dur, out):
    cfg = pickle.load(open(cfg_path, "rb")); reg = SuiteRegistry()
    idx = int(idx); vals = cfg["vals"]
    me, pk_hex, sk_hex, stake = vals[idx]
    stakes = {v[0]: v[3] for v in vals}
    d = tempfile.mkdtemp()
    policy = ScheduleGPolicy(cfg["genesis_supply"])
    nd = Node(os.path.join(d, f"v{port}.db"), stakes, reg, policy=policy)
    nd.genesis(cfg["genesis"])
    boot = [(h, int(p)) for h, p in (x.split(":") for x in bootstrap_s.split(",") if x)]
    tls = None
    if cfg.get("tls"):
        certs = cfg["certs"]; ports = cfg["ports"]
        tls = {"cert": certs[idx][0], "key": certs[idx][1], "network": cfg.get("net", "cairn-bft-devnet"),
               "all_peer_certs": [c for c, _ in certs],
               "peer_certs": {("127.0.0.1", ports[j]): certs[j][0] for j in range(len(certs))}}
    cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex),
                            stakes, "127.0.0.1", int(port), boot, reg, tls=tls)
    asyncio.run(cv.serve(float(dur)))
    fin = {str(h): {"bid": b, "latency": lat} for h, (b, lat) in cv.finalized.items()}
    open(out, "w").write(json.dumps({
        "idx": idx, "height": nd.height(), "finalized_height": nd.finalized_height(),
        "root": nd.stored_root().hex(), "supply": nd.state.supply(),
        "finalized": fin, "stats": cv.stats, "slashable": len(cv.slashable)}))
    nd.close(); os._exit(0)


def run(N=4, duration=18.0, tls=False):
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk.hex(), sk.hex()
    vals = []
    for _ in range(N):
        a, pkh, skh = acct(); vals.append((a, pkh, skh, 100))
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    genesis_supply = sum(b + s for _, b, s in genesis)
    base = 7400; ports = [base + i for i in range(N)]
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": genesis_supply}
    if tls:
        from .transport import generate_self_signed
        cfgd["tls"] = True; cfgd["ports"] = ports
        cfgd["certs"] = [(lambda t: (t[0], t[1]))(generate_self_signed(v[0])) for v in vals]
    d = tempfile.mkdtemp(); cfg = os.path.join(d, "cfg.pkl")
    pickle.dump(cfgd, open(cfg, "wb"))
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    procs, outs = [], []
    for i, port in enumerate(ports):
        o = os.path.join(d, f"v{i}.out"); outs.append(o)
        procs.append(subprocess.Popen([sys.executable, "-m", "proto.run_bft_net", "node", cfg,
                                       str(i), str(port), bootstrap, str(duration), o], cwd=root))
    for p in procs:
        try: p.wait(timeout=duration + 20)
        except subprocess.TimeoutExpired: p.terminate()
    print(f"launched {N} BFT validator processes over real TCP, {duration}s")
    results = []
    for i, o in enumerate(outs):
        try: results.append(json.load(open(o)))
        except Exception as e: print(f"  v{i}: NO OUTPUT ({e})"); results.append(None)
    ok = [r for r in results if r]
    for r in ok:
        print(f"  v{r['idx']}: height={r['height']} finalized={r['finalized_height']} "
              f"root={r['root'][:12]}… committed={r['stats']['committed']} "
              f"prevotes={r['stats']['prevotes']} precommits={r['stats']['precommits']} "
              f"bad_sig={r['stats']['bad_sig']} slashable={r['slashable']} "
              f"recv={r['stats'].get('recv','?')} peers={r['stats'].get('peers','?')}")
    # SAFETY: at every height finalized by >1 node, they must agree on the SAME block id.
    # (A node merely lagging a block behind is liveness, not a fork.)
    heights = [r["finalized_height"] for r in ok]
    by_height = {}
    for r in ok:
        for h, info in r["finalized"].items():
            by_height.setdefault(h, set()).add(info["bid"])
    fork_heights = {h: bids for h, bids in by_height.items() if len(bids) > 1}
    no_fork = len(fork_heights) == 0
    common = min(heights) if heights else 0
    agreed_heights = sum(1 for h, b in by_height.items() if len(b) == 1)
    lats = [v["latency"] for r in ok for v in r["finalized"].values()]
    print(f"\nFINALIZED heights: {heights} | common={common} | heights w/ agreement={agreed_heights}")
    print(f"fork heights (same height, different block): {len(fork_heights)}")
    if lats:
        lats.sort()
        def pct(q): return lats[min(int(len(lats) * q), len(lats) - 1)]
        print(f"finality latency (s): median={statistics.median(lats):.3f} "
              f"p95={pct(0.95):.3f} p99={pct(0.99):.3f} max={max(lats):.3f} n={len(lats)}")
    print(f"LIVE FINALITY SAFETY (no fork at any common height): {no_fork}")
    return no_fork


if __name__ == "__main__":
    if sys.argv[1] == "node":
        _worker(*sys.argv[2:8])
    else:
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        D = float(sys.argv[3]) if len(sys.argv) > 3 else 18.0
        tls = len(sys.argv) > 4 and sys.argv[4].lower() in ("tls", "1", "true")
        sys.exit(0 if run(N, D, tls) else 1)
