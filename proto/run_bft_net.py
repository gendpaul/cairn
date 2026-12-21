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
    # stable per-validator data dir (enables real restart/recovery); mktemp fallback for `run`
    d = cfg.get("datadir") and os.path.join(cfg["datadir"], f"v{idx}") or tempfile.mkdtemp()
    os.makedirs(d, exist_ok=True)
    policy = ScheduleGPolicy(cfg["genesis_supply"])
    nd = Node(os.path.join(d, f"v{idx}.db"), stakes, reg, policy=policy)
    nd.genesis(cfg["genesis"])                        # no-op if DB already past genesis (restart)
    boot = [(h, int(p)) for h, p in (x.split(":") for x in bootstrap_s.split(",") if x)]
    tls = None
    if cfg.get("tls"):
        certs = cfg["certs"]; ports = cfg["ports"]
        tls = {"cert": certs[idx][0], "key": certs[idx][1], "network": cfg.get("net", "cairn-bft-devnet"),
               "all_peer_certs": [c for c, _ in certs] + cfg.get("extra_trust", []),
               "peer_certs": {("127.0.0.1", ports[j]): certs[j][0] for j in range(len(certs))}}
    cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex),
                            stakes, "127.0.0.1", int(port), boot, reg, tls=tls, test_transport=True)   # X-6
    asyncio.run(cv.serve(float(dur)))
    fin = {str(h): {"bid": b, "latency": lat} for h, (b, lat) in cv.finalized.items()}
    try:
        import psutil; rss = psutil.Process().memory_info().rss
    except Exception:
        rss = 0
    open(out, "w").write(json.dumps({
        "idx": idx, "height": nd.height(), "finalized_height": nd.finalized_height(),
        "root": nd.stored_root().hex(), "supply": nd.state.supply(),
        "finalized": fin, "stats": cv.stats, "slashable": len(cv.slashable),
        "fin_txs": getattr(cv, "fin_txs", 0), "rss": rss,
        "checkpoints": getattr(cv, "checkpoints", [])}))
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


def _inject_txs(vals, ports, stop_after, rate=20, tls=None):
    """Synthetic-transaction injector: sign transfers from vals[0] and submit to a validator.
    When tls is given ({cert,key,peer_cert,network}) it connects over mutual TLS as a pinned
    client, so synthetic load also exercises the authenticated transport."""
    import socket, time as _t
    reg = SuiteRegistry()
    frm, pk_hex, sk_hex, _ = vals[0]; to = vals[1][0]
    sk = bytes.fromhex(sk_hex); pk = bytes.fromhex(pk_hex)
    cctx = None
    if tls:
        from . import transport as T
        cctx = T.client_context(tls["cert"], tls["key"], tls["peer_cert"], tls["network"])
    sent = 0; t0 = _t.time()                               # nonce advances only on a SUCCESSFUL send
    while _t.time() - t0 < stop_after:
        nxt = sent + 1                                     # next contiguous nonce (on-chain nonce starts at 0)
        tx = sign_tx(reg, Tx(frm, to, 1, nxt, 0, 0x0001, pk), sk)
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        try:
            s = socket.create_connection(("127.0.0.1", ports[0]), timeout=4)
            if cctx is not None: s = cctx.wrap_socket(s, server_hostname="cairn")
            s.sendall(len(payload).to_bytes(4, "big") + payload); s.close(); sent = nxt
        except Exception:
            pass                                           # startup refusals don't skip a nonce
        _t.sleep(1.0 / rate)
    return sent


def _sampler(procs, datadir, start, stop_evt, every=60.0):
    """Resource sampler: append per-validator RSS + alive count to soak_metrics.jsonl.
    Provides the bounded-resource-growth curve the 72h acceptance criteria require."""
    import time as _t, json as _j
    path = os.path.join(datadir, "soak_metrics.jsonl")
    try:
        import psutil
    except Exception:
        psutil = None
    while not stop_evt.is_set():
        rss = {}
        alive = 0
        for i, p in list(procs.items()):
            if p.poll() is None:
                alive += 1
                if psutil:
                    try: rss[str(i)] = psutil.Process(p.pid).memory_info().rss
                    except Exception: rss[str(i)] = -1
        disk = 0
        for dp, _dn, fn in os.walk(datadir):
            for f in fn:
                try: disk += os.path.getsize(os.path.join(dp, f))
                except Exception: pass
        rec = {"t": _t.time(), "elapsed_s": round(_t.time() - start, 1), "alive": alive,
               "rss": rss, "rss_total": sum(v for v in rss.values() if v and v > 0), "disk": disk}
        try:
            with open(path, "a") as f: f.write(_j.dumps(rec) + "\n")
        except Exception:
            pass
        stop_evt.wait(every)


def soak(N=4, duration=90.0, tls=False, restart=True, restart_every=None,
         sample_every=60.0, rate=10):
    """Network soak: N validators, continuous synthetic tx load, periodic rotating validator
    restarts (recovery), and a resource sampler. For the mandatory 72h run pass duration=259200.
    Short durations serve as harness validation. See NETWORK_SOAK_72H_PLAN.md.
    restart_every: seconds between rotating restarts (default: ~6h for long runs, else once at 40%)."""
    import threading, time as _t
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk.hex(), sk.hex()
    vals = [(*acct(), 100) for _ in range(N)]
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    gsupply = sum(b + s for _, b, s in genesis)
    base = 7500; ports = [base + i for i in range(N)]
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    d = tempfile.mkdtemp()
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": gsupply, "datadir": d}
    inj_tls = None
    if tls:
        from .transport import generate_self_signed
        cfgd["tls"] = True; cfgd["ports"] = ports
        cfgd["certs"] = [generate_self_signed(v[0])[:2] for v in vals]
        inj_cert, inj_key = generate_self_signed("tx-injector")[:2]
        cfgd["extra_trust"] = [inj_cert]                  # validators pin the injector as a client
        inj_tls = {"cert": inj_cert, "key": inj_key, "peer_cert": cfgd["certs"][0][0],
                   "network": cfgd.get("net", "cairn-bft-devnet")}
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    def launch(i, dur):
        o = os.path.join(d, f"v{i}.out")
        return subprocess.Popen([sys.executable, "-m", "proto.run_bft_net", "node", cfg,
                                 str(i), str(ports[i]), bootstrap, str(dur), o], cwd=root), o
    procs = {}; outs = {}
    for i in range(N):
        p, o = launch(i, duration); procs[i] = p; outs[i] = o
    print(f"SOAK START: N={N} duration={duration}s tls={tls} datadir={d}")
    print(f"  metrics: {os.path.join(d, 'soak_metrics.jsonl')}")
    inj = threading.Thread(target=_inject_txs, args=(vals, ports, duration - 5, rate, inj_tls), daemon=True); inj.start()
    stop_evt = threading.Event()
    t0 = _t.time()
    smp = threading.Thread(target=_sampler, args=(procs, d, t0, stop_evt, sample_every), daemon=True); smp.start()
    # rotating restarts: default one restart at 40% for short runs, every ~6h for long runs
    if restart_every is None:
        restart_every = 21600.0 if duration > 43200 else duration  # 6h, else effectively single @40%
    next_restart = (duration * 0.4) if duration <= 43200 else restart_every
    restart_count = 0
    while _t.time() - t0 < duration + 20:
        el = _t.time() - t0
        if restart and el > next_restart and el < duration - 30:
            victim = restart_count % N
            procs[victim].terminate()
            try: procs[victim].wait(timeout=5)
            except Exception: pass
            remaining = duration - el
            procs[victim], outs[victim] = launch(victim, max(5.0, remaining))
            restart_count += 1; next_restart = el + restart_every
            print(f"  [fault] restarted v{victim} at {int(el)}s (recovery); count={restart_count}")
        if all(p.poll() is not None for p in procs.values()):
            break
        _t.sleep(1.0)
    stop_evt.set()
    for p in procs.values():
        try: p.wait(timeout=10)
        except Exception: p.terminate()
    results = []
    for i in range(N):
        try: results.append(json.load(open(outs[i])))
        except Exception as e: print(f"  v{i}: NO OUTPUT ({e})")
    print(f"\nSOAK RESULT: N={N} duration={duration}s tls={tls} restarts={restart_count}")
    by_height = {}
    for r in results:
        print(f"  v{r['idx']}: fin_h={r['finalized_height']} committed={r['stats']['committed']} "
              f"fin_txs={r['fin_txs']} rss={r['rss']//1024//1024}MB supply={r['supply']}")
        for h, info in r["finalized"].items(): by_height.setdefault(h, set()).add(info["bid"])
    forks = {h for h, b in by_height.items() if len(b) > 1}
    # long-range agreement: compare periodic checkpoints (height -> root) across nodes
    ckpt_root = {}; ckpt_div = 0
    for r in results:
        for h, root, _c, _ft, _sup in r.get("checkpoints", []):
            if h in ckpt_root and ckpt_root[h] != root: ckpt_div += 1
            ckpt_root.setdefault(h, root)
    heights = [r["finalized_height"] for r in results if r["finalized_height"] >= 1]
    print(f"  fork heights: {len(forks)} | checkpoint divergences: {ckpt_div} | "
          f"max fin height: {max(heights) if heights else 0} | checkpoints: {len(ckpt_root)}")
    print(f"  ACCEPTANCE: no_forks={len(forks)==0 and ckpt_div==0}")
    return len(forks) == 0 and ckpt_div == 0


if __name__ == "__main__":
    if sys.argv[1] == "node":
        _worker(*sys.argv[2:8])
    elif sys.argv[1] == "soak":
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        D = float(sys.argv[3]) if len(sys.argv) > 3 else 90.0
        tls = len(sys.argv) > 4 and sys.argv[4].lower() in ("tls", "1", "true")
        # 5th arg: "norestart" to disable periodic restarts (recommended for the long 72h run,
        # since catch-up after falling behind is gated on live incremental-sync serving, V-015).
        restart = not (len(sys.argv) > 5 and sys.argv[5].lower() in ("norestart", "0", "false"))
        sys.exit(0 if soak(N, D, tls, restart=restart) else 1)
    else:
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 4
        D = float(sys.argv[3]) if len(sys.argv) > 3 else 18.0
        tls = len(sys.argv) > 4 and sys.argv[4].lower() in ("tls", "1", "true")
        sys.exit(0 if run(N, D, tls) else 1)
