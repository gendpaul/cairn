"""
proto.run_endurance — 7-validator ADVERSARIAL endurance harness (Phase IX §8 — RC-prep).

Launches N validators over real TCP where a configurable subset are Byzantine (see adversary.py),
with optional application-level loss/latency fault injection (faultnet; NOT kernel netem — see
faultnet.py header and audit/FAULT_INJECTION_LEVELS.md). Verifies the HONEST majority preserves
safety (no fork at any common height) and that slashable equivocation evidence is produced.

  python -m proto.run_endurance smoke                 # short 7-val, 2 adversaries, ~30s
  python -m proto.run_endurance run 7 60 2            # N=7, 60s, 2 adversaries
  python -m proto.run_endurance eworker <cfg> <idx> <port> <bootstrap> <dur> <out>

STATUS: this is the PREPARED harness + smoke for the next release candidate. The FULL endurance
run (multi-hour, 7 validators, partitions + kernel netem) is PENDING a dedicated Linux host
(V-033) and must NOT be claimed from a smoke. A 72h stability soak does NOT satisfy adversarial
endurance (different property).
"""
from __future__ import annotations
import asyncio, json, os, pickle, subprocess, sys, tempfile
from .crypto_core import SuiteRegistry, address
from .node import Node
from .monetary import ScheduleGPolicy, PEB
from .bft_net import ConsensusValidator
from .adversary import AdversaryValidator


def _eworker(cfg_path, idx, port, bootstrap_s, dur, out):
    cfg = pickle.load(open(cfg_path, "rb")); reg = SuiteRegistry()
    idx = int(idx); vals = cfg["vals"]
    me, pk_hex, sk_hex, stake = vals[idx]
    stakes = {v[0]: v[3] for v in vals}
    d = os.path.join(cfg["datadir"], f"v{idx}"); os.makedirs(d, exist_ok=True)
    policy = ScheduleGPolicy(cfg["genesis_supply"])
    nd = Node(os.path.join(d, f"v{idx}.db"), stakes, reg, policy=policy)
    nd.genesis(cfg["genesis"])
    boot = [(h, int(p)) for h, p in (x.split(":") for x in bootstrap_s.split(",") if x)]
    adv = cfg.get("adversary", {}).get(idx)
    if adv:
        cv = AdversaryValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex),
                                stakes, "127.0.0.1", int(port), boot, reg, mode=adv, test_transport=True)   # X-6
    else:
        cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex),
                                stakes, "127.0.0.1", int(port), boot, reg, test_transport=True)   # X-6
    # optional application-level fault injection (loss/latency) on this node's outbound gossip
    f = cfg.get("faults")
    if f:
        from .faultnet import FaultModel, FaultConfig
        import time as _t
        model = FaultModel(FaultConfig(loss=f.get("loss", 0.0), min_latency=f.get("min_latency", 0.0),
                                       max_latency=f.get("max_latency", 0.0), seed=idx + 1))
        base = cv._bcast
        async def faulty(obj, _base=base, _m=model):
            ok, dt = _m.decide(_t.monotonic(), str(idx), "bcast")
            if not ok: return
            delay = dt - _t.monotonic()
            if delay > 0: await asyncio.sleep(delay)
            await _base(obj)
        cv._bcast = faulty
    asyncio.run(cv.serve(float(dur)))
    fin = {str(h): {"bid": b, "latency": lat} for h, (b, lat) in cv.finalized.items()}
    open(out, "w").write(json.dumps({
        "idx": idx, "adversary": adv, "height": nd.height(), "finalized_height": nd.finalized_height(),
        "root": nd.stored_root().hex(), "supply": nd.state.supply(),
        "finalized": fin, "stats": cv.stats, "slashable": len(cv.slashable),
        "synced": cv.stats.get("synced_blocks", 0)}))
    nd.close(); os._exit(0)


def run(N=7, duration=60.0, n_adv=2, faults=None):
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk.hex(), sk.hex()
    vals = [(*acct(), 100) for _ in range(N)]
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    gsupply = sum(b + s for _, b, s in genesis)
    base = 7600; ports = [base + i for i in range(N)]       # distinct from run(7400)/soak(7500)
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    d = tempfile.mkdtemp()
    # adversary assignment: the HIGHEST indices are Byzantine; stake must stay < 1/3 for safety.
    modes = ["equivocate", "silent", "lag", "badreward"]
    adversary = {N - 1 - i: modes[i % len(modes)] for i in range(n_adv)}
    total_stake = sum(v[3] for v in vals)
    byz_stake = sum(vals[i][3] for i in adversary)
    safe = byz_stake * 3 < total_stake                      # STRICTLY < 1/3
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": gsupply, "datadir": d,
            "adversary": adversary, "faults": faults}
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    procs, outs = [], []
    for i, port in enumerate(ports):
        o = os.path.join(d, f"v{i}.out"); outs.append(o)
        procs.append(subprocess.Popen([sys.executable, "-m", "proto.run_endurance", "eworker", cfg,
                                       str(i), str(port), bootstrap, str(duration), o], cwd=root))
    print(f"ENDURANCE START: N={N} dur={duration}s adversaries={adversary} "
          f"byz_stake={byz_stake}/{total_stake} safe(<1/3)={safe} faults={faults}")
    for p in procs:
        try: p.wait(timeout=duration + 25)
        except subprocess.TimeoutExpired: p.terminate()
    results = []
    for i, o in enumerate(outs):
        try: results.append(json.load(open(o)))
        except Exception as e: print(f"  v{i}: NO OUTPUT ({e})"); results.append(None)
    ok = [r for r in results if r]
    honest = [r for r in ok if not r["adversary"]]
    by_height = {}
    for r in honest:                                        # safety measured over HONEST nodes
        for h, info in r["finalized"].items():
            by_height.setdefault(h, set()).add(info["bid"])
    forks = {h: b for h, b in by_height.items() if len(b) > 1}
    slash = sum(r["slashable"] for r in ok)
    hh = [r["finalized_height"] for r in honest]
    for r in ok:
        print(f"  v{r['idx']}{'['+r['adversary']+']' if r['adversary'] else '':>13} "
              f"fin_h={r['finalized_height']} committed={r['stats']['committed']} "
              f"evidence={r['stats'].get('evidence',0)} bad_sig={r['stats'].get('bad_sig',0)}")
    print(f"\nENDURANCE RESULT: honest_fin_heights={hh} forks={len(forks)} "
          f"slashable_evidence={slash}")
    live = min(hh) >= 1 if hh else False
    print(f"  SAFETY (no fork among honest): {len(forks)==0}")
    print(f"  LIVENESS (honest nodes committed): {live}")
    print(f"  SLASHABLE EVIDENCE PRODUCED: {slash > 0}")
    return len(forks) == 0 and live


def latejoin(N=7, duration=45.0, delay=15.0, base=7720):
    """LIVE catch-up via sync when a validator joins LATE (clean absence: its port is simply not
    listening, so peers' connections are refused — no half-open sockets). N-1 run from t=0; the
    last joins at height 0 after `delay`s and must catch up to the peers' height via QC-verified
    get_blocks. Complements restart_catchup (which exercises HARD failure)."""
    import time as _t
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk.hex(), sk.hex()
    vals = [(*acct(), 100) for _ in range(N)]
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    gsupply = sum(b + s for _, b, s in genesis)
    ports = [base + i for i in range(N)]
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    d = tempfile.mkdtemp()
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": gsupply, "datadir": d, "adversary": {}}
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    def launch(i, dur):
        o = os.path.join(d, f"v{i}.out")
        return subprocess.Popen([sys.executable, "-m", "proto.run_endurance", "eworker", cfg,
                                 str(i), str(ports[i]), bootstrap, str(dur), o], cwd=root), o
    procs, outs = {}, {}
    for i in range(N - 1):
        procs[i], outs[i] = launch(i, duration)
    late = N - 1
    print(f"LATEJOIN START: N={N}; {N-1} up, v{late} joins after {delay}s (dur {duration}s)")
    _t.sleep(delay)
    procs[late], outs[late] = launch(late, max(5.0, duration - delay))
    print(f"  v{late} joined late at ~{delay}s")
    for p in procs.values():
        try: p.wait(timeout=duration + 25)
        except subprocess.TimeoutExpired: p.terminate()
    res = {}
    for i in range(N):
        try: res[i] = json.load(open(outs[i]))
        except Exception as e: print(f"  v{i}: NO OUTPUT ({e})")
    peers = [res[i]["finalized_height"] for i in range(N - 1) if i in res]
    peak = max(peers) if peers else 0
    vr = res.get(late)
    for i in range(N):
        if i in res:
            r = res[i]
            print(f"  v{i}{' (late)' if i==late else '':>7} fin_h={r['finalized_height']} "
                  f"synced={r['stats'].get('synced_blocks',0)} committed={r['stats']['committed']}")
    if vr:
        caught = vr["finalized_height"]; synced = vr["stats"].get("synced_blocks", 0)
        gap = peak - caught
        print(f"\nLATEJOIN RESULT: peers_peak={peak} late_fin_h={caught} synced_blocks={synced} "
              f"residual_gap={gap}")
        ok = synced > 0 and gap <= max(5, peak // 10)
        print(f"  LIVE CATCH-UP (clean late join): {ok}")
        return ok
    print("  late node produced no output"); return False


def restart_catchup(N=7, duration=55.0, kill_at=12.0, down_for=18.0, base=7700):
    """LIVE over-the-wire catch-up after EXTENDED DOWNTIME (V-015/V-031 on the real asyncio/TCP
    path). All N validators run from t=0 (fast block production). At `kill_at` one validator is
    terminated; its peers keep finalizing. At `kill_at+down_for` it is restarted — now far behind —
    and must catch up via QC-verified sync (get_blocks), NOT by re-executing live traffic. N=7 so
    the single downed node is proposer only 1/7 of heights and peers stay fast, building a real gap.
    Returns True iff the recovered node synced blocks it missed AND ended within ~10% of its peers."""
    import time as _t
    reg = SuiteRegistry()
    def acct():
        pk, sk = reg.get(0x0001).keygen(); return address(0x0001, pk), pk.hex(), sk.hex()
    vals = [(*acct(), 100) for _ in range(N)]
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    gsupply = sum(b + s for _, b, s in genesis)
    ports = [base + i for i in range(N)]
    bootstrap = ",".join(f"127.0.0.1:{p}" for p in ports)
    d = tempfile.mkdtemp()
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": gsupply, "datadir": d, "adversary": {}}
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    def launch(i, dur):
        o = os.path.join(d, f"v{i}.out")
        return subprocess.Popen([sys.executable, "-m", "proto.run_endurance", "eworker", cfg,
                                 str(i), str(ports[i]), bootstrap, str(dur), o], cwd=root), o
    procs, outs = {}, {}
    for i in range(N):
        procs[i], outs[i] = launch(i, duration)
    victim = N - 1
    print(f"CATCHUP START: N={N} dur={duration}s; kill v{victim} at {kill_at}s, restart after {down_for}s")
    print(f"  datadir={d}")
    _t.sleep(kill_at)
    procs[victim].terminate()
    try: procs[victim].wait(timeout=5)
    except Exception: pass
    print(f"  v{victim} DOWN at ~{kill_at}s")
    _t.sleep(down_for)
    remaining = max(5.0, duration - kill_at - down_for)
    procs[victim], outs[victim] = launch(victim, remaining)   # resumes from its persisted DB
    print(f"  v{victim} RESTARTED after {down_for}s downtime ({remaining:.0f}s remaining)")
    for p in procs.values():
        try: p.wait(timeout=duration + 25)
        except subprocess.TimeoutExpired: p.terminate()
    res = {}
    for i in range(N):
        try: res[i] = json.load(open(outs[i]))
        except Exception as e: print(f"  v{i}: NO OUTPUT ({e})")
    peers = [res[i]["finalized_height"] for i in range(N) if i != victim and i in res]
    peak = max(peers) if peers else 0
    vr = res.get(victim)
    for i in range(N):
        if i in res:
            r = res[i]
            print(f"  v{i}{' (recovered)' if i==victim else '':>12} fin_h={r['finalized_height']} "
                  f"synced_blocks={r['stats'].get('synced_blocks',0)} committed={r['stats']['committed']} "
                  f"sync_served={r['stats'].get('sync_reqs_served',0)}")
    if vr:
        caught = vr["finalized_height"]; synced = vr["stats"].get("synced_blocks", 0)
        gap = peak - caught
        served = sum(res[i]["stats"].get("sync_reqs_served", 0) for i in res if i != victim)
        print(f"\nCATCHUP RESULT: peers_peak={peak} recovered_fin_h={caught} "
              f"synced_blocks={synced} residual_gap={gap} peer_sync_served={served}")
        ok = synced > 0 and gap <= max(5, peak // 10)
        print(f"  LIVE CATCH-UP AFTER DOWNTIME: {ok}  (synced>0 and within ~10% of peak)")
        return ok
    print("  recovered node produced no output"); return False


if __name__ == "__main__":
    if sys.argv[1] == "eworker":
        _eworker(*sys.argv[2:8])
    elif sys.argv[1] == "catchup":
        D = float(sys.argv[2]) if len(sys.argv) > 2 else 55.0
        sys.exit(0 if restart_catchup(7, D) else 1)
    elif sys.argv[1] == "latejoin":
        D = float(sys.argv[2]) if len(sys.argv) > 2 else 45.0
        sys.exit(0 if latejoin(7, D) else 1)
    elif sys.argv[1] == "smoke":
        ok = run(7, 30.0, 2, faults={"loss": 0.05, "min_latency": 0.0, "max_latency": 0.15})
        sys.exit(0 if ok else 1)
    else:  # run N DUR NADV
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 7
        D = float(sys.argv[3]) if len(sys.argv) > 3 else 60.0
        A = int(sys.argv[4]) if len(sys.argv) > 4 else 2
        sys.exit(0 if run(N, D, A) else 1)
