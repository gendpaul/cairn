"""
proto.crashrec — LIVE crash-recovery test (Phase IX completion §4).

A live 4-validator network (separate OS processes, mutual TLS 1.3, live transaction load, V-044
disk guard enabled). One validator (v3) is HARD-KILLED (SIGKILL: no shutdown, no flush beyond what
SQLite/fsync already made durable) and stays down while the other three (75% of stake > 2/3) keep
finalizing for N blocks, N = 100, 1,000, 10,000. It is then restarted from its own data directory
and must catch up over the live network and resume voting. During the 10,000-block outage the
validator set CHANGES (a scheduled transition re-weights stake), so the recovering node must verify
certificates before and after the transition against the correct historical set.

Verified after the run (offline, from every node's databases):
  * every finality certificate the recovered node holds verifies against the validator set active
    at its height (quorum certificates, historical validator-set verification);
  * all nodes hold the IDENTICAL block id at every height (block ids commit to the parent state
    root, so this is state-root agreement at every height), and equal final roots;
  * monetary conservation: supply == genesis + sum of Schedule G rewards, on every node;
  * validator-set history identical on every node;
  * no double-signing: no vote log holds two different values for one (height, round, step), and no
    node recorded equivocation evidence;
  * recovery time, continued liveness of the others, and resources (CPU, RSS, bytes);
  * DETERMINISTIC HISTORICAL REPLAY, measured separately: the same 10,000 blocks applied offline
    from a certificate store into a fresh node, with no network. Live recovery and replay are
    reported side by side and never conflated.

  python -m proto.crashrec run [interval] [tx_rate] [episodes]
"""
from __future__ import annotations
import asyncio, json, os, pickle, signal, statistics, subprocess, sys, threading, time
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .certstore import CertStore
from .bft_net import ConsensusValidator, SUITE
from .p2p import tx_to_dict
from .testrun import TestRun, dir_bytes
from .massjoin import _keys, _tls_for, _status_loop, _probe_loop, _write_json, _read_json
from . import diskguard as DG

reg = SuiteRegistry()
NV = 4
PORT0 = 7860
GB = 1_000_000_000


def run_val(cfg_path, idx, dur):
    cfg = pickle.load(open(cfg_path, "rb")); idx = int(idx); dur = float(dur)
    me, pk_hex, sk_hex = cfg["keys"][idx]
    stakes = {v[0]: 100 for v in cfg["keys"][:NV]}
    d = os.path.join(cfg["work"], f"n{idx}"); os.makedirs(d, exist_ok=True)
    path = os.path.join(d, "n.db")
    nd = Node(path, stakes, reg, policy=ScheduleGPolicy(cfg["gsupply"]))
    nd.genesis(cfg["genesis"])
    guard = DG.DiskGuard({"guest": d, "host": "/mnt/g"}, footprint=[path, path + ".certs", path + ".votes"],
                         warn_free=cfg["warn_gb"] * GB, critical_free=cfg["crit_gb"] * GB, interval=5.0)
    pre = DG.preflight(nd, guard, path + ".certs")            # V-044 restart gate
    ctrl_path = os.path.join(cfg["work"], "control.json")

    def apply_ctrl():
        c = _read_json(ctrl_path)
        if c and c.get("K") and nd.height() + 1 <= int(c["K"]):
            trans = nd._meta("vset_transitions", []) or []
            if not any(t[0] == int(c["K"]) for t in trans):
                nd.set_validator_set(int(c["K"]), c["set"])
    apply_ctrl()
    vports = [(i, PORT0 + i) for i in range(NV)]
    cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex), stakes, "127.0.0.1",
                            PORT0 + idx, [("127.0.0.1", p) for _, p in vports], reg,
                            tls=_tls_for(cfg, idx, vports), block_interval=cfg["interval"], disk_guard=guard)
    # a node restarting after a transition was scheduled must start with the CURRENT set
    cv.stakes = nd.validator_set_at(nd.height() + 1)
    cv.ckpt_every = 500
    cv.stats["preflight"] = {k: v for k, v in pre.items() if k != "disk"}

    async def ctrl_loop():
        while True:
            try: apply_ctrl()
            except Exception: pass
            await asyncio.sleep(0.5)

    async def main():
        probe = {"n": 0, "sum": 0.0, "max": 0.0}
        ts = [asyncio.create_task(_probe_loop(probe)), asyncio.create_task(ctrl_loop()),
              asyncio.create_task(_status_loop(cv, cfg, idx, "v", probe, period=1.0))]
        try:
            await cv.serve(dur)
        finally:
            for t in ts: t.cancel()
    asyncio.run(main())
    nd.close(); os._exit(0)


def _injector(cfg, stop_evt, stats):
    """Persistent TLS connections to the three validators that are never killed; signed transfers."""
    import socket
    from . import transport as T
    frm, pk_hex, sk_hex = cfg["keys"][0]; to = cfg["keys"][1][0]
    pk = bytes.fromhex(pk_hex); sk = bytes.fromhex(sk_hex)
    ic = cfg["certs"][-1]; nonce = 0; socks = {}
    while not stop_evt.is_set():
        tx = sign_tx(reg, Tx(frm, to, 1, nonce + 1, 0, SUITE, pk), sk)
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        i = nonce % 3
        try:
            s = socks.get(i)
            if s is None:
                cctx = T.client_context(ic[0], ic[1], cfg["certs"][i][0], cfg["net"])
                s = cctx.wrap_socket(socket.create_connection(("127.0.0.1", PORT0 + i), timeout=4),
                                     server_hostname="cairn")
                socks[i] = s
            s.sendall(len(payload).to_bytes(4, "big") + payload)
            nonce += 1; stats["sent"] = nonce
        except Exception:
            socks.pop(i, None); time.sleep(0.2)
        time.sleep(1.0 / cfg["tx_rate"])


class Net:
    def __init__(self, run, cfg_path, total):
        self.run = run; self.cfg_path = cfg_path; self.total = total; self.procs = {}
        self.t0 = time.time()

    def start(self, i):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        remaining = self.total - (time.time() - self.t0)
        self.procs[i] = subprocess.Popen(["taskset", "-c", str(i), sys.executable, "-m", "proto.crashrec", "node",
                                          self.cfg_path, str(i), str(max(60.0, remaining))], env=env,
                                         stdout=open(self.run.path(f"v{i}.log"), "a"), stderr=subprocess.STDOUT)

    def kill(self, i):
        self.procs[i].send_signal(signal.SIGKILL); self.procs[i].wait()

    def st(self, i):
        return _read_json(self.run.path("status", f"v{i}.json")) or {}

    def heights(self):
        return {i: self.st(i).get("h", 0) for i in range(NV)}


def _wait(pred, timeout, every=1.0):
    t = time.time()
    while time.time() - t < timeout:
        if pred(): return True
        time.sleep(every)
    return False


def _rate(net, nodes, seconds):
    h0 = {i: net.st(i).get("h", 0) for i in nodes}; t = time.time(); time.sleep(seconds)
    dt = time.time() - t
    return round(statistics.mean((net.st(i).get("h", 0) - h0[i]) / dt for i in nodes), 3)


def run(interval=0.0, tx_rate=40.0, episodes=(100, 1000, 10000), warn_gb=30, crit_gb=10):
    from .transport import generate_self_signed
    r = TestRun("crashrec", max_work_gb=20.0)
    keys = _keys(NV)
    genesis = [(k[0], 1_000_000 * PEB // NV, 100) for k in keys]
    gsupply = sum(b + s for _, b, s in genesis)
    certs = [generate_self_signed(k[0])[:2] for k in keys] + [generate_self_signed("injector")[:2]]
    os.makedirs(r.path("status"))
    cfg = {"work": r.work, "keys": keys, "certs": certs, "net": "cairn-crashrec", "genesis": genesis,
           "gsupply": gsupply, "interval": interval, "tx_rate": tx_rate, "H": 0,
           "warn_gb": warn_gb, "crit_gb": crit_gb}
    cfg_path = r.path("cfg.pkl"); pickle.dump(cfg, open(cfg_path, "wb"))
    r.event("config", interval=interval, tx_rate=tx_rate, episodes=list(episodes))
    net = Net(r, cfg_path, total=6 * 3600)
    for i in range(NV): net.start(i)
    stop = threading.Event(); inj = {"sent": 0}
    threading.Thread(target=_injector, args=(cfg, stop, inj), daemon=True).start()
    _wait(lambda: min(net.heights().values()) >= 30, 120)
    results = []
    alive = [0, 1, 2]
    try:
        for N in episodes:
            ep = {"N": N}
            if N == max(episodes):                         # transition during the longest outage
                tip = max(net.heights().values())
                K = tip + N // 2
                new_set = {keys[0][0]: 150, keys[1][0]: 100, keys[2][0]: 100, keys[3][0]: 100}
                _write_json(r.path("control.json"), {"K": K, "set": new_set})
                ep["transition_K"] = K; ep["transition_set"] = "v0 150, others 100"
                time.sleep(3.0)                                   # every live node (v3 too) records it
            ep["rate_before"] = _rate(net, alive, 10.0)
            h_kill = net.st(3).get("h", 0)
            st3 = net.st(3)
            net.kill(3); t_kill = time.time()
            r.event("kill", N=N, h=h_kill)
            ok = _wait(lambda: min(net.heights()[i] for i in alive) >= h_kill + N, 4 * 3600, 2.0)
            ep["down_s"] = round(time.time() - t_kill, 1)
            ep["rate_while_down"] = round(N / max(1.0, ep["down_s"]), 3)
            tip = max(net.heights()[i] for i in alive)
            ep["h_kill"] = h_kill; ep["tip_at_restart"] = tip; ep["missed"] = tip - h_kill
            pre = {i: net.st(i) for i in range(NV)}
            net.start(3); t_rs = time.time()
            r.event("restart", N=N, tip=tip)
            # recovery: v3 within 2 blocks of the live tip
            samples = []
            def caught():
                s3 = net.st(3); hs = net.heights()
                samples.append((time.time() - t_rs, s3.get("h", 0), max(hs[i] for i in alive),
                                s3.get("cpu_s"), s3.get("rss")))
                return s3.get("t", 0) > t_rs and s3.get("h", 0) >= max(hs[i] for i in alive) - 2
            ok2 = _wait(caught, 3600, 1.0)
            ep["recovered"] = ok2
            ep["recovery_s"] = round(time.time() - t_rs, 1)
            post = {i: net.st(i) for i in range(NV)}
            s3 = post[3]
            ep["v3_synced_blocks"] = s3.get("stats", {}).get("synced_blocks")
            ep["v3_catchup_rate_blk_s"] = round(ep["missed"] / max(0.1, ep["recovery_s"]), 1)
            ep["v3_rss_mb_max"] = round(max((x[4] or 0) for x in samples) / 1e6) if samples else None
            ep["v3_cpu_s"] = round(s3.get("cpu_s", 0), 1)
            ep["v3_mb_in"] = round(s3.get("stats", {}).get("bytes_in", 0) / 1e6, 1)
            ep["v3_preflight"] = s3.get("stats", {}).get("preflight")
            ep["others_rate_during_recovery"] = round(statistics.mean(
                (post[i]["h"] - pre[i]["h"]) / max(0.1, ep["recovery_s"]) for i in alive), 3)
            ep["others_lat_p50_during_recovery"] = statistics.median(
                [x for i in alive for x in post[i]["lats"][-50:]] or [0])
            ep["others_mb_out_sync_during_recovery"] = round(sum(
                post[i]["stats"].get("bytes_out_sync", 0) - pre[i]["stats"].get("bytes_out_sync", 0) for i in alive) / 1e6, 1)
            ep["round_changes_during"] = sum(post[i]["stats"].get("round_changes", 0) -
                                             pre[i]["stats"].get("round_changes", 0) for i in alive)
            # resumed participation: v3 signs precommits and commits through consensus again
            pc0 = net.st(3).get("stats", {}).get("precommits", 0); c0 = net.st(3).get("stats", {}).get("committed", 0)
            time.sleep(15.0)
            s3b = net.st(3)
            ep["v3_precommits_after_15s"] = s3b.get("stats", {}).get("precommits", 0) - pc0
            ep["v3_consensus_commits_after_15s"] = s3b.get("stats", {}).get("committed", 0) - c0
            ep["rate_after"] = _rate(net, [0, 1, 2, 3], 10.0)
            results.append(ep); r.event("episode", **ep)
            r.metric(kind="episode_samples", N=N, samples=samples[::5])
    finally:
        stop.set()
        for i, p in net.procs.items():
            try: p.send_signal(signal.SIGTERM)
            except Exception: pass
        for p in net.procs.values():
            try: p.wait(timeout=30)
            except Exception: p.kill()
    verification = verify(r.work, cfg)
    replay = replay_benchmark(r.work, cfg, n=min(10000, max(episodes)))
    for i in range(NV):
        r.preserve(r.path(f"v{i}.log"))
        r.preserve(r.path("status", f"v{i}.json"), f"status_v{i}.json")
    summary = {"episodes": results, "verification": verification, "historical_replay": replay,
               "tx_sent": inj["sent"], "work_peak_bytes": dir_bytes(r.work)}
    return r.finish(summary)


def verify(work, cfg):
    """Offline verification from every node's databases (nodes stopped)."""
    from .finality import verify_finality_cert
    out = {}
    nodes = {}
    for i in range(NV):
        p = os.path.join(work, f"n{i}", "n.db")
        stakes = {v[0]: 100 for v in cfg["keys"][:NV]}
        nodes[i] = Node(p, stakes, reg, policy=ScheduleGPolicy(cfg["gsupply"]))
    css = {i: CertStore(nodes[i].path + ".certs") for i in range(NV)}
    # 1. block-id agreement at every height (block id commits to the parent state root)
    maps = {i: dict(css[i].db.execute("SELECT height, bid FROM certs")) for i in range(NV)}
    allh = set().union(*[set(m) for m in maps.values()])
    conflicts = [h for h in allh if len({m[h] for m in maps.values() if h in m}) > 1]
    out["heights"] = len(allh); out["conflicting_heights"] = len(conflicts)
    out["cert_gaps"] = {i: (max(m) - min(m) + 1 - len(m)) if m else None for i, m in maps.items()}
    # 2. final roots
    hs = {i: nodes[i].height() for i in range(NV)}; out["final_heights"] = hs
    by_h = {}
    for i in range(NV): by_h.setdefault(hs[i], set()).add(nodes[i].stored_root().hex())
    out["final_root_disagreements"] = sum(1 for v in by_h.values() if len(v) > 1)
    # parent-root continuity of the recovered node against v0's certificate store
    mismatch = 0
    for h in range(2, min(hs[3], hs[0]) + 1, 97):
        a = css[3].get(h); b = css[0].get(h)
        if a and b and a["blk"]["parent"] != b["blk"]["parent"]: mismatch += 1
    out["parent_root_mismatches_sampled"] = mismatch
    # 3. every certificate held by the recovered node verifies against the set active at its height
    bad = 0; checked = 0; post_transition = 0
    trans = nodes[3]._meta("vset_transitions", []) or []
    for h, bid, cert in css[3].db.execute("SELECT height, bid, cert FROM certs"):
        vset = nodes[3].validator_set_at(h)
        if not verify_finality_cert(h, bid, css[3].get(h)["cert"], vset, reg): bad += 1
        checked += 1
        if trans and h >= trans[0][0]: post_transition += 1
    out["v3_certs_verified"] = checked; out["v3_certs_failed"] = bad
    out["v3_certs_after_transition"] = post_transition
    out["vset_history_identical"] = len({json.dumps(n._meta("vset_transitions", []), sort_keys=True)
                                         for n in nodes.values()}) == 1
    out["vset_transitions"] = [[t[0], sorted(t[1].values())] for t in trans]
    # 4. monetary conservation
    pol = ScheduleGPolicy(cfg["gsupply"])
    cons = {}
    for i, n in nodes.items():
        expect = cfg["gsupply"] + sum(pol.permitted_reward(h) for h in range(1, n.height() + 1))
        cons[i] = {"supply": n.state.supply(), "expected": expect, "ok": n.state.supply() == expect}
    out["monetary"] = cons; out["monetary_ok"] = all(c["ok"] for c in cons.values())
    # 5. double-sign protection: vote logs
    eq = {}
    for i in range(NV):
        seen = {}; conflicts_i = 0; n = 0
        try:
            for line in open(nodes[i].path + ".votes"):
                h, rr, s, b = json.loads(line); n += 1
                k = (h, rr, s)
                if k in seen and seen[k] != b: conflicts_i += 1
                seen[k] = b
        except FileNotFoundError:
            pass
        eq[i] = {"votes_logged": n, "conflicting": conflicts_i}
    out["vote_logs"] = eq
    out["evidence_recorded"] = {i: (_read_json(os.path.join(work, "status", f"v{i}.json")) or {}).get("stats", {}).get("evidence")
                                for i in range(NV)}
    out["v3_preflight_last"] = (_read_json(os.path.join(work, "status", "v3.json")) or {}).get("stats", {}).get("preflight")
    for n in nodes.values(): n.close()
    for c in css.values(): c.close()
    return out


def replay_benchmark(work, cfg, n=10000):
    """DETERMINISTIC HISTORICAL REPLAY (offline): apply v0's first n certified blocks into a fresh node
    with full certificate verification, no network. Reported separately from live recovery."""
    from . import finality
    src = CertStore(os.path.join(work, "n0", "n.db.certs"))
    hi = min(n, src.max_height())
    p = os.path.join(work, "replay.db")
    stakes = {v[0]: 100 for v in cfg["keys"][:NV]}
    v0 = Node(os.path.join(work, "n0", "n.db"), stakes, reg, policy=ScheduleGPolicy(cfg["gsupply"]))
    trans = v0._meta("vset_transitions", []) or []; v0.close()
    nd = Node(p, stakes, reg, policy=ScheduleGPolicy(cfg["gsupply"])); nd.genesis(cfg["genesis"])
    for K, s in trans: nd.set_validator_set(K, s)
    t = time.perf_counter(); done = 0
    for a in range(1, hi + 1, 500):
        done += finality.sync_from_dicts(nd, src.get_range(a, min(hi, a + 499)), reg)
    dt = time.perf_counter() - t
    res = {"blocks": done, "seconds": round(dt, 1), "blocks_per_s": round(done / dt, 1),
           "final_root_matches_v0_cert_chain": None}
    nxt = src.get(done + 1)
    if nxt: res["final_root_matches_v0_cert_chain"] = (nxt["blk"]["parent"] == nd.stored_root().hex())
    nd.close(); src.close()
    return res


if __name__ == "__main__":
    if sys.argv[1] == "node":
        run_val(*sys.argv[2:5])
    elif sys.argv[1] == "run":
        a = sys.argv[2:]
        iv = float(a[0]) if a else 0.0
        rate = float(a[1]) if len(a) > 1 else 40.0
        eps = tuple(int(x) for x in a[2].split(",")) if len(a) > 2 else (100, 1000, 10000)
        print(json.dumps(run(iv, rate, eps), indent=1))
