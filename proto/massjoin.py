"""
proto.massjoin — V-046 simultaneous-join benchmark (Phase IX completion §2).

A live 4-validator network (separate OS processes, mutual TLS 1.3, 1 s block pacing, live
transaction load) holds H blocks of realistic history (each block: 10 ML-DSA-signed transfers +
a real 4-signature finality certificate, ~100 KB stored, as measured in the 21.6 h soak). Then
N nodes join AT THE SAME TIME from genesis and catch up over QC-verified sync while the network
keeps finalizing. Measured per scenario: validator throughput, finality latency, round changes,
event-loop lag, CPU, RSS, bytes out (consensus vs sync history), and each joiner's sync time.

Joiner kinds
  full  — a real node process: verifies every certificate and applies every block.
  sim   — a LOAD-ONLY client (several per process): speaks the real wire protocol through the real
          ConsensusValidator code, but does not verify or apply what it receives. It places the
          same serving load on validators as a full joiner, at a fraction of the RAM/CPU, so 50-100
          simultaneous joiners fit on one machine. If a sim process saturates its own CPU it
          requests more slowly than a real joiner would, which UNDER-states the load (conservative).

Usage (in WSL, venv python):
  python -m proto.massjoin scenario <label> <n_full> <n_sim> [H] [max_s] [variant]
  python -m proto.massjoin node <cfg.pkl> <idx> <dur>        (internal)
  python -m proto.massjoin sim <cfg.pkl> <first> <count> <dur> (internal)
Variants: see VARIANTS (validator/joiner ConsensusValidator keyword arguments).
"""
from __future__ import annotations
import asyncio, json, os, pickle, shutil, statistics, subprocess, sys, time
from .crypto_core import SuiteRegistry, address
from .consensus_min import Block, Tx, sign_tx, proposer_for
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .certstore import CertStore
from .bft_net import ConsensusValidator, vote_bytes, block_id, SUITE
from .bft import PRECOMMIT
from .p2p import block_to_dict, tx_to_dict
from .testrun import TestRun, dir_bytes

reg = SuiteRegistry()
NV = 4
VAL_PORT0 = 7800
ARCH_PORT0 = 7820
JOIN_PORT0 = 7830
SIM_PORT0 = 7900
TXS_PER_BLOCK = 10

# per variant: (validator kwargs, joiner kwargs, number of archive full nodes)
#   baseline — the implementation as it was (run from a code snapshot taken before the V-046 fixes)
#   fixed    — V-046 code, default limits, validators serve history (no archive nodes)
#   archive  — V-046 code, validators keep only recent history (history_depth=256) and 2 archive
#              full nodes (non-validators holding all history) serve the joiners
VARIANTS = {
    "baseline": ({}, {}, 0),
    "fixed": ({}, {}, 0),
    "archive": ({"history_depth": 256}, {}, 2),
}


def _write_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f: json.dump(obj, f)
    os.replace(tmp, path)


def _read_json(path, default=None):
    try:
        with open(path) as f: return json.load(f)
    except Exception:
        return default


# ------------------------------------------------------------------ history
def _keys(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk.hex(), sk.hex()))
    return out


def build_history(path, vals, H, policy, genesis):
    """A genuine finalized chain: every block carries TXS_PER_BLOCK real signed transfers and a real
    >2/3 (here 4/4) ML-DSA precommit certificate; (block, cert) persisted exactly as a live node
    persists them. Returns the sender's last used nonce."""
    stakes = {v[0]: 100 for v in vals}
    nd = Node(path, stakes, reg, policy=policy); nd.genesis(genesis)
    cs = CertStore(path + ".certs")
    names = sorted(stakes)
    frm, pk_hex, sk_hex = vals[0]; pk = bytes.fromhex(pk_hex); sk = bytes.fromhex(sk_hex)
    to = vals[1][0]; nonce = 0
    vsk = [(a, bytes.fromhex(p), bytes.fromhex(s)) for a, p, s in vals]
    for h in range(1, H + 1):
        txs = []
        for _ in range(TXS_PER_BLOCK):
            nonce += 1
            txs.append(sign_tx(reg, Tx(frm, to, 1, nonce, 0, SUITE, pk), sk))
        blk = Block(h, nd.stored_root(), proposer_for(h, names), policy.permitted_reward(h), txs)
        d = block_to_dict(blk); bid = block_id(blk)
        cert = []
        for a, vpk, vs in vsk:
            sig = reg.sign(SUITE, "vote", vs, vote_bytes(h, 0, PRECOMMIT, bid))
            cert.append({"t": "vote", "h": h, "r": 0, "s": PRECOMMIT, "b": bid, "v": a,
                         "pk": vpk.hex(), "sig": sig.hex()})
        nd.apply_block(blk); nd.record_final(h, blk.new_root)
        cs.put(h, bid, d, cert)
    nd.close(); cs.close()
    return nonce


# ------------------------------------------------------------------ node processes
async def _probe_loop(state):
    """Event-loop responsiveness: how late does a 50 ms timer fire? (consensus starvation proxy)"""
    while True:
        t = time.perf_counter(); await asyncio.sleep(0.05)
        lag = time.perf_counter() - t - 0.05
        state["n"] += 1; state["sum"] += lag; state["max"] = max(state["max"], lag)


async def _status_loop(cv, cfg, idx, kind, probe, period=1.0):
    import psutil
    proc = psutil.Process()
    path = os.path.join(cfg["work"], "status", f"{kind}{idx}.json")
    last_h = 0; lats = []; caught = None; t_start = time.time()
    while True:
        try:
            h = cv.node.height()
            for k in range(last_h + 1, h + 1):
                f = cv.finalized.get(k)
                if f: lats.append(f[1])
            last_h = h
            if kind != "v" and caught is None and h > 0 and cv._max_peer_h > 0 and \
                    h >= cv._max_peer_h - 2 and h >= cfg["H"]:
                caught = time.time()
            ct = proc.cpu_times()
            st = {"t": time.time(), "kind": kind, "idx": idx, "h": h, "peers": len(cv.peers),
                  "max_peer_h": cv._max_peer_h, "stats": dict(cv.stats),
                  "lats": lats[-400:], "cpu_s": ct.user + ct.system, "rss": proc.memory_info().rss,
                  "lag_n": probe["n"], "lag_sum": probe["sum"], "lag_max": probe["max"],
                  "caught_up_s": (caught - t_start) if caught else None,
                  "halted": cv.halted}
            probe["max"] = 0.0
            _write_json(path, st)
        except Exception as ex:
            _write_json(path + ".err", {"err": repr(ex)})
        await asyncio.sleep(period)


def _tls_for(cfg, cert_idx, dial_ports):
    certs = cfg["certs"]
    return {"cert": certs[cert_idx][0], "key": certs[cert_idx][1], "network": cfg["net"],
            "all_peer_certs": [c for c, _ in certs],
            "peer_certs": {("127.0.0.1", p): certs[i][0] for i, p in dial_ports}}


def run_node(cfg_path, idx, dur):
    cfg = pickle.load(open(cfg_path, "rb")); idx = int(idx); dur = float(dur)
    is_val = idx < NV
    na = cfg.get("n_arch", 0)
    is_arch = NV <= idx < NV + na
    me, pk_hex, sk_hex = cfg["keys"][idx]
    stakes = {v[0]: 100 for v in cfg["keys"][:NV]}
    d = os.path.join(cfg["work"], f"n{idx}"); os.makedirs(d, exist_ok=True)
    nd = Node(os.path.join(d, "n.db"), stakes, reg, policy=ScheduleGPolicy(cfg["gsupply"]))
    nd.genesis(cfg["genesis"])
    vports = [(i, VAL_PORT0 + i) for i in range(NV)]
    aports = [(NV + i, ARCH_PORT0 + i) for i in range(na)]
    dial = vports if (is_val or is_arch) else vports + aports
    port = VAL_PORT0 + idx if is_val else (ARCH_PORT0 + idx - NV if is_arch else JOIN_PORT0 + (idx - NV - na))
    tls = _tls_for(cfg, idx, dial)
    vkw, jkw, _na = VARIANTS[cfg["variant"]]
    cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex), stakes,
                            "127.0.0.1", port, [("127.0.0.1", p) for _, p in dial], reg, tls=tls,
                            block_interval=cfg["interval"], **(vkw if is_val else jkw))

    async def main():
        probe = {"n": 0, "sum": 0.0, "max": 0.0}
        ts = [asyncio.create_task(_probe_loop(probe)),
              asyncio.create_task(_status_loop(cv, cfg, idx, "v" if is_val else ("a" if is_arch else "j"), probe))]
        try:
            await cv.serve(dur)
        finally:
            for t in ts: t.cancel()
    asyncio.run(main())
    nd.close(); os._exit(0)


class _StubNode:
    """Just enough of Node for a load-only client: a height counter."""
    def __init__(self, path, stakes):
        self.path = path; self.h = 0; self.validators = dict(stakes)
        self.admission = None                              # load-only: no bond/unbond
    def block_error(self, blk): return None                # load-only: never verifies (never votes)
    def height(self): return self.h
    def finalized_height(self): return self.h
    def _meta(self, k, default=None): return default
    def stored_root(self): return b""
    def validator_set_at(self, h): return dict(self.validators)


class SimJoiner(ConsensusValidator):
    """Load-only joiner: real request/receive protocol, no verification, no state."""
    def _apply_sync_items(self, items, ids=None, certs=None):
        if not items or items[0].get("height") != self.node.h + 1:
            return 0
        n = 0
        for it in items:
            if it.get("height") != self.node.h + 1: break
            self.node.h += 1; n += 1
        return n


def run_sims(cfg_path, first, count, dur):
    cfg = pickle.load(open(cfg_path, "rb")); first = int(first); count = int(count); dur = float(dur)
    stakes = {v[0]: 100 for v in cfg["keys"][:NV]}
    na = cfg.get("n_arch", 0)
    vports = [(i, VAL_PORT0 + i) for i in range(NV)] + [(NV + i, ARCH_PORT0 + i) for i in range(na)]
    _vkw, jkw, _na = VARIANTS[cfg["variant"]]
    sims = []
    for k in range(first, first + count):
        idx = NV + na + cfg["n_full"] + k                # key / cert slot
        me, pk_hex, sk_hex = cfg["keys"][idx]
        d = os.path.join(cfg["work"], f"s{k}"); os.makedirs(d, exist_ok=True)
        nd = _StubNode(os.path.join(d, "s"), stakes)
        cv = SimJoiner(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex), stakes, "127.0.0.1",
                       SIM_PORT0 + k, [("127.0.0.1", p) for _, p in vports], reg,
                       tls=_tls_for(cfg, idx, vports), serve_sync=False,
                       block_interval=cfg["interval"], **jkw)
        sims.append((k, cv))

    async def main():
        probe = {"n": 0, "sum": 0.0, "max": 0.0}
        ts = [asyncio.create_task(_probe_loop(probe))]
        ts += [asyncio.create_task(_status_loop(cv, cfg, k, "s", probe, period=2.0)) for k, cv in sims]
        try:
            await asyncio.gather(*(cv.serve(dur) for _k, cv in sims))
        finally:
            for t in ts: t.cancel()
    asyncio.run(main())
    os._exit(0)


def run_injector(cfg, stop_at):
    """10 tx/s of signed transfers from the history sender, continuing its nonce sequence."""
    import socket, ssl
    from . import transport as T
    frm, pk_hex, sk_hex = cfg["keys"][0]; to = cfg["keys"][1][0]
    pk = bytes.fromhex(pk_hex); sk = bytes.fromhex(sk_hex)
    ic = cfg["certs"][-1]
    nonce = cfg["last_nonce"]; sent = 0
    while time.time() < stop_at:
        tx = sign_tx(reg, Tx(frm, to, 1, nonce + 1, 0, SUITE, pk), sk)
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        try:
            cctx = T.client_context(ic[0], ic[1], cfg["certs"][0][0], cfg["net"])
            s = socket.create_connection(("127.0.0.1", VAL_PORT0), timeout=4)
            s = cctx.wrap_socket(s, server_hostname="cairn")
            s.sendall(len(payload).to_bytes(4, "big") + payload); s.close()
            nonce += 1; sent += 1
        except Exception:
            pass
        time.sleep(1.0 / cfg["tx_rate"])
    return sent


# ------------------------------------------------------------------ orchestrator
def _pctl(xs, p):
    if not xs: return None
    xs = sorted(xs); return xs[min(len(xs) - 1, int(len(xs) * p))]


def scenario(label, n_full, n_sim, H=2000, max_s=600.0, variant="baseline", pre_s=45.0,
             interval=1.0, tx_rate=10, sims_per_proc=5, history_cache=None):
    from .transport import generate_self_signed
    n_full = int(n_full); n_sim = int(n_sim); H = int(H); max_s = float(max_s)
    run = TestRun(f"massjoin-{label}", max_work_gb=30.0)
    py = sys.executable
    n_keys = NV + n_full + n_sim
    t_build = time.time()
    # keys + history (cached across scenarios: same validator keys, same history)
    cache = history_cache
    if cache and os.path.exists(os.path.join(cache, "meta.pkl")):
        meta = pickle.load(open(os.path.join(cache, "meta.pkl"), "rb"))
        if meta["H"] != H: meta = None
    else:
        meta = None
    if meta is None:
        os.makedirs(cache, exist_ok=True)
        for f in os.listdir(cache): os.remove(os.path.join(cache, f))
        vals = _keys(NV)
        genesis = [(v[0], 1_000_000 * PEB // NV, 100) for v in vals]
        gsupply = sum(b + s for _, b, s in genesis)
        last_nonce = build_history(os.path.join(cache, "tpl.db"), vals, H, ScheduleGPolicy(gsupply), genesis)
        meta = {"H": H, "vals": vals, "genesis": genesis, "gsupply": gsupply, "last_nonce": last_nonce}
        pickle.dump(meta, open(os.path.join(cache, "meta.pkl"), "wb"))
    build_s = time.time() - t_build
    n_arch = VARIANTS[variant][2]
    keys = meta["vals"] + _keys(n_arch + n_full + n_sim)
    certs = [generate_self_signed(k[0])[:2] for k in keys] + [generate_self_signed("injector")[:2]]
    for i in range(NV + n_arch):                         # validators AND archive nodes hold history
        d = run.path(f"n{i}"); os.makedirs(d)
        shutil.copy2(os.path.join(cache, "tpl.db"), os.path.join(d, "n.db"))
        shutil.copy2(os.path.join(cache, "tpl.db.certs"), os.path.join(d, "n.db.certs"))
    os.makedirs(run.path("status"))
    cfg = {"work": run.work, "keys": keys, "certs": certs, "net": "cairn-massjoin", "H": H,
           "genesis": meta["genesis"], "gsupply": meta["gsupply"], "last_nonce": meta["last_nonce"],
           "interval": interval, "tx_rate": tx_rate, "variant": variant, "n_full": n_full,
           "n_arch": n_arch}
    cfg_path = run.path("cfg.pkl"); pickle.dump(cfg, open(cfg_path, "wb"))
    run.event("config", label=label, n_full=n_full, n_sim=n_sim, H=H, variant=variant,
              interval=interval, tx_rate=tx_rate, history_build_s=round(build_s, 1),
              history_bytes=os.path.getsize(os.path.join(cache, "tpl.db.certs")))
    total = pre_s + max_s + 30
    procs = {}
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    # validators pinned one core each (0-3); joiners/sims share cores 4-13 (14-15 left free)
    for i in range(NV):
        procs[f"v{i}"] = subprocess.Popen(["taskset", "-c", str(i), py, "-m", "proto.massjoin", "node",
                                           cfg_path, str(i), str(total)], env=env,
                                          stdout=open(run.path(f"v{i}.log"), "w"), stderr=subprocess.STDOUT)
    for i in range(n_arch):
        procs[f"a{i}"] = subprocess.Popen(["taskset", "-c", "4-13", py, "-m", "proto.massjoin", "node",
                                           cfg_path, str(NV + i), str(total)], env=env,
                                          stdout=open(run.path(f"a{i}.log"), "w"), stderr=subprocess.STDOUT)
    import threading
    t0 = time.time()
    threading.Thread(target=run_injector, args=(cfg, t0 + total - 5), daemon=True).start()
    # pre-join baseline window
    def sample(phase):
        rows = {}
        for f in os.listdir(run.path("status")):
            if f.endswith(".json"):
                st = _read_json(run.path("status", f))
                if st: rows[f[:-5]] = st
        return rows
    time.sleep(pre_s)
    pre = sample("pre")
    run.event("join_start", t=time.time() - t0)
    tj = time.time()
    for j in range(n_full):
        procs[f"j{j}"] = subprocess.Popen(["taskset", "-c", "4-13", py, "-m", "proto.massjoin", "node",
                                           cfg_path, str(NV + n_arch + j), str(total - pre_s)], env=env,
                                          stdout=open(run.path(f"j{j}.log"), "w"), stderr=subprocess.STDOUT)
    for first in range(0, n_sim, sims_per_proc):
        cnt = min(sims_per_proc, n_sim - first)
        procs[f"s{first}"] = subprocess.Popen(["taskset", "-c", "4-13", py, "-m", "proto.massjoin", "sim",
                                               cfg_path, str(first), str(cnt), str(total - pre_s)], env=env,
                                              stdout=open(run.path(f"s{first}.log"), "w"),
                                              stderr=subprocess.STDOUT)
    samples = []
    done_at = None
    while time.time() - tj < max_s:
        time.sleep(2.0)
        rows = sample("join"); samples.append((time.time() - tj, rows))
        run.metric(el=round(time.time() - tj, 1), nodes={k: {"h": v["h"], "cpu_s": v["cpu_s"], "rss": v["rss"],
                   "caught": v.get("caught_up_s"), "lag_max": v["lag_max"],
                   "bytes_out_sync": v["stats"].get("bytes_out_sync", 0),
                   "bytes_out_cons": v["stats"].get("bytes_out_cons", 0)} for k, v in rows.items()})
        joiners = [v for k, v in rows.items() if k[0] in "js"]
        if len(joiners) >= n_full + n_sim and all(v.get("caught_up_s") for v in joiners):
            done_at = time.time() - tj; break
        try: run.check()
        except Exception: break
    post = sample("post")
    run.event("measure_end", all_caught_up=done_at is not None, t=done_at)
    for p in procs.values():
        try: p.terminate()
        except Exception: pass
    for p in procs.values():
        try: p.wait(timeout=30)
        except Exception: p.kill()
    summary = summarize(pre, post, samples, tj, done_at, n_full, n_sim, H, pre_s)
    summary.update({"label": label, "variant": variant, "n_full": n_full, "n_sim": n_sim, "H": H,
                    "interval": interval, "tx_rate": tx_rate, "work_peak_bytes": dir_bytes(run.work)})
    for f in os.listdir(run.work):
        if f.endswith(".log"): run.preserve(run.path(f))
    for f in os.listdir(run.path("status")):
        run.preserve(run.path("status", f), "status_" + f)
    return run.finish(summary)


def summarize(pre, post, samples, tj, done_at, n_full, n_sim, H, pre_s):
    vkeys = sorted(k for k in post if k.startswith("v"))
    out = {"all_caught_up": done_at is not None, "join_duration_s": done_at,
           "measured_s": samples[-1][0] if samples else 0}
    dur = out["measured_s"] or 1.0
    # validator metrics over the JOIN window vs the PRE window (pre window = [0, pre_s] from start)
    vals = {}
    for k in vkeys:
        a = pre.get(k); b = post.get(k)
        if not a or not b: continue
        lats_pre = a["lats"]; lats_join = [x for x in b["lats"]][-max(1, b["h"] - a["h"]):]
        vals[k] = {"blocks_pre": a["h"] - H, "blocks_join": b["h"] - a["h"],
                   "rate_join": round((b["h"] - a["h"]) / dur, 4),
                   "lat_p50_pre": _pctl(lats_pre, .5), "lat_p50_join": _pctl(lats_join, .5),
                   "lat_p95_join": _pctl(lats_join, .95), "lat_max_join": max(lats_join) if lats_join else None,
                   "cpu_pct_pre": round(100 * a["cpu_s"] / max(1.0, pre_s), 1),
                   "cpu_pct_join": round(100 * (b["cpu_s"] - a["cpu_s"]) / dur, 1),
                   "rss_mb_pre": round(a["rss"] / 1e6), "rss_mb_join_max": round(max(
                       r[k]["rss"] for _t, r in samples if k in r) / 1e6),
                   "lag_max_join_ms": round(1000 * max(r[k]["lag_max"] for _t, r in samples if k in r), 1),
                   "lag_mean_join_ms": round(1000 * (b["lag_sum"] - a["lag_sum"]) / max(1, b["lag_n"] - a["lag_n"]), 2),
                   "round_changes_join": b["stats"].get("round_changes", 0) - a["stats"].get("round_changes", 0),
                   "mb_out_sync_join": round((b["stats"].get("bytes_out_sync", 0) - a["stats"].get("bytes_out_sync", 0)) / 1e6, 1),
                   "mb_out_cons_join": round((b["stats"].get("bytes_out_cons", 0) - a["stats"].get("bytes_out_cons", 0)) / 1e6, 1),
                   "sync_served_join": b["stats"].get("sync_reqs_served", 0) - a["stats"].get("sync_reqs_served", 0),
                   "halted": b.get("halted")}
    out["validators"] = vals
    if vals:
        out["agg"] = {
            "rate_join": round(statistics.mean(v["rate_join"] for v in vals.values()), 4),
            "lat_p50_pre": _pctl([x for k in vkeys if k in pre for x in pre[k]["lats"]], .5),
            "lat_p50_join": statistics.median([v["lat_p50_join"] for v in vals.values() if v["lat_p50_join"]] or [0]),
            "lat_p95_join": max([v["lat_p95_join"] for v in vals.values() if v["lat_p95_join"]] or [0]),
            "cpu_pct_join_mean": round(statistics.mean(v["cpu_pct_join"] for v in vals.values()), 1),
            "lag_max_join_ms": max(v["lag_max_join_ms"] for v in vals.values()),
            "round_changes_join": sum(v["round_changes_join"] for v in vals.values()),
            "mb_out_sync_per_val": round(statistics.mean(v["mb_out_sync_join"] for v in vals.values()), 1),
            "mbps_out_sync_per_val": round(statistics.mean(v["mb_out_sync_join"] for v in vals.values()) / dur, 2),
            "mb_out_cons_per_val": round(statistics.mean(v["mb_out_cons_join"] for v in vals.values()), 1),
            "rss_mb_max": max(v["rss_mb_join_max"] for v in vals.values())}
    arch = {k: v for k, v in post.items() if k[0] == "a"}
    if arch:
        out["archives"] = {k: {"mb_out_sync": round((v["stats"].get("bytes_out_sync", 0) -
                                                     pre.get(k, {"stats": {}})["stats"].get("bytes_out_sync", 0)) / 1e6, 1),
                               "cpu_s": round(v["cpu_s"], 1), "rss_mb": round(v["rss"] / 1e6)}
                           for k, v in arch.items()}
    js = {k: v for k, v in post.items() if k[0] in "js"}
    cu = [v["caught_up_s"] for v in js.values() if v.get("caught_up_s")]
    out["joiners"] = {"n": len(js), "n_caught_up": len(cu),
                      "sync_s_min": min(cu) if cu else None, "sync_s_median": statistics.median(cu) if cu else None,
                      "sync_s_max": max(cu) if cu else None,
                      "dup_rejects_total": sum(v["stats"].get("sync_rejects", 0) for v in js.values()),
                      "synced_blocks_total": sum(v["stats"].get("synced_blocks", 0) for v in js.values()),
                      "min_h": min((v["h"] for v in js.values()), default=None),
                      "busy_total": sum(v["stats"].get("sync_busy", 0) for v in js.values())}
    full = [v for k, v in js.items() if k[0] == "j"]
    if full:
        out["joiners"]["full_rss_mb_max"] = round(max(v["rss"] for v in full) / 1e6)
        out["joiners"]["full_cpu_s_mean"] = round(statistics.mean(v["cpu_s"] for v in full), 1)
    return out


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "node":
        run_node(*sys.argv[2:5])
    elif cmd == "sim":
        run_sims(*sys.argv[2:6])
    elif cmd == "scenario":
        a = sys.argv[2:]
        label, nf, ns = a[0], a[1], a[2]
        H = int(a[3]) if len(a) > 3 else 2000
        mx = float(a[4]) if len(a) > 4 else 600.0
        var = a[5] if len(a) > 5 else "baseline"
        s = scenario(label, nf, ns, H, mx, var, history_cache=os.path.expanduser(f"~/cairn-work/history-H{H}"))
        print(json.dumps(s, indent=1))
