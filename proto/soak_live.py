"""
proto.soak_live — long network soak with LIVE status, mid-run validator joins, a disk guard and
dashboard data (Phase IX soak rerun; replaces the aborted 36c990c run — see audit/V044_*).

Timeline of a run:
  t = 0            N_INIT validators start (genesis validator set), synthetic tx load begins.
  t = JOIN_FRAC*D  N_JOIN new nodes start from genesis as NON-validators (observers), catch up the
                   whole chain over QC-verified sync while the network keeps finalizing.
  caught up        the harness schedules a validator-set transition at height K (= tip + margin)
                   that adds the joiners; every node reads the same control file and adopts the
                   new set at exactly K (Node.set_validator_set + ConsensusValidator adoption).
                   NOTE: this is a TEST mechanism standing in for on-chain staking, which the
                   prototype does not have; it is not a governance design.
  t = D            all nodes stop; the harness checks forks / checkpoint divergence and writes
                   summary.json.

Every node writes status/v<i>.json every 5 s; the harness appends a sample to metrics.jsonl every
60 s and timestamped events to events.jsonl. The DISK GUARD stops the run cleanly before the host
volume runs low (V-044 R4). Data lives in a persistent directory, never /tmp.

  python -m proto.soak_live run <outdir> [hours] [n_init] [n_join] [join_frac] [interval] [rate]
  python -m proto.soak_live node <cfg.pkl> <idx> <duration>          (internal)
Dashboard: python -m proto.soak_dash <outdir> [port]
"""
from __future__ import annotations
import asyncio, json, math, os, pickle, shutil, signal, statistics, subprocess, sys, threading, time
from .crypto_core import SuiteRegistry, address
from .node import Node
from .monetary import ScheduleGPolicy, PEB, run_class
from .bft_net import ConsensusValidator


def utc(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t if t is not None else time.time()))


def _atomic_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f: f.write(json.dumps(obj))
    os.replace(tmp, path)


def _read_json(path, default=None):
    try:
        with open(path) as f: return json.load(f)
    except Exception:
        return default


def _dir_bytes(d):
    tot = 0
    for dp, _dn, fn in os.walk(d):
        for f in fn:
            try: tot += os.path.getsize(os.path.join(dp, f))
            except OSError: pass
    return tot


# ------------------------------------------------------------------ node process
async def _status_loop(cv: ConsensusValidator, cfg, idx, d, period=5.0):
    nd = cv.node
    status_path = os.path.join(cfg["datadir"], "status", f"v{idx}.json")
    ctrl_path = os.path.join(cfg["datadir"], "control.json")
    applied_K = None
    try:
        import psutil; proc = psutil.Process()
    except Exception:
        proc = None
    g_bal = cfg["genesis_bal"][idx]
    while True:
        try:
            ctrl = _read_json(ctrl_path)
            if ctrl and ctrl.get("K") and applied_K != ctrl["K"]:
                K = int(ctrl["K"])
                if nd.height() + 1 <= K:
                    nd.set_validator_set(K, ctrl["set"]); applied_K = K
                else:
                    applied_K = -K                          # arrived too late: record, never retro-apply
            e = cv.engine
            lats = [lat for (_b, lat) in list(cv.finalized.values())[-200:]]
            bal = None
            try: bal = nd.state.balance(cv.me)
            except Exception: pass
            st = {"t": time.time(), "utc": utc(), "idx": idx, "role": cfg["roles"][idx],
                  "me": cv.me[:12], "in_set": cv.me in cv.stakes, "vset_size": len(cv.stakes),
                  "height": nd.height(), "final_h": nd.finalized_height(),
                  "round": e.round if e else None, "step": e.step if e else None,
                  "peers": len(cv.peers), "max_peer_h": cv._max_peer_h, "syncing": cv.syncing,
                  "stats": dict(cv.stats), "fin_txs": cv.fin_txs, "supply": nd.state.supply(),
                  "balance": bal, "earned": (bal - g_bal) if bal is not None else None,
                  "lat_med": statistics.median(lats) if lats else None,
                  "lat_p95": sorted(lats)[int(len(lats) * 0.95)] if len(lats) >= 20 else None,
                  "checkpoints": cv.checkpoints[-6:], "applied_K": applied_K,
                  "cert_max_h": cv.certstore.max_height() if cv.certstore else None,
                  "disk": _dir_bytes(d)}
            if proc:
                try:
                    st["rss"] = proc.memory_info().rss
                    ct = proc.cpu_times(); st["cpu_s"] = ct.user + ct.system
                    st["fds"] = proc.num_fds()
                except Exception: pass
            _atomic_json(status_path, st)
        except Exception as ex:
            try: _atomic_json(status_path + ".err", {"utc": utc(), "err": repr(ex)})
            except Exception: pass
        await asyncio.sleep(period)


def _worker(cfg_path, idx, dur):
    cfg = pickle.load(open(cfg_path, "rb")); reg = SuiteRegistry()
    idx = int(idx); dur = float(dur)
    me, pk_hex, sk_hex = cfg["all"][idx]
    stakes = dict(cfg["genesis_stakes"])
    d = os.path.join(cfg["datadir"], f"v{idx}"); os.makedirs(d, exist_ok=True)
    nd = Node(os.path.join(d, f"v{idx}.db"), stakes, reg, policy=ScheduleGPolicy(cfg["genesis_supply"]))
    nd.genesis(cfg["genesis"])
    ports = cfg["ports"]; certs = cfg["certs"]
    boot = [("127.0.0.1", p) for p in ports]
    tls = {"cert": certs[idx][0], "key": certs[idx][1], "network": cfg["net"],
           "all_peer_certs": [c for c, _ in certs] + cfg["extra_trust"],
           "peer_certs": {("127.0.0.1", ports[j]): certs[j][0] for j in range(len(certs))}}
    cv = ConsensusValidator(nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex), stakes,
                            "127.0.0.1", ports[idx], boot, reg, tls=tls,
                            block_interval=cfg["interval"])
    cv.ckpt_every = cfg["ckpt_every"]

    async def main():
        st = asyncio.create_task(_status_loop(cv, cfg, idx, d))
        try:
            await cv.serve(dur)
        finally:
            st.cancel()
    asyncio.run(main())
    fin = {str(h): b for h, (b, _l) in cv.finalized.items()}
    _atomic_json(os.path.join(cfg["datadir"], f"v{idx}.out.json"), {
        "idx": idx, "height": nd.height(), "final_h": nd.finalized_height(),
        "root": nd.stored_root().hex(), "supply": nd.state.supply(), "finalized": fin,
        "stats": cv.stats, "checkpoints": cv.checkpoints, "fin_txs": cv.fin_txs,
        "in_set": cv.me in cv.stakes})
    nd.close(); os._exit(0)


# ------------------------------------------------------------------ orchestrator
class Soak:
    def __init__(self, out, hours=72.0, n_init=4, n_join=3, join_frac=0.5, interval=1.0, rate=10,
                 min_free_gb=40.0, promote_timeout_h=4.0, margin_s=120.0):
        self.out = os.path.abspath(os.path.expanduser(out))
        self.D = hours * 3600.0; self.n_init = n_init; self.n_join = n_join
        self.join_frac = join_frac; self.interval = interval; self.rate = rate
        self.min_free_gb = min_free_gb; self.promote_timeout = promote_timeout_h * 3600.0
        self.margin_s = margin_s
        self.procs = {}; self.stop_reason = None

    # -- logging
    def log(self, msg):
        line = f"[{utc()}] {msg}"
        print(line, flush=True)

    def event(self, kind, **kw):
        rec = {"t": time.time(), "utc": utc(), "el": round(time.time() - self.t0, 1), "kind": kind, **kw}
        with open(os.path.join(self.out, "events.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
        self.log(f"EVENT {kind} {json.dumps(kw) if kw else ''}")

    def free_gb(self):
        vals = {}
        for name, p in (("data", self.out), ("host_g", "/mnt/g")):
            try: vals[name] = round(shutil.disk_usage(p).free / 1e9, 2)
            except Exception: pass
        return vals

    # -- setup
    def setup(self):
        os.makedirs(os.path.join(self.out, "status"), exist_ok=True)
        if os.listdir(os.path.join(self.out, "status")):
            raise SystemExit(f"{self.out} already holds a run; choose a new directory")
        reg = SuiteRegistry()
        total = self.n_init + self.n_join
        allv = []
        for _ in range(total):
            pk, sk = reg.get(0x0001).keygen(); allv.append((address(0x0001, pk), pk.hex(), sk.hex()))
        bal = 1_000_000 * PEB // total
        genesis = [(a, bal, 100 if i < self.n_init else 0) for i, (a, _p, _s) in enumerate(allv)]
        gsupply = sum(b + s for _, b, s in genesis)
        from .transport import generate_self_signed
        certs = [generate_self_signed(a)[:2] for a, _p, _s in allv]
        inj_cert, inj_key = generate_self_signed("tx-injector")[:2]
        self.ports = [7600 + i for i in range(total)]
        self.cfg = {"all": allv, "genesis": genesis, "genesis_supply": gsupply,
                    "genesis_bal": [bal] * total,
                    "genesis_stakes": {a: 100 for a, _p, _s in allv[:self.n_init]},
                    "promote_set": {a: 100 for a, _p, _s in allv},
                    "roles": ["genesis-validator"] * self.n_init + ["joiner"] * self.n_join,
                    "datadir": self.out, "ports": self.ports, "certs": certs,
                    "extra_trust": [inj_cert], "net": "cairn-bft-devnet",
                    "interval": self.interval, "ckpt_every": 600}
        self.cfg_path = os.path.join(self.out, "cfg.pkl")
        pickle.dump(self.cfg, open(self.cfg_path, "wb"))
        self.inj_tls = {"cert": inj_cert, "key": inj_key, "peer_cert": certs[0][0], "network": "cairn-bft-devnet"}
        self.policy = ScheduleGPolicy(gsupply)

    def launch(self, i, dur):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        logf = open(os.path.join(self.out, f"v{i}.log"), "a")
        p = subprocess.Popen([sys.executable, "-m", "proto.soak_live", "node", self.cfg_path, str(i),
                              str(dur)], cwd=root, stdout=logf, stderr=subprocess.STDOUT)
        self.procs[i] = p
        self.event("node_start", idx=i, role=self.cfg["roles"][i], pid=p.pid, duration_s=round(dur))

    def statuses(self):
        return {i: _read_json(os.path.join(self.out, "status", f"v{i}.json")) for i in self.procs}

    # -- sampling
    def sample(self):
        try:
            import psutil
        except Exception:
            psutil = None
        nodes = {}
        for i, st in self.statuses().items():
            p = self.procs[i]
            alive = p.poll() is None
            rec = {"alive": alive}
            if st:
                for k in ("height", "peers", "in_set", "vset_size", "rss", "cpu_s", "fds", "disk",
                          "earned", "lat_med", "lat_p95", "fin_txs", "syncing", "round"):
                    rec[k] = st.get(k)
                s = st.get("stats", {})
                for k in ("round_changes", "synced_blocks", "sync_reqs_served", "sync_rejects",
                          "bcast_drops", "apply_fail", "cert_incomplete", "writer_fail", "dial_fail",
                          "bad_sig", "lag_serves", "sync_throttled", "vset_changes"):
                    rec[k] = s.get(k, 0)
                rec["status_age"] = round(time.time() - st.get("t", 0), 1)
            nodes[str(i)] = rec
        sts = [s for s in self.statuses().values() if s]
        tip = max((s["height"] for s in sts), default=0)
        supply = max((s["supply"] for s in sts if s.get("height") == tip), default=None)
        rec = {"t": time.time(), "utc": utc(), "el": round(time.time() - self.t0, 1), "tip": tip,
               "supply": supply, "expected_supply": self.cfg["genesis_supply"] + self.policy.cumulative(tip),
               "free_gb": self.free_gb(), "data_bytes": _dir_bytes(self.out), "nodes": nodes}
        with open(os.path.join(self.out, "metrics.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
        return rec

    # -- run
    def run(self):
        self.setup()
        self.t0 = time.time()
        total = self.n_init + self.n_join
        run_info = {"start_utc": utc(self.t0), "start_t": self.t0, "planned_end_utc": utc(self.t0 + self.D),
                    "duration_s": self.D, "n_init": self.n_init, "n_join": self.n_join,
                    "join_at_s": self.join_frac * self.D, "interval_s": self.interval, "tx_rate": self.rate,
                    "tls": True, "min_free_gb": self.min_free_gb, "commit": os.environ.get("CAIRN_COMMIT", "?"),
                    "monetary_class": run_class(self.cfg["genesis_supply"], self.policy),
                    "genesis_supply": self.cfg["genesis_supply"], "genesis_bal": self.cfg["genesis_bal"][0],
                    "roles": self.cfg["roles"], "addresses": [a[:12] for a, _p, _s in self.cfg["all"]],
                    "harness_pid": os.getpid(), "status": "running"}
        _atomic_json(os.path.join(self.out, "run.json"), run_info)
        self.event("soak_start", **{k: run_info[k] for k in ("duration_s", "n_init", "n_join", "join_at_s",
                                                             "interval_s", "tx_rate", "commit")})
        for i in range(self.n_init):
            self.launch(i, self.D)
        vals4 = [(a, p, s, 100) for a, p, s in self.cfg["all"]]
        from .run_bft_net import _inject_txs
        threading.Thread(target=_inject_txs, args=(vals4, self.ports, self.D - 5, self.rate, self.inj_tls),
                         daemon=True).start()
        joined_t = None; promote_K = None; promote_active = False; promote_abandoned = False
        last_sample = 0.0; last_tip = (0, time.time()); stall_flagged = False
        stop = {"sig": None}
        def _on_sig(signum, _f): stop["sig"] = signum
        signal.signal(signal.SIGTERM, _on_sig); signal.signal(signal.SIGINT, _on_sig)

        while True:
            now = time.time(); el = now - self.t0
            if el >= self.D + 30 or stop["sig"]:
                break
            # mid-run joiners
            if self.n_join and joined_t is None and el >= self.join_frac * self.D:
                joined_t = now
                self.event("join_phase_start", joiners=list(range(self.n_init, total)))
                for i in range(self.n_init, total):
                    self.launch(i, max(30.0, self.D - el))
            sts = self.statuses()
            vst = [s for i, s in sts.items() if s and i < self.n_init]
            tip = max((s["height"] for s in vst), default=0)
            # promotion: once every joiner is within 10 blocks of the tip
            if joined_t and promote_K is None and not promote_abandoned:
                js = [sts.get(i) for i in range(self.n_init, total)]
                if all(j and j["height"] >= tip - 10 for j in js) and tip > 0:
                    margin = int(math.ceil(self.margin_s / max(self.interval, 0.05)))
                    promote_K = tip + margin
                    _atomic_json(os.path.join(self.out, "control.json"),
                                 {"K": promote_K, "set": self.cfg["promote_set"], "written_utc": utc()})
                    self.event("joiners_caught_up", catchup_s=round(now - joined_t, 1), tip=tip)
                    self.event("promotion_scheduled", K=promote_K, new_set_size=total)
                elif now - joined_t > self.promote_timeout:
                    promote_abandoned = True
                    self.event("JOINERS_DID_NOT_CATCH_UP", after_s=round(now - joined_t),
                               heights={i: (j or {}).get("height") for i, j in zip(range(self.n_init, total), js)},
                               tip=tip)
            if promote_K and not promote_active:
                if all(s and s.get("vset_size") == total for s in sts.values()):
                    promote_active = True
                    self.event("promotion_active", K=promote_K, tip=tip)
            # stall detector (event only; the run continues)
            if tip > last_tip[0]:
                if stall_flagged:
                    self.event("progress_resumed", tip=tip, stalled_s=round(now - last_tip[1]))
                    stall_flagged = False
                last_tip = (tip, now)
            elif tip > 0 and now - last_tip[1] > 60 and not stall_flagged:
                stall_flagged = True; self.event("STALL", tip=tip, since_s=round(now - last_tip[1]))
            # unexpected exits
            for i, p in self.procs.items():
                if p.poll() is not None and not getattr(p, "_reported", False) and el < self.D - 5:
                    p._reported = True; self.event("NODE_EXIT", idx=i, code=p.returncode)
            # sampling + disk guard
            if now - last_sample >= 60.0:
                last_sample = now
                rec = self.sample()
                fg = rec["free_gb"]
                low = min(fg.values()) if fg else 1e9
                if low < self.min_free_gb:
                    self.event("DISK_GUARD_STOP", free_gb=fg, threshold_gb=self.min_free_gb)
                    self.stop_reason = "disk_guard"; break
            time.sleep(1.0)

        if stop["sig"]:
            self.stop_reason = self.stop_reason or f"signal_{stop['sig']}"
            self.event("STOP_REQUESTED", signal=stop["sig"])
        early = self.stop_reason is not None
        if early:
            for p in self.procs.values():
                if p.poll() is None: p.terminate()
        for p in self.procs.values():
            try: p.wait(timeout=60)
            except Exception: p.kill()
        self.sample()
        return self.finish(early)

    def finish(self, early):
        outs = {i: _read_json(os.path.join(self.out, f"v{i}.out.json")) for i in self.procs}
        sts = self.statuses()
        by_h = {}
        for r in outs.values():
            if r:
                for h, b in r["finalized"].items(): by_h.setdefault(h, set()).add(b)
        forks = sorted(int(h) for h, b in by_h.items() if len(b) > 1)
        ck = {}; ck_div = 0
        for src in list(outs.values()) + list(sts.values()):
            if not src: continue
            for c in src.get("checkpoints", []):
                h, root = c[0], c[1]
                if h in ck and ck[h] != root: ck_div += 1
                ck.setdefault(h, root)
        heights = {i: (outs[i] or sts.get(i) or {}).get("height") for i in self.procs}
        summ = {"end_utc": utc(), "stopped_early": early, "stop_reason": self.stop_reason,
                "elapsed_s": round(time.time() - self.t0), "heights": heights,
                "fork_heights": forks[:50], "n_fork_heights": len(forks),
                "checkpoints_compared": len(ck), "checkpoint_divergences": ck_div,
                "missing_outputs": [i for i, r in outs.items() if not r],
                "acceptance_no_forks": len(forks) == 0 and ck_div == 0}
        _atomic_json(os.path.join(self.out, "summary.json"), summ)
        ri = _read_json(os.path.join(self.out, "run.json"), {})
        ri["status"] = "stopped_early" if early else "completed"; ri["end_utc"] = summ["end_utc"]
        _atomic_json(os.path.join(self.out, "run.json"), ri)
        self.event("soak_end", **{k: summ[k] for k in ("stopped_early", "stop_reason", "n_fork_heights",
                                                       "checkpoint_divergences", "acceptance_no_forks")})
        return summ["acceptance_no_forks"] and not early


if __name__ == "__main__":
    if sys.argv[1] == "node":
        _worker(*sys.argv[2:5])
    elif sys.argv[1] == "run":
        a = sys.argv[2:]
        out = a[0]
        f = lambda k, d, cast=float: cast(a[k]) if len(a) > k else d
        s = Soak(out, hours=f(1, 72.0), n_init=f(2, 4, int), n_join=f(3, 3, int), join_frac=f(4, 0.5),
                 interval=f(5, 1.0), rate=f(6, 10, int))
        sys.exit(0 if s.run() else 1)
    else:
        print(__doc__); sys.exit(2)
