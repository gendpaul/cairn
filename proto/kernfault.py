"""
proto.kernfault — KERNEL-level fault injection for the live validator network (Phase IX Part I §3/§4).

Runs N validators over real TCP (optionally mutual TLS 1.3), each on its own loopback address
127.0.0.(10+i), inside an ISOLATED, ROOTLESS Linux network namespace (`unshare -rn`). Faults are
applied by the Linux kernel, not by the application:

  * nftables DROP rules (packets silently discarded, no RST)   -> host loss, half-open TCP,
                                                                  partitions, flapping links
  * tc qdisc netem (per validator via prio + u32, or global)   -> latency, jitter, loss,
                                                                  reordering, duplication, slow links
  * POSIX signals on the validator process                     -> SIGTERM (graceful exit, kernel
                                                                  sends FIN), SIGKILL (abrupt exit),
                                                                  SIGSTOP/SIGCONT (unresponsive peer:
                                                                  the kernel still ACKs, app is frozen)

Contrast with proto.faultnet (APPLICATION-level simulation in the gossip layer; see
audit/FAULT_INJECTION_LEVELS.md). This harness exercises the real TCP/TLS stack: retransmission,
RTO backoff, kernel socket buffers filling, half-open connections, SYN timeouts.

Safety: refuses to run unless the only network interface visible is `lo` (i.e. a fresh namespace).
In a rootless namespace it cannot touch the host's firewall or interfaces in any case, and port
collisions with processes outside the namespace (e.g. a running soak) are impossible.

  unshare -rn python -m proto.kernfault <scenario>[,<scenario>...] [N] [tls|plain] [results.jsonl]
  scenarios: baseline sigterm sigkill blackhole sigstop slow flap partition_minority
             partition_split split_flap double_kill wan silent equivocate
"""
from __future__ import annotations
import json, os, pickle, signal, subprocess, sys, tempfile, time

PORT = 7000
TABLE = "cairnfault"


def ip(i: int) -> str:
    return f"127.0.0.{10 + i}"


def _sh(cmd: str):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def assert_isolated_netns():
    names = [l.split(":")[1].strip().split("@")[0]
             for l in _sh("ip -o link show").stdout.strip().splitlines() if l]
    if names != ["lo"]:
        raise SystemExit(f"REFUSING: not in an isolated network namespace (interfaces={names}). "
                         f"Run under `unshare -rn`.")
    _sh("ip link set lo up")


class KernelFaults:
    """Kernel fault primitives for the current (isolated) network namespace."""

    def __init__(self):
        r = _sh(f"nft add table inet {TABLE} && nft add chain inet {TABLE} out "
                f"'{{ type filter hook output priority 0; }}'")
        if r.returncode:
            raise RuntimeError(f"nft setup failed: {r.stderr}")

    def _nft(self, rule: str):
        r = _sh(f"nft add rule inet {TABLE} out {rule}")
        if r.returncode:
            raise RuntimeError(f"nft rule failed ({rule}): {r.stderr}")

    def blackhole(self, i: int):
        """Host loss: every packet to/from validator i silently dropped (no RST, no FIN)."""
        self._nft(f"ip saddr {ip(i)} drop"); self._nft(f"ip daddr {ip(i)} drop")

    def partition(self, A, B):
        """Drop all packets between groups A and B (both directions)."""
        for a in A:
            for b in B:
                self._nft(f"ip saddr {ip(a)} ip daddr {ip(b)} drop")
                self._nft(f"ip saddr {ip(b)} ip daddr {ip(a)} drop")

    def oneway(self, A, B):
        """Drop packets FROM group A TO group B only (B -> A still delivered)."""
        for a in A:
            for b in B:
                self._nft(f"ip saddr {ip(a)} ip daddr {ip(b)} drop")

    def partition_reset(self, A, B):
        """Like partition(), but TCP between the groups is REJECTED with RST, so established
        connections abort and any queued/in-flight messages are lost (a plain drop only delays them:
        TCP retransmits after heal). Non-TCP packets are dropped."""
        for a in A:
            for b in B:
                for s, t in ((a, b), (b, a)):
                    self._nft(f"ip saddr {ip(s)} ip daddr {ip(t)} meta l4proto tcp reject with tcp reset")
                    self._nft(f"ip saddr {ip(s)} ip daddr {ip(t)} drop")

    def heal(self):
        _sh(f"nft flush chain inet {TABLE} out")

    def netem_node(self, i: int, spec: str):
        """Impair only validator i's traffic (both directions) with netem `spec`."""
        self.clear_netem()
        cmds = ["tc qdisc add dev lo root handle 1: prio bands 3 priomap 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1",
                f"tc qdisc add dev lo parent 1:3 handle 30: netem {spec}",
                f"tc filter add dev lo parent 1:0 protocol ip prio 1 u32 match ip src {ip(i)}/32 flowid 1:3",
                f"tc filter add dev lo parent 1:0 protocol ip prio 2 u32 match ip dst {ip(i)}/32 flowid 1:3"]
        for c in cmds:
            r = _sh(c)
            if r.returncode:
                raise RuntimeError(f"tc failed ({c}): {r.stderr}")

    def netem_all(self, spec: str):
        self.clear_netem()
        r = _sh(f"tc qdisc add dev lo root netem {spec}")
        if r.returncode:
            raise RuntimeError(f"tc failed: {r.stderr}")

    def clear_netem(self):
        _sh("tc qdisc del dev lo root")


# --------------------------------------------------------------------------- attacker (harness side)
ATTACKER_IP = "127.0.0.99"


class Attacker:
    """Unauthenticated plain-TCP client used for resource-exhaustion tests. Runs in a thread."""

    def __init__(self, kind: str, target: int, n: int, vals):
        import threading
        self.kind, self.target, self.n, self.vals = kind, target, n, vals
        self.stop = threading.Event(); self.sent = 0; self.err = None
        self.th = threading.Thread(target=self._run, daemon=True); self.th.start()

    @staticmethod
    def _frame(obj) -> bytes:
        d = json.dumps(obj).encode(); return len(d).to_bytes(4, "big") + d

    def _sock(self):
        import socket
        s = socket.socket(); s.bind((ATTACKER_IP, 0)); s.settimeout(5)
        s.connect((ip(self.target), PORT)); return s

    def _read_frame(self, s):
        def rx(k):
            b = b""
            while len(b) < k:
                c = s.recv(k - len(b))
                if not c: raise ConnectionError("closed")
                b += c
            return b
        n = int.from_bytes(rx(4), "big"); return json.loads(rx(n))

    def _run(self):
        try:
            s = self._sock()
            if self.kind == "sync_amp":
                # n requests of ~50 bytes each; never read the ~7.7 MB replies. Re-send one request
                # every 4 s so the victim's idle timeout never fires on this connection.
                for _ in range(self.n):
                    s.sendall(self._frame({"t": "get_blocks", "frm": 1, "to": 200})); self.sent += 1
                while not self.stop.wait(4.0):
                    s.sendall(self._frame({"t": "get_blocks", "frm": 1, "to": 200})); self.sent += 1
            elif self.kind == "status_inflate":
                while not self.stop.wait(0.5):
                    s.sendall(self._frame({"t": "status", "h": 10 ** 9})); self.sent += 1
            elif self.kind == "cert_flood":
                from .bft import PRECOMMIT
                me, pk_hex = self.vals[0][0], self.vals[0][1]
                while not self.stop.is_set():
                    m = self._read_frame(s)                  # wait for a live proposal (current height)
                    if m.get("t") != "prop": continue
                    blk, bid = m["blk"], m["bid"]
                    vote = {"t": "vote", "h": blk["height"], "r": 0, "s": PRECOMMIT, "b": bid,
                            "v": me, "pk": pk_hex, "sig": "00" * 2420}
                    s.sendall(self._frame({"t": "blocks", "items": [{"blk": blk, "cert": [vote] * self.n}]}))
                    self.sent += 1
            s.close()
        except Exception as e:
            self.err = f"{type(e).__name__}: {e}"


def _rss_mb(pid: int) -> float:
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"): return int(line.split()[1]) / 1024
    except Exception:
        pass
    return 0.0


# --------------------------------------------------------------------------- worker process
def _kworker(cfg_path, idx, dur, out):
    lim = int(os.environ.get("KF_MEMLIMIT_MB", "0"))
    if lim:   # hard address-space cap: a memory-exhaustion test must never endanger the host (or soak)
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (lim << 20, lim << 20))
    from .crypto_core import SuiteRegistry
    from .node import Node
    from .monetary import ScheduleGPolicy
    from .bft_net import ConsensusValidator
    import asyncio
    cfg = pickle.load(open(cfg_path, "rb")); reg = SuiteRegistry()
    idx = int(idx); N = len(cfg["vals"])
    me, pk_hex, sk_hex, _stake = cfg["vals"][idx]
    stakes = {v[0]: v[3] for v in cfg["vals"]}
    d = os.path.join(cfg["datadir"], f"v{idx}"); os.makedirs(d, exist_ok=True)
    nd = Node(os.path.join(d, f"v{idx}.db"), stakes, reg, policy=ScheduleGPolicy(cfg["genesis_supply"]))
    nd.genesis(cfg["genesis"])
    boot = [(ip(j), PORT) for j in range(N)]
    tls = None
    if cfg.get("tls"):
        certs = cfg["certs"]
        tls = {"cert": certs[idx][0], "key": certs[idx][1], "network": "cairn-kernfault",
               "all_peer_certs": [c for c, _ in certs],
               "peer_certs": {(ip(j), PORT): certs[j][0] for j in range(N)}}
    adv = cfg.get("adversary", {}).get(idx)
    args = (nd, me, bytes.fromhex(pk_hex), bytes.fromhex(sk_hex), stakes, ip(idx), PORT, boot, reg)
    if adv:
        from .adversary import AdversaryValidator
        cv = AdversaryValidator(*args, tls=tls, bind_src=True, mode=adv, test_transport=True)   # X-6: a test harness
    else:
        cv = ConsensusValidator(*args, tls=tls, bind_src=True, test_transport=True)   # X-6: a test harness
    stopfile = os.environ.get("KF_STOPFILE")

    async def _main():
        task = asyncio.create_task(cv.serve(float(dur)))
        while stopfile and not task.done():
            if os.path.exists(stopfile):              # orderly early stop (gap-recovery runs)
                cv.running = False; task.cancel(); break
            await asyncio.sleep(0.5)
        try: await task
        except asyncio.CancelledError: pass
    asyncio.run(_main())
    try:
        import resource
        rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    except Exception:
        rss = 0
    fin = {str(h): b for h, (b, _lat) in cv.finalized.items()}
    open(out, "w").write(json.dumps({
        "idx": idx, "adversary": adv, "height": nd.height(), "finalized_height": nd.finalized_height(),
        "root": nd.stored_root().hex(), "supply": nd.state.supply(), "finalized": fin,
        "stats": cv.stats, "slashable": len(cv.slashable), "max_rss": rss}))
    nd.close(); os._exit(0)


# --------------------------------------------------------------------------- scenarios
# Timeline (seconds after launch): validators warm up ~2-4 s; fault window [F0, F1); run ends at DUR.
F0, F1, DUR = 15.0, 35.0, 60.0


def schedule(name: str, N: int):
    """Return (actions, victims, adversary_map, global_netem). action = (t, op, *args)."""
    v = N - 1
    if name == "baseline":
        return [], set(), {}, None
    if name == "sigterm":
        return [(F0, "signal", v, "TERM"), (F1, "restart", v)], {v}, {}, None
    if name == "sigkill":
        return [(F0, "signal", v, "KILL"), (F1, "restart", v)], {v}, {}, None
    if name == "blackhole":
        return [(F0, "blackhole", v), (F1, "heal")], {v}, {}, None
    if name == "sigstop":
        return [(F0, "signal", v, "STOP"), (F1, "signal", v, "CONT")], {v}, {}, None
    if name == "slow":
        return [(F0, "netem_node", v, "delay 800ms 200ms"), (F1, "clear_netem")], {v}, {}, None
    if name == "flap":
        acts, t, on = [], F0, True
        while t < F1:
            acts.append((t, "blackhole", v) if on else (t, "heal")); t += 3.0; on = not on
        acts.append((F1, "heal"))
        return acts, {v}, {}, None
    if name == "partition_minority":          # majority side keeps >2/3 and must stay live
        k = max(1, (N - 1) // 3)
        A, B = list(range(N - k)), list(range(N - k, N))
        return [(F0, "partition", A, B), (F1, "heal")], set(B), {}, None
    if name == "partition_split":             # neither side has >2/3: must HALT safely, then resume
        A, B = list(range(N // 2 + (N % 2))), list(range(N // 2 + (N % 2), N))
        return [(F0, "partition", A, B), (F1, "heal")], set(B), {}, None
    if name == "split_flap":
        # V-038 stress reproducer (probabilistic, several trials per run): 7 cycles of a 0.6 s
        # no-quorum split that RESETS the cross-group TCP connections (in-flight votes are lost, as
        # when an idle timeout closes a connection during a long partition), then 2.4 s healed. A cut
        # that lands inside a commit leaves one half a height behind; without V-038 that halts the
        # cluster permanently, so the post-F1 rate and final heights show whether every cycle recovered.
        A, B = list(range(N // 2 + (N % 2))), list(range(N // 2 + (N % 2), N))
        ev = []
        for k in range(7):
            t = F0 + 3.0 * k
            ev += [(t, "partition_reset", A, B), (t + 0.6, "heal")]
        return ev + [(F1, "heal")], set(B), {}, None
    if name == "double_kill":                 # f simultaneous crashes (f = floor((N-1)/3))
        f = (N - 1) // 3
        vs = list(range(N - f, N))
        acts = [(F0, "signal", x, "KILL") for x in vs] + [(F1, "restart", x) for x in vs]
        return acts, set(vs), {}, None
    if name == "poweroff_restart":
        # v1's host loses power: process dies (connections close) AND its address goes silent
        # (SYNs are never answered, no RST), as for a real powered-off machine. Then v(N-1) is
        # restarted and must re-establish its connections while v1 is unreachable. Exercises
        # connect timeouts and whether one unreachable peer blocks reconnection to the others.
        return [(F0, "signal", 1, "KILL"), (F0 + 0.5, "blackhole", 1),
                (F0 + 3.0, "signal", v, "TERM"), (F0 + 5.0, "restart", v),
                (F1, "heal"), (F1 + 0.5, "restart", 1)], {1, v}, {}, None
    if name == "wan":                         # whole network: WAN-like delay, jitter, loss, reorder
        return [], set(), {}, "delay 40ms 20ms loss 1% reorder 5% 50%"
    # ---- resource-exhaustion attacks from an UNAUTHENTICATED socket (plain-TCP mode) at 127.0.0.99.
    #      Under TLS only pinned validators can connect, so these become insider (Byzantine) attacks.
    if name == "dos_sync_amp":      # tiny get_blocks requests, attacker never reads the replies
        return [(F0, "attack", "sync_amp", 0, 40), (F1, "attack_stop")], {0}, {}, None
    if name == "dos_sync_amp_big":
        return [(F0, "attack", "sync_amp", 0, 150), (F1, "attack_stop")], {0}, {}, None
    if name == "dos_cert_flood":    # 'blocks' frames whose certificate repeats one forged vote ~1000x
        return [(F0, "attack", "cert_flood", 0, 1000), (F1, "attack_stop")], {0}, {}, None
    if name == "dos_status_inflate":  # unauthenticated claim of a huge height
        return [(F0, "attack", "status_inflate", 0, 0), (F1, "attack_stop")], {0}, {}, None
    if name == "silent":
        return [], {v}, {v: "silent"}, None
    if name == "equivocate":
        return [], {v}, {v: "equivocate"}, None
    raise SystemExit(f"unknown scenario {name}")


def _diag_rows(datadir, i):
    p = os.path.join(datadir, f"v{i}", f"v{i}.db.diag")
    rows = []
    if os.path.exists(p):
        for line in open(p):
            try: rows.append(json.loads(line))
            except Exception: pass
    return rows


def _h_at(rows, t):
    h = None
    for r in rows:
        if r["t"] <= t: h = r["h"]
        else: break
    return h


def run_scenario(name: str, N: int, tls: bool, results_path: str | None = None):
    from .crypto_core import SuiteRegistry, address
    from .monetary import PEB
    reg = SuiteRegistry()
    actions, victims, adversary, gnetem = schedule(name, N)
    vals = []
    for _ in range(N):
        pk, sk = reg.get(0x0001).keygen()
        vals.append((address(0x0001, pk), pk.hex(), sk.hex(), 100))
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    d = tempfile.mkdtemp(prefix=f"kf_{name}_")
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": sum(b + s for _, b, s in genesis),
            "datadir": d, "adversary": adversary, "tls": tls}
    if tls:
        from .transport import generate_self_signed
        cfgd["certs"] = [tuple(generate_self_signed(v[0])[:2]) for v in vals]
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = dict(os.environ, CAIRN_DIAG="1")
    kf = KernelFaults(); kf.heal(); kf.clear_netem()
    if gnetem: kf.netem_all(gnetem)

    def launch(i, dur):
        o = os.path.join(d, f"v{i}.out")
        return subprocess.Popen([sys.executable, "-m", "proto.kernfault", "kworker", cfg, str(i),
                                 f"{dur:.1f}", o], cwd=root, env=env)

    t0 = time.monotonic()
    procs = {i: launch(i, DUR) for i in range(N)}
    applied = []; attackers = []; rss = {i: [] for i in victims}   # (all of 127/8 is local on lo)

    def sample_until(deadline):
        while True:
            now_ = time.monotonic()
            for i in rss:
                rss[i].append((round(now_ - t0, 1), round(_rss_mb(procs[i].pid), 1)))
            if now_ >= deadline: return
            time.sleep(min(0.5, max(0.0, deadline - now_)))

    for act in sorted(actions, key=lambda a: a[0]):
        t, op, *args = act
        sample_until(t0 + t)
        now = time.monotonic()
        if op == "attack":
            attackers.append(Attacker(args[0], args[1], args[2], vals))
        elif op == "attack_stop":
            for a in attackers: a.stop.set()
        elif op == "signal":
            i, sig = args; procs[i].send_signal(getattr(signal, "SIG" + sig))
        elif op == "restart":
            i = args[0]
            try: procs[i].wait(timeout=5)
            except Exception: pass
            procs[i] = launch(i, max(5.0, DUR - (now - t0)))
        elif op == "blackhole": kf.blackhole(args[0])
        elif op == "partition": kf.partition(args[0], args[1])
        elif op == "oneway": kf.oneway(args[0], args[1])
        elif op == "partition_reset": kf.partition_reset(args[0], args[1])
        elif op == "heal": kf.heal()
        elif op == "netem_node": kf.netem_node(args[0], args[1])
        elif op == "clear_netem": kf.clear_netem()
        applied.append((round(now - t0, 2), op, *[a if not isinstance(a, list) else list(a) for a in args]))
    if rss:
        sample_until(t0 + DUR - 1)
    for p in procs.values():
        try: p.wait(timeout=DUR + 40)
        except subprocess.TimeoutExpired:
            p.send_signal(signal.SIGCONT); p.kill()
    kf.heal(); kf.clear_netem()

    # ---------------- analysis
    res = {}
    for i in range(N):
        try: res[i] = json.load(open(os.path.join(d, f"v{i}.out")))
        except Exception: pass
    rows = {i: _diag_rows(d, i) for i in range(N)}
    healthy = [i for i in range(N) if i not in victims]
    # Not every scenario has a victim-free majority (partition_split): use the larger side's view.
    def maxh(nodes, t):
        hs = [_h_at(rows[i], t0 + t) for i in nodes]
        hs = [h for h in hs if h is not None]
        return max(hs) if hs else 0
    pre = maxh(healthy, F0) - maxh(healthy, 5.0)
    during = maxh(healthy, F1) - maxh(healthy, F0)
    after = maxh(healthy, DUR - 1) - maxh(healthy, F1)
    rate = lambda b, s: round(b / s, 2)
    # victim recovery: first time after F1 the victim is within 2 blocks of the healthy max
    rec = {}
    for v in victims:
        t_rec = None
        for r in rows[v]:
            t = r["t"] - t0
            if t >= F1 and r["h"] >= maxh(healthy, t) - 2:
                t_rec = round(t - F1, 2); break
        rec[v] = t_rec
    # safety: every height finalized by >1 node must carry the same block id
    by_h = {}
    for r in res.values():
        if r.get("adversary"): continue
        for h, b in r["finalized"].items(): by_h.setdefault(h, set()).add(b)
    forks = sum(1 for b in by_h.values() if len(b) > 1)
    # same final height -> same state root (no unexplained divergence)
    roots = {}
    for r in res.values():
        if not r.get("adversary"): roots.setdefault(r["height"], set()).add(r["root"])
    divergent = sum(1 for s in roots.values() if len(s) > 1)
    maxq = max((x.get("qdepth", 0) for i in rows for x in rows[i]), default=0)
    drops = sum(r["stats"].get("bcast_drops", 0) for r in res.values())
    out = {
        "tag": os.environ.get("KF_TAG", ""),
        "scenario": name, "N": N, "tls": tls, "victims": sorted(victims), "applied": applied,
        "blocks_pre(5-15s)": pre, "blocks_during(15-35s)": during, "blocks_after(35-59s)": after,
        "rate_pre": rate(pre, F0 - 5), "rate_during": rate(during, F1 - F0), "rate_after": rate(after, DUR - 1 - F1),
        "victim_recovery_s_after_heal": rec, "forks": forks, "divergent_roots": divergent,
        "final_heights": {i: res[i]["height"] for i in res},
        "synced_blocks": {i: res[i]["stats"].get("synced_blocks", 0) for i in res},
        "max_outbound_queue": maxq, "bcast_drops_total": drops,
        "max_rss_mb": max((r.get("max_rss", 0) for r in res.values()), default=0) // (1024 * 1024),
        "missing_outputs": [i for i in range(N) if i not in res], "datadir": d,
    }
    if attackers:
        out["attack"] = [{"kind": a.kind, "frames_sent": a.sent, "err": a.err} for a in attackers]
        out["victim_rss_mb_max"] = {i: max((x[1] for x in s), default=0) for i, s in rss.items()}
        out["victim_rss_mb_timeline"] = {i: s[::4] for i, s in rss.items()}
        out["victim_exit_codes"] = {i: procs[i].returncode for i in rss}
    print(json.dumps(out), flush=True)
    if results_path:
        with open(results_path, "a") as f: f.write(json.dumps(out) + "\n")
    return out


# --------------------------------------------------------------------------- live gap recovery (§3)
def _certs(datadir, i):
    import sqlite3
    p = os.path.join(datadir, f"v{i}", f"v{i}.db.certs")
    if not os.path.exists(p): return {}
    from .certstore import Interned, wire_json
    db = sqlite3.connect(p); lk = Interned(db)          # rows as their JSON (compact rows decoded)
    out = {h: (bid, wire_json(blk, lk), wire_json(cert, lk))
           for h, bid, blk, cert in db.execute("SELECT height,bid,blk,cert FROM certs")}
    db.close(); return out


def run_gap(N: int, M: int, tls: bool, results_path: str | None = None, kill_sig: str = "KILL"):
    """Validator v(N-1) crashes, the others finalize >= M further blocks, then v(N-1) restarts and must
    catch up LIVE (QC-verified sync while the chain keeps advancing). Verifies: no forks, identical
    state roots, served certificates independently valid, no equivocation evidence, bounded memory."""
    from .crypto_core import SuiteRegistry, address
    from .monetary import PEB
    from .finality import verify_finality_cert
    reg = SuiteRegistry()
    vals = []
    for _ in range(N):
        pk, sk = reg.get(0x0001).keygen()
        vals.append((address(0x0001, pk), pk.hex(), sk.hex(), 100))
    genesis = [(v[0], 1_000_000 * PEB // N, v[3]) for v in vals]
    d = tempfile.mkdtemp(prefix=f"kfgap_{N}_{M}_")
    cfgd = {"vals": vals, "genesis": genesis, "genesis_supply": sum(b + s for _, b, s in genesis),
            "datadir": d, "adversary": {}, "tls": tls}
    if tls:
        from .transport import generate_self_signed
        cfgd["certs"] = [tuple(generate_self_signed(v[0])[:2]) for v in vals]
    cfg = os.path.join(d, "cfg.pkl"); pickle.dump(cfgd, open(cfg, "wb"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    stop = os.path.join(d, "STOP")
    env = dict(os.environ, CAIRN_DIAG="1", KF_STOPFILE=stop)
    v = N - 1; healthy = list(range(N - 1))

    def launch(i):
        return subprocess.Popen([sys.executable, "-m", "proto.kernfault", "kworker", cfg, str(i),
                                 "14400", os.path.join(d, f"v{i}.out")], cwd=root, env=env)

    def maxh(nodes):
        hs = [r[-1]["h"] for r in (_diag_rows(d, i) for i in nodes) if r]
        return max(hs) if hs else 0

    t0 = time.monotonic(); procs = {i: launch(i) for i in range(N)}
    time.sleep(15.0)
    procs[v].send_signal(getattr(signal, "SIG" + kill_sig)); procs[v].wait(timeout=30)
    t_kill = time.monotonic(); h_kill = maxh(healthy)
    deadline = t_kill + 4 * 3600
    while maxh(healthy) < h_kill + M and time.monotonic() < deadline:
        time.sleep(2.0)
    t_restart = time.monotonic(); h_restart = maxh(healthy)
    procs[v] = launch(v)
    t_caught = None; h_caught = None; samples = []
    while time.monotonic() < t_restart + 3600:
        time.sleep(1.0)
        rv = _diag_rows(d, v); hv = rv[-1]["h"] if rv and rv[-1]["t"] > t_restart else 0
        hm = maxh(healthy); samples.append((round(time.monotonic() - t_restart, 1), hv, hm))
        if hv and hv >= hm - 2:
            t_caught = time.monotonic(); h_caught = hv; break
    time.sleep(10.0)
    open(stop, "w").write("stop")
    for p in procs.values():
        try: p.wait(timeout=120)
        except subprocess.TimeoutExpired: p.kill()

    res = {}
    for i in range(N):
        try: res[i] = json.load(open(os.path.join(d, f"v{i}.out")))
        except Exception: pass
    C = {i: _certs(d, i) for i in range(N)}
    # (1) safety: every height recorded by >1 node has one block id (certstore = finalized history)
    forks = 0
    for h in set().union(*[set(c) for c in C.values()]):
        if len({C[i][h][0] for i in C if h in C[i]}) > 1: forks += 1
    # (2) the victim's final state root equals the healthy chain's root at the same height
    ref = C[0]
    vh = res.get(v, {}).get("height"); vroot = res.get(v, {}).get("root")
    root_match = None
    if vh and vh in ref:
        root_match = json.loads(ref[vh][1])["new_root"] == vroot
    # (3) independently re-verify every certificate in the gap range from a healthy node's store
    stakes = {x[0]: x[3] for x in vals}
    bad_certs = 0; checked = 0
    for h in range(h_kill + 1, min(h_restart, max(ref) if ref else 0) + 1):
        if h not in ref: bad_certs += 1; continue
        bid, _blk, cert = ref[h]
        checked += 1
        if not verify_finality_cert(h, bid, json.loads(cert), stakes, reg): bad_certs += 1
    # (4) victim certstore coverage of the range it synced (can it re-serve what it caught up on?)
    gap_range = range(h_kill + 1, h_restart + 1)
    victim_has = sum(1 for h in gap_range if h in C.get(v, {}))
    out = {
        "tag": os.environ.get("KF_TAG", ""),
        "mode": "gap_recovery", "N": N, "M": M, "tls": tls, "kill": kill_sig,
        "h_kill": h_kill, "h_restart": h_restart, "gap_blocks": h_restart - h_kill,
        "downtime_s": round(t_restart - t_kill, 1),
        "catchup_s": round(t_caught - t_restart, 1) if t_caught else None, "h_caught": h_caught,
        "catchup_blocks_per_s": round((h_caught - h_kill) / (t_caught - t_restart), 1) if t_caught else None,
        "victim_synced_blocks": res.get(v, {}).get("stats", {}).get("synced_blocks"),
        "victim_sync_rejects": res.get(v, {}).get("stats", {}).get("sync_rejects"),
        "forks": forks, "victim_root_matches_chain": root_match,
        "gap_certs_checked": checked, "gap_certs_invalid_or_missing": bad_certs,
        "victim_certstore_covers_synced_range": f"{victim_has}/{len(gap_range)}",
        "equivocation_evidence_total": sum(r["stats"].get("evidence", 0) for r in res.values()),
        "supplies_at_final": {i: (res[i]["height"], res[i]["supply"]) for i in res},
        "max_rss_mb": max((r.get("max_rss", 0) for r in res.values()), default=0) // (1024 * 1024),
        "max_outbound_queue": max((x.get("qdepth", 0) for i in range(N) for x in _diag_rows(d, i)), default=0),
        "catchup_trace": samples[::max(1, len(samples) // 12)], "missing_outputs": [i for i in range(N) if i not in res],
        "datadir": d,
    }
    print(json.dumps(out), flush=True)
    if results_path:
        with open(results_path, "a") as f: f.write(json.dumps(out) + "\n")
    return out


if __name__ == "__main__":
    if sys.argv[1] == "kworker":
        _kworker(*sys.argv[2:6])
    elif sys.argv[1] == "gap":
        assert_isolated_netns()
        # unshare -rn python -m proto.kernfault gap N M [tls|plain] [results.jsonl]
        run_gap(int(sys.argv[2]), int(sys.argv[3]), len(sys.argv) > 4 and sys.argv[4] == "tls",
                sys.argv[5] if len(sys.argv) > 5 else None)
    else:
        assert_isolated_netns()
        names = sys.argv[1].split(",")
        N = int(sys.argv[2]) if len(sys.argv) > 2 else 7
        tls = len(sys.argv) > 3 and sys.argv[3] == "tls"
        rp = sys.argv[4] if len(sys.argv) > 4 else None
        for nm in names:
            run_scenario(nm, N, tls, rp)
