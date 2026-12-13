"""
proto.soak_addnode — add nodes to an ALREADY RUNNING proto.soak_live run, without restarting it.

  python -m proto.soak_addnode prepare <run_dir>      # writes <data>/cfg_extra.pkl (2 new identities)
  python -m proto.soak_addnode watch   <run_dir>      # operator watcher (run as a service)

Adds:
  v7  a full node (non-validator): syncs the whole chain and follows consensus live.
  v8  a new VALIDATOR: once v7 and v8 have caught up, a validator-set transition at K1 = tip + 300
      adds v8 (stake 100) to the active set. In Cairn this is what earns block rewards (there is no
      mining: the proposer of each finalized block receives the scheduled issuance).

The node processes themselves run the SAME frozen code as the soak (<run>/code); only this
operator tooling lives in the working tree.

Constraints of a live add, recorded honestly:
- The running nodes' TLS trust lists were fixed at launch, so the new nodes present the transport
  certificate of a pre-provisioned slot (v6). TLS here only authenticates the transport; every
  consensus message is authenticated by its own ML-DSA key, and v7/v8 have FRESH consensus keys.
- The harness's planned 36 h expansion writes its own transition with the 7-node set fixed at
  launch, which does not contain v8. So at that height v8 is REMOVED from the set; this watcher then
  re-adds it with a further transition (4 -> 5 -> 7 -> 8 validators overall). Each step is logged.
- The validator-set change is delivered by the harness control file, standing in for on-chain
  staking, which the prototype does not have.
"""
from __future__ import annotations
import json, os, pickle, subprocess, sys, time
from .crypto_core import SuiteRegistry, address
from .soak_live import _atomic_json, _read_json, utc

EXTRA = [7, 8]
ROLES = {7: "full-node (added live)", 8: "validator (added live)"}
PORTS = {7: 7610, 8: 7611}
TLS_SLOT = 6
MARGIN_ADD = 300            # blocks between scheduling and activation (~5 min at 1 s blocks)
MARGIN_READD = 120


def _paths(run_dir):
    run = os.path.abspath(os.path.expanduser(run_dir)); data = os.path.join(run, "data")
    return run, data, os.path.join(data, "cfg_extra.pkl")


def prepare(run_dir):
    run, data, extra_path = _paths(run_dir)
    if os.path.exists(extra_path):
        raise SystemExit("cfg_extra.pkl already exists")
    cfg = pickle.load(open(os.path.join(data, "cfg.pkl"), "rb"))
    reg = SuiteRegistry()
    n0 = len(cfg["all"])
    assert n0 == 7, n0
    cfg2 = dict(cfg)
    cfg2["all"] = list(cfg["all"]); cfg2["certs"] = list(cfg["certs"]); cfg2["ports"] = list(cfg["ports"])
    cfg2["genesis_bal"] = list(cfg["genesis_bal"]); cfg2["roles"] = list(cfg["roles"])
    for i in EXTRA:
        pk, sk = reg.get(0x0001).keygen()
        cfg2["all"].append((address(0x0001, pk), pk.hex(), sk.hex()))
        cfg2["certs"].append(cfg["certs"][TLS_SLOT])         # transport identity only (see header)
        cfg2["ports"].append(PORTS[i])
        cfg2["genesis_bal"].append(0)
        cfg2["roles"].append(ROLES[i])
    pickle.dump(cfg2, open(extra_path, "wb"))
    print(json.dumps({i: cfg2["all"][i][0][:12] for i in EXTRA}))


def _event(data, kind, **kw):
    run = _read_json(os.path.join(data, "run.json"), {})
    rec = {"t": time.time(), "utc": utc(), "el": round(time.time() - run.get("start_t", time.time()), 1),
           "kind": kind, **kw}
    with open(os.path.join(data, "events.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
    print(f"[{utc()}] EVENT {kind} {json.dumps(kw)}", flush=True)


def _statuses(data):
    out = {}
    sdir = os.path.join(data, "status")
    for fn in os.listdir(sdir):
        if fn.startswith("v") and fn.endswith(".json"):
            s = _read_json(os.path.join(sdir, fn))
            if s: out[int(fn[1:-5])] = s
    return out


def _harness_active(run_dir):
    name = os.path.basename(os.path.abspath(os.path.expanduser(run_dir)))
    r = subprocess.run(["systemctl", "is-active", "--quiet", f"cairn-soak-{name}"])
    return r.returncode == 0


def watch(run_dir):
    run, data, extra_path = _paths(run_dir)
    cfg2 = pickle.load(open(extra_path, "rb"))
    v8 = cfg2["all"][8][0]
    ctrl_path = os.path.join(data, "control.json")
    state_path = os.path.join(data, "addnode_state.json")
    st = _read_json(state_path, {"phase": "wait_catchup"})
    harness_events_seen = set()
    last_sample = 0.0
    _event(data, "operator_watch_start", phase=st["phase"], added={i: cfg2["all"][i][0][:12] for i in EXTRA})
    while _harness_active(run_dir):
        sts = _statuses(data)
        orig = [s for i, s in sts.items() if i < 7]
        tip = max((s["height"] for s in orig), default=0)
        new = [sts.get(i) for i in EXTRA]
        now = time.time()
        # extra-node metrics for the dashboard charts (the harness samples only its own processes)
        if now - last_sample >= 60:
            last_sample = now
            rec = {"t": now, "utc": utc(), "nodes": {}}
            for i in EXTRA:
                s = sts.get(i)
                if s:
                    stt = s.get("stats", {})
                    rec["nodes"][str(i)] = {k: s.get(k) for k in ("height", "peers", "in_set", "vset_size", "rss",
                                                                   "cpu_s", "fds", "disk", "earned", "lat_med", "syncing")}
                    rec["nodes"][str(i)].update({k: stt.get(k, 0) for k in ("round_changes", "synced_blocks",
                                                                             "lag_serves", "apply_fail")})
                    rec["nodes"][str(i)]["alive"] = now - s.get("t", 0) < 30
            with open(os.path.join(data, "metrics_extra.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
        # events from the harness
        for e in (json.loads(l) for l in open(os.path.join(data, "events.jsonl")) if l.strip()):
            harness_events_seen.add(e["kind"])
        ph = st["phase"]
        if ph == "wait_catchup":
            if tip > 0 and all(s and s["height"] >= tip - 10 for s in new):
                K1 = tip + MARGIN_ADD
                cur = _read_json(ctrl_path)
                if cur:   # never clobber a harness transition that has not activated yet
                    st["note"] = f"control.json busy (K={cur.get('K')}); waiting"
                else:
                    aset = {a: 100 for a in cfg2["genesis_stakes"]}; aset[v8] = 100
                    _atomic_json(ctrl_path, {"K": K1, "set": aset, "written_utc": utc(), "by": "operator"})
                    st.update(phase="wait_add_active", K1=K1, set_size=len(aset))
                    _event(data, "operator_nodes_caught_up", tip=tip, heights={i: s["height"] for i, s in zip(EXTRA, new)})
                    _event(data, "operator_validator_add_scheduled", K=K1, new_set_size=len(aset), validator="v8")
        elif ph == "wait_add_active":
            if all(s.get("vset_size") == st["set_size"] for s in sts.values() if now - s.get("t", 0) < 30):
                st["phase"] = "wait_harness_promotion"
                _event(data, "operator_validator_add_active", K=st["K1"], tip=tip, set_size=st["set_size"])
        elif ph == "wait_harness_promotion":
            if "promotion_active" in harness_events_seen:
                aset = dict(cfg2["promote_set"]); aset[v8] = 100
                K3 = tip + MARGIN_READD
                _atomic_json(ctrl_path, {"K": K3, "set": aset, "written_utc": utc(), "by": "operator"})
                st.update(phase="wait_readd_active", K3=K3, set_size=len(aset))
                _event(data, "operator_validator_readd_scheduled", K=K3, new_set_size=len(aset), validator="v8",
                       reason="harness expansion set (fixed at launch) did not include v8")
        elif ph == "wait_readd_active":
            if all(s.get("vset_size") == st["set_size"] for s in sts.values() if now - s.get("t", 0) < 30):
                st["phase"] = "done"
                _event(data, "operator_validator_readd_active", K=st["K3"], tip=tip, set_size=st["set_size"])
        _atomic_json(state_path, st)
        time.sleep(5)
    _event(data, "operator_watch_end", phase=st["phase"])


if __name__ == "__main__":
    {"prepare": prepare, "watch": watch}[sys.argv[1]](sys.argv[2])
