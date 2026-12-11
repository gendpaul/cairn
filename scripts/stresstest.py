"""Cairn stress test — many real steward nodes + heavy transaction load, locally.

Spins up N genuine steward node processes (each produces blocks and votes finality),
lets them converge and finalize, then fires threaded transaction load from M wallets and
watches whether the network HOLDS: do all nodes stay in agreement, does finality keep
advancing under load, and what throughput does it sustain.

This exercises the exact consensus/gossip/finality code the public net runs, but scaled up
and observable in seconds (fast epoch), and self-contained — it tears everything down at the
end and never touches the live testnet.

  python scripts/stresstest.py                       # 10 stewards, 30 wallets, 45s load
  python scripts/stresstest.py --stewards 15 --wallets 60 --duration 90
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, consensus, crypto
from cairn import transaction as txmod


def C(n): return int(round(n * PEBBLES_PER_CRN))
def W():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def get(url, t=4):
    try:
        with urllib.request.urlopen(url, timeout=t) as r: return json.loads(r.read())
    except Exception: return None


def post(url, obj, t=4):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=t) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: b = json.loads(e.read()); e.close(); return b
        except Exception: return {"error": f"http {e.code}"}
    except Exception as e:
        return {"error": str(e)}


def main():
    ap = argparse.ArgumentParser(description="Cairn multi-steward stress test.")
    ap.add_argument("--stewards", type=int, default=10)
    ap.add_argument("--wallets", type=int, default=30)
    ap.add_argument("--duration", type=float, default=45.0)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()

    n = args.stewards
    print("=" * 70)
    print(f"CAIRN STRESS TEST — {n} steward nodes, {args.wallets} wallets, {args.duration:.0f}s load")
    print("=" * 70)

    # fast params so finality is observable in seconds; same code paths as mainnet
    params = consensus.ChainParams(initial_subsidy=C(5), halving_interval=9_000_000,
                                   epoch_length=8, unbonding_period=20, min_stake=C(1000),
                                   round_duration=1.0).to_dict()
    SLOT = 1.0

    stewards = [W() for _ in range(n)]
    community = W()
    attesters = [W(), W()]
    stake_each = C(2_000_000) // n
    allocs = [{"address": s["addr"], "balance": 0, "stake": stake_each, "pub": s["pub"], "vest_blocks": 0}
              for s in stewards]
    allocs.append({"address": community["addr"], "balance": C(5_000_000), "stake": 0, "pub": "", "vest_blocks": 0})
    genesis = {"allocations": allocs, "trusted_attesters": [a["pub"] for a in attesters]}

    ports = [free_port() for _ in range(n)]
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    cfg_dir = tempfile.mkdtemp(prefix="cairn_stress_")
    procs = []
    try:
        print(f"\n[1] starting {n} steward nodes...  (logs in {cfg_dir})")
        logs = []
        for i, s in enumerate(stewards):
            # each node peers with a few others (ring + a couple of chords) to mimic a real mesh
            peers = [urls[(i + k) % n] for k in (1, 2, n // 2)]
            cfg = {"id": f"s{i}", "port": ports[i], "slot_seconds": SLOT, "peers": list(set(peers) - {urls[i]}),
                   "keys": {s["addr"]: s["priv"]}, "finality": True, "require_chain_id": True,
                   "params": params, "genesis": genesis,
                   # local stress: lift the per-IP rate cap so it doesn't 429 our own flood + monitor
                   "rate_max": 10_000_000, "rate_window": 1.0}
            path = os.path.join(cfg_dir, f"s{i}.json")
            with open(path, "w") as f: json.dump(cfg, f)
            lp = os.path.join(cfg_dir, f"s{i}.log"); logs.append(lp)
            lf = open(lp, "w")
            procs.append(subprocess.Popen([sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                                          stdout=lf, stderr=subprocess.STDOUT))
            lf.close()
        # community faucet node is s0; give it the community key too for funding
        # (restart s0 config with community key)
        # -- simpler: fund via direct tx from community below, submitted to s0

        # ---- 2. converge + finalize ----
        print("[2] waiting for convergence + first finality...")
        chain_id = None
        for t in range(50):
            time.sleep(1)
            heads = [get(u + "/health") for u in urls]
            live = [h for h in heads if h]
            if len(live) < n:
                continue
            chain_id = live[0].get("chain_id")
            agree = len({(h["height"], h["hash"]) for h in live}) == 1
            fin = live[0]["finalized_height"]
            if agree and fin > 0:
                print(f"    t={t+1}s: all {n} nodes agree at height {live[0]['height']}, finalized #{fin} ✓")
                break
        else:
            print("    did not converge+finalize in time; see below");
        node = urls[0]

        # ---- 3. fund wallets from community, then hammer with transfers ----
        print(f"\n[3] funding {args.wallets} wallets + firing load for {args.duration:.0f}s...")
        wallets = [W() for _ in range(args.wallets)]
        cnonce = 0
        for i, w in enumerate(wallets):
            tx = txmod.new_transfer(community["pub"], w["addr"], C(1000), C(1), cnonce)
            tx.on_chain(chain_id).sign(community["priv"]); post(node + "/tx", tx.to_dict()); cnonce += 1
            w["node"] = urls[i % n]   # pin each wallet to ONE node so its sequential nonces stay ordered
        time.sleep(4)  # let funding land
        for w in wallets:
            b = get(node + f"/api/balance/{w['addr']}") or {}
            w["nonce"] = 0; w["funded"] = b.get("balance_crn", 0) >= 100
        ready = [w for w in wallets if w["funded"]]
        print(f"    {len(ready)}/{len(wallets)} wallets funded; starting {args.workers} load workers")

        stats = {"sub": 0, "acc": 0, "rej": 0}
        lock = threading.Lock(); stop_at = time.time() + args.duration
        buckets = [ready[i::args.workers] for i in range(args.workers)]
        def worker(mine):
            k = 0
            while time.time() < stop_at and mine:
                s = mine[k % len(mine)]; k += 1     # cycle wallets so nonces stay sequential (1 in-flight each)
                r = random.choice(ready)
                if r["addr"] == s["addr"]: continue
                tx = txmod.new_transfer(s["pub"], r["addr"], C(1), C(0.01), s["nonce"])
                tx.on_chain(chain_id).sign(s["priv"])
                resp = post(s["node"] + "/tx", tx.to_dict())   # submit to the wallet's pinned node
                with lock:
                    stats["sub"] += 1
                    if resp.get("ok"): stats["acc"] += 1; s["nonce"] += 1
                    else: stats["rej"] += 1
        threads = [threading.Thread(target=worker, args=(b,), daemon=True) for b in buckets]
        for t in threads: t.start()

        # ---- monitor under load ----
        last_fin = 0; stalls = 0
        while time.time() < stop_at:
            time.sleep(5)
            heads = [get(u + "/health") for u in urls]
            live = [h for h in heads if h]
            agree = len({(h["height"], h["hash"]) for h in live}) == 1 if live else False
            fin = max((h["finalized_height"] for h in live), default=0)
            if fin <= last_fin: stalls += 1
            last_fin = fin
            with lock:
                print(f"    live {len(live)}/{n}  agree={agree}  height={live[0]['height'] if live else '?'}  "
                      f"finalized={fin}  tx acc={stats['acc']} rej={stats['rej']}")
        for t in threads: t.join(timeout=5)

        # ---- report ----
        heads = [get(u + "/health") for u in urls]; live = [h for h in heads if h]
        agree = len({(h["height"], h["hash"]) for h in live}) == 1 if live else False
        finl = max((h["finalized_height"] for h in live), default=0)
        print("\n" + "=" * 70 + "\nRESULT\n" + "=" * 70)
        exited = [i for i, p in enumerate(procs) if p.poll() is not None]
        print(f"processes EXITED (real crash) : {len(exited)}  {exited if exited else ''}")
        print(f"unresponsive at final poll    : {n - len(live)}  (alive but slow = CPU saturation, not a crash)")
        print(f"all agree         : {agree}")
        print(f"finality advanced : #{finl}  (kept advancing under load: {finl > 0 and stalls == 0})")
        print(f"tx submitted      : {stats['sub']}")
        print(f"tx accepted       : {stats['acc']}  ({stats['acc']/max(1,stats['sub'])*100:.0f}%)")
        print(f"effective TPS     : {stats['acc']/args.duration:.1f} accepted/s")
        ok = len(live) == n and agree and finl > 0
        print("\n" + ("✓ NETWORK HELD — many stewards + heavy load, all nodes alive, agreeing, finalizing."
                      if ok else "✗ something degraded — see the numbers above."))
        # surface the traceback of any node that exited (crashed) under load
        for i, p in enumerate(procs):
            if p.poll() is not None:
                print(f"\n=== steward s{i} EXITED (code {p.returncode}) — crash log tail ===")
                try:
                    print("".join(open(logs[i]).readlines()[-30:]))
                except Exception as e:
                    print("  (could not read log:", e, ")")
    finally:
        for p in procs: p.terminate()
        for p in procs:
            try: p.wait(timeout=3)
            except Exception: p.kill()
        print("\n(stress test torn down)")


if __name__ == "__main__":
    main()
