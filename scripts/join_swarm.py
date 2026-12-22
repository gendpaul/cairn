"""Spin up N real steward nodes that JOIN the public Cairn testnet.

Each node generates a key, gets funded + staked + attested via a seed, then runs as a
genuine steward peered to the public seeds — producing blocks and voting finality on the
LIVE network. They show up as real active stewards on the dashboard. Ctrl+C stops them
(and unstakes them so they leave cleanly).

  python scripts/join_swarm.py --count 10
  python scripts/join_swarm.py --count 5 --stake 1500

Safe by design: newcomers stake a small amount, so by √-stake weighting the founding
stewards keep the majority of consensus weight — the swarm adds participants without
threatening the network's finality.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto
from cairn import transaction as txmod

DEFAULT_GENESIS = "https://raw.githubusercontent.com/gendpaul/cairn/main/launch/genesis.json"
# The 2026 prototype test network's seed servers are offline (their addresses may now belong to
# someone else): pass --seeds with nodes you run.
DEFAULT_SEEDS = "http://127.0.0.1:9000"


def C(n): return int(round(n * PEBBLES_PER_CRN))
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def get(url, t=6):
    try:
        with urllib.request.urlopen(url, timeout=t) as r: return json.loads(r.read())
    except Exception: return None


def post(url, obj, t=6):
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
    ap = argparse.ArgumentParser(description="Join N real steward nodes to the public Cairn testnet.")
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--genesis", default=DEFAULT_GENESIS)
    ap.add_argument("--seeds", default=DEFAULT_SEEDS)
    ap.add_argument("--onboard-node", default=None, help="seed URL to fund/stake/attest against (default: first seed)")
    ap.add_argument("--stake", type=float, default=1500.0)
    args = ap.parse_args()

    seeds = [s.strip() for s in args.seeds.split(",") if s.strip()]
    onboard = args.onboard_node or seeds[0]
    h = get(onboard + "/health")
    if not h:
        print(f"cannot reach onboarding seed {onboard}"); return
    if not (h.get("faucet") and h.get("attest")):
        print("onboarding seed has no faucet/attest — point --onboard-node at Seed A"); return
    chain_id = h["chain_id"]
    print("=" * 66)
    print(f"JOIN SWARM — {args.count} stewards -> {seeds}")
    print(f"network {chain_id[:20]}...  onboarding via {onboard}")
    print("=" * 66)

    swarm = []
    for i in range(args.count):
        priv, pub = crypto.generate_keypair()
        swarm.append({"i": i, "priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)})

    # 1. fund
    print("[1] funding...")
    for w in swarm:
        r = post(onboard + "/faucet", {"address": w["addr"]})
        print(f"    steward {w['i']:>2} {w['addr'][:14]}...  {'funded' if r.get('ok') else r.get('error')}")
        time.sleep(0.3)
    time.sleep(7)
    # 2. stake
    print("[2] staking...")
    for w in swarm:
        tx = txmod.new_stake(w["pub"], C(args.stake), C(1), 0)
        tx.on_chain(chain_id).sign(w["priv"])
        r = post(onboard + "/tx", tx.to_dict())
        print(f"    steward {w['i']:>2} stake {args.stake:.0f}  {'ok' if r.get('ok') else r.get('error')}")
        time.sleep(0.2)
    time.sleep(7)
    # 3. attest
    print("[3] attesting (personhood)...")
    for w in swarm:
        r = post(onboard + "/attest", {"address": w["addr"]})
        print(f"    steward {w['i']:>2} attest  {'ok' if r.get('ok') else r.get('error')}")
        time.sleep(0.2)
    time.sleep(7)

    # 4. launch real steward node processes that join the network
    print("[4] launching steward nodes (joining the live network)...")
    join_py = os.path.join(ROOT, "scripts", "join.py")
    procs = []
    for w in swarm:
        port = free_port()
        cmd = [sys.executable, join_py, "--genesis", args.genesis, "--peers", args.seeds,
               "--key", w["priv"], "--host", "127.0.0.1", "--port", str(port), "--id", f"sw{w['i']}"]
        procs.append(subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))
        w["port"] = port
        print(f"    steward {w['i']:>2} node on :{port}")
    print(f"\n{len(procs)} steward nodes joined. Watch them on the dashboard (Active stewards should climb).")
    print("Ctrl+C to stop and unstake them cleanly.\n")

    # 5. stay alive + light monitor
    try:
        while True:
            time.sleep(15)
            s0 = get(seeds[0] + "/health")
            st = get(seeds[0] + "/api/stewards") or []
            if s0:
                print(f"    live: height {s0['height']} finalized {s0['finalized_height']} "
                      f"active_stewards {len(st)} (3 founding + swarm)")
    except KeyboardInterrupt:
        print("\nstopping swarm — unstaking so they leave cleanly...")
        for w in swarm:
            try:
                tx = txmod.new_unstake(w["pub"], C(args.stake), C(1), 1)
                tx.on_chain(chain_id).sign(w["priv"])
                post(onboard + "/tx", tx.to_dict())
            except Exception:
                pass
        for p in procs:
            p.terminate()
        for p in procs:
            try: p.wait(timeout=3)
            except Exception: p.kill()
        print("swarm stopped and unstaked.")


if __name__ == "__main__":
    main()
