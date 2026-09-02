"""Launch a real multi-process Cairn network over HTTP and watch it converge.

Spawns N independent node processes (separate ports), each gossiping blocks and
transactions to the others over HTTP, and polls their /health until they agree on
a tip — then tears them down.

Run:  python scripts/http_network_demo.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto

N = 3
BASE_PORT = 9000
SLOT = 1.2


def C(n): return int(round(n * PEBBLES_PER_CRN))
def W():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return json.loads(r.read())
    except Exception:
        return None


def main():
    print("=" * 66)
    print(f"CAIRN HTTP NETWORK — {N} independent node processes over HTTP")
    print("=" * 66)

    stewards = [W() for _ in range(N)]
    faucet = W()
    allocations = [{"address": s["addr"], "balance": C(500), "stake": C(3000), "pub": s["pub"]}
                   for s in stewards]
    allocations.append({"address": faucet["addr"], "balance": C(100000)})
    genesis = {"allocations": allocations, "trusted_attesters": []}

    cfg_dir = tempfile.mkdtemp(prefix="cairn_net_")
    ports = [BASE_PORT + i for i in range(N)]
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    procs = []
    print(f"\nConfigs in {cfg_dir}")
    for i, s in enumerate(stewards):
        cfg = {
            "id": f"node{i}", "port": ports[i], "slot_seconds": SLOT,
            "peers": [u for j, u in enumerate(urls) if j != i],
            "keys": {s["addr"]: s["priv"]},
            "finality": True,
            "genesis": genesis,
        }
        if i == 0:  # node0 also drives some demo transactions
            cfg["faucet"] = {"pub": faucet["pub"], "priv": faucet["priv"], "to": stewards[1]["addr"]}
        path = os.path.join(cfg_dir, f"node{i}.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        p = subprocess.Popen([sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                             stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        procs.append(p)
        print(f"  launched node{i}  ->  {urls[i]}")

    try:
        print("\nWaiting for the network to converge and finalize a checkpoint...")
        converged_at = None
        for t in range(40):
            time.sleep(1)
            heads = [get(u + "/health") for u in urls]
            if not all(heads):
                continue
            agree = len({(h["height"], h["hash"]) for h in heads}) == 1
            fin = heads[0].get("finalized_height", 0)
            if agree and fin > 0:                 # converged AND finality has pipelined
                converged_at = heads[0]
                print(f"  t={t+1}s: all {N} nodes agree at height {heads[0]['height']}, "
                      f"finalized checkpoint {fin}, tip {heads[0]['hash'][:12]}…")
                break
            print(f"  t={t+1}s: " + ", ".join(f"{h['id']}@{h['height']}(fin {h.get('finalized_height',0)})" for h in heads))

        print()
        heads = [get(u + "/health") for u in urls]
        for h in heads:
            if h:
                print(f"  {h['id']}: height {h['height']}, tip {h['hash'][:12]}…, "
                      f"finalized {h.get('finalized_height', 0)}, last round {h['round_no']}")
        ok = (converged_at is not None)
        print(f"\nConverged over HTTP: {ok}")
        if ok:
            sup = get(urls[0] + "/supply")
            print(f"Circulating: {sup['circulating_crn']:,.0f} CRN  ·  "
                  f"open one in a browser: {urls[0]}")
        sys.exit(0 if ok else 1)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
        print("\n(nodes shut down)")


if __name__ == "__main__":
    main()
