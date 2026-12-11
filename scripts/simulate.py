"""Cairn testnet load simulator — hammer a live network to see if it actually holds up.

Honest stress test, not fake adoption: it creates many throwaway wallets, funds them from
the faucet, and drives real transaction load (and optionally real steward onboarding)
against a target node so you can watch throughput, inclusion, and finality under pressure.

  python scripts/simulate.py --node http://168.100.8.78:9000 --wallets 40 --duration 60
  python scripts/simulate.py --node http://127.0.0.1:9000 --wallets 20 --duration 30 --workers 8

What it does:
  1. Create N wallets and fund each once from the faucet (respecting the balance gate).
  2. For --duration seconds, fire random transfers between funded wallets from --workers
     threads (each thread owns its own wallets, so per-sender nonces stay sequential).
  3. Print live stats and a final report: submitted / accepted, height + finalized delta,
     effective TPS.

It only sends transactions — it does not register offline stewards (which would degrade a
real network's finality). It's throwaway testnet value; the point is to break the network,
not to make it look busy.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto
from cairn import transaction as txmod


def C(n): return int(round(n * PEBBLES_PER_CRN))


def get(url, timeout=5):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def post(url, obj, timeout=5):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read()); e.close(); return body
        except Exception:
            return {"error": f"http {e.code}"}
    except Exception as e:
        return {"error": str(e)}


class Wallet:
    __slots__ = ("priv", "pub", "addr", "nonce")

    def __init__(self):
        self.priv, self.pub = crypto.generate_keypair()
        self.addr = crypto.address_from_public_key(self.pub)
        self.nonce = 0


def main():
    ap = argparse.ArgumentParser(description="Cairn testnet load simulator.")
    ap.add_argument("--node", default="http://127.0.0.1:9000", help="target node URL")
    ap.add_argument("--wallets", type=int, default=25)
    ap.add_argument("--duration", type=float, default=60.0, help="seconds of transaction load")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--fund-delay", type=float, default=0.15, help="seconds between faucet calls (rate-limit safety)")
    args = ap.parse_args()
    node = args.node.rstrip("/")

    h = get(node + "/health")
    if not h:
        print(f"cannot reach {node}"); return
    chain_id = h.get("chain_id", "")
    if not h.get("faucet"):
        print("this node has no faucet enabled — point --node at a faucet seed (e.g. Seed A)"); return
    print("=" * 66)
    print("CAIRN LOAD SIMULATOR")
    print("=" * 66)
    print(f"target   : {node}")
    print(f"network  : {chain_id[:24]}...")
    print(f"start    : height {h['height']}, finalized {h['finalized_height']}")
    print(f"plan     : {args.wallets} wallets, {args.duration:.0f}s load, {args.workers} workers\n")

    # ---- phase 1: create + fund wallets ----------------------------------
    wallets = [Wallet() for _ in range(args.wallets)]
    funded = []
    print("[1] funding wallets from the faucet...")
    for i, w in enumerate(wallets):
        r = post(node + "/faucet", {"address": w.addr})
        if r.get("ok"):
            funded.append(w)
        elif "dry" in str(r.get("error", "")):
            print(f"    faucet dry after {len(funded)} wallets — proceeding with those"); break
        time.sleep(args.fund_delay)
    if not funded:
        print("    no wallets funded (faucet gated/dry); aborting"); return
    # wait for the grants to land on-chain
    print(f"    requested {len(funded)} grants; waiting for balances to confirm...")
    deadline = time.time() + 30
    while time.time() < deadline:
        b = get(node + f"/api/balance/{funded[0].addr}")
        if b and b["balance_crn"] >= 1:
            break
        time.sleep(1)
    ready = [w for w in funded if (get(node + f"/api/balance/{w.addr}") or {}).get("balance_crn", 0) >= 1]
    print(f"    {len(ready)} wallets funded and ready.\n")
    if len(ready) < 2:
        print("    need at least 2 funded wallets to send transfers; aborting"); return

    # ---- phase 2: transaction load ---------------------------------------
    print(f"[2] firing transaction load for {args.duration:.0f}s...")
    stats = {"submitted": 0, "accepted": 0, "rejected": 0}
    slock = threading.Lock()
    stop_at = time.time() + args.duration

    # partition wallets across workers so each sender's nonce is owned by one thread
    buckets = [ready[i::args.workers] for i in range(args.workers)]

    def worker(mine):
        if len(mine) < 1:
            return
        while time.time() < stop_at:
            sender = random.choice(mine)
            recipient = random.choice(ready)
            if recipient.addr == sender.addr:
                continue
            tx = txmod.new_transfer(sender.pub, recipient.addr, C(1), C(0.01), sender.nonce)
            tx.on_chain(chain_id).sign(sender.priv)
            r = post(node + "/tx", tx.to_dict(), timeout=5)
            with slock:
                stats["submitted"] += 1
                if r.get("ok"):
                    stats["accepted"] += 1; sender.nonce += 1
                else:
                    stats["rejected"] += 1

    threads = [threading.Thread(target=worker, args=(b,), daemon=True) for b in buckets]
    for t in threads:
        t.start()
    # live stats
    while time.time() < stop_at:
        time.sleep(5)
        hh = get(node + "/health") or {}
        with slock:
            print(f"    t={int(args.duration-(stop_at-time.time())):>3}s  height {hh.get('height','?')} "
                  f"finalized {hh.get('finalized_height','?')}  submitted {stats['submitted']} "
                  f"accepted {stats['accepted']} rejected {stats['rejected']}")
    for t in threads:
        t.join(timeout=5)

    # ---- report ----------------------------------------------------------
    h2 = get(node + "/health") or {}
    sup = get(node + "/api/supply") or {}
    dt = args.duration
    print("\n" + "=" * 66)
    print("RESULT")
    print("=" * 66)
    print(f"wallets funded   : {len(ready)}")
    print(f"tx submitted     : {stats['submitted']}")
    print(f"tx accepted      : {stats['accepted']}  ({stats['accepted']/max(1,stats['submitted'])*100:.0f}%)")
    print(f"tx rejected      : {stats['rejected']}")
    print(f"effective TPS    : {stats['accepted']/dt:.1f} accepted/s")
    print(f"height advanced  : {h['height']} -> {h2.get('height','?')}")
    print(f"finalized        : {h['finalized_height']} -> {h2.get('finalized_height','?')} "
          f"(finality kept up: {h2.get('finalized_height',0) > h['finalized_height']})")
    print(f"supply issued    : {sup.get('issued_crn','?')} CRN")
    print("\nInterpretation: high accept rate + finalized_height still advancing = the network")
    print("held up under load. Lots of rejects or finality stalling = something to investigate.")


if __name__ == "__main__":
    import urllib.error  # noqa: E402  (used in post())
    main()
