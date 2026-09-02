"""Cairn testnet dress rehearsal — the whole launch lifecycle, live, in one command.

Stands up a small local network of real node processes and drives it through every
stage that a real launch goes through:

  1. generate a genesis (fair-launch structure: founder+vest, stewards, community,
     treasury, attesters) and start the founding-steward nodes;
  2. watch them gossip, converge, and FINALIZE checkpoints over real HTTP;
  3. onboard a BRAND-NEW participant: fund them from the community pool, they STAKE,
     the trusted attesters ATTEST them, and they become an active steward — the full
     holder -> steward journey, on-chain;
  4. tear everything down.

Uses fast "testnet" parameters so the whole thing is observable in a minute or two;
the structure and code paths are identical to a real launch.

Run:  python scripts/testnet.py
"""

from __future__ import annotations

import json
import os
import socket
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

from cairn import PEBBLES_PER_CRN, consensus, crypto
from cairn import transaction as txmod


def C(n): return int(round(n * PEBBLES_PER_CRN))
def crn(p): return f"{p / PEBBLES_PER_CRN:,.0f}"
def W(name):
    priv, pub = crypto.generate_keypair()
    return {"name": name, "priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as r:
            return json.loads(r.read())
    except Exception:
        return None


def post(url, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}


# ---- testnet parameters (fast, so finality is visible in seconds) ---------
TESTNET_PARAMS = consensus.ChainParams(
    initial_subsidy=C(5), halving_interval=9_000_000,
    epoch_length=4, unbonding_period=6, min_stake=C(1000), round_duration=2.0,
).to_dict()
SLOT = 1.0


def build_genesis():
    founder = W("founder")
    stewards = [founder] + [W(f"steward-{i}") for i in range(1, 3)]   # 3 founding stewards
    attesters = [W("attester-1"), W("attester-2")]
    community = W("community")
    treasury = W("treasury")
    stake_each = C(2_000_000) // len(stewards)
    allocs = [{"address": founder["addr"], "balance": C(3_000_000), "stake": stake_each,
               "pub": founder["pub"], "vest_blocks": 1_000_000}]
    for s in stewards[1:]:
        allocs.append({"address": s["addr"], "balance": 0, "stake": stake_each, "pub": s["pub"], "vest_blocks": 0})
    allocs.append({"address": community["addr"], "balance": C(3_000_000), "stake": 0, "pub": "", "vest_blocks": 0})
    allocs.append({"address": treasury["addr"], "balance": C(2_000_000), "stake": 0, "pub": "", "vest_blocks": 0})
    genesis = {"allocations": allocs, "trusted_attesters": [a["pub"] for a in attesters]}
    return genesis, founder, stewards, attesters, community, treasury


def main():
    print("=" * 70)
    print("CAIRN TESTNET — dress rehearsal for launch")
    print("=" * 70)
    genesis, founder, stewards, attesters, community, treasury = build_genesis()

    n = len(stewards)
    ports = [free_port() for _ in range(n)]
    urls = [f"http://127.0.0.1:{p}" for p in ports]
    cfg_dir = tempfile.mkdtemp(prefix="cairn_testnet_")
    procs = []

    print(f"\n[1] Genesis: {n} founding stewards, community + treasury pools, 2 attesters.")
    print(f"    Params: subsidy 5 CRN, epoch {TESTNET_PARAMS['epoch_length']}, "
          f"min-stake 1,000 CRN (testnet-fast).")
    try:
        for i, s in enumerate(stewards):
            cfg = {"id": f"steward-{i}", "port": ports[i], "slot_seconds": SLOT,
                   "peers": [u for j, u in enumerate(urls) if j != i],
                   "keys": {s["addr"]: s["priv"]}, "finality": True,
                   "require_chain_id": True, "params": TESTNET_PARAMS, "genesis": genesis}
            path = os.path.join(cfg_dir, f"s{i}.json")
            with open(path, "w") as f:
                json.dump(cfg, f)
            procs.append(subprocess.Popen([sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))
        print(f"    started {n} node processes on ports {ports}.")

        # ---- 2. converge + finalize --------------------------------------
        print("\n[2] Waiting for the network to converge and finalize a checkpoint...")
        chain_id = None
        for t in range(40):
            time.sleep(1)
            heads = [get(u + "/health") for u in urls]
            if not all(heads):
                continue
            chain_id = heads[0].get("chain_id")
            agree = len({(h["height"], h["hash"]) for h in heads}) == 1
            fin = heads[0].get("finalized_height", 0)
            if agree and fin > 0:
                print(f"    t={t+1}s: all {n} stewards agree at height {heads[0]['height']}, "
                      f"finalized checkpoint {fin}. ✓")
                break
        else:
            print("    network did not finalize in time"); return

        # ---- 3. onboard a brand-new steward ------------------------------
        print("\n[3] A newcomer joins and becomes a steward (holder → staked → attested):")
        newcomer = W("newcomer")
        node = urls[0]

        def send(tx, priv, label):
            tx.on_chain(chain_id).sign(priv)
            post(node + "/tx", tx.to_dict())
            print(f"      · {label}")

        # community funds the newcomer
        send(txmod.new_transfer(community["pub"], newcomer["addr"], C(2000), C(1), 0),
             community["priv"], "community pool sends 2,000 CRN to the newcomer")
        time.sleep(3)
        # newcomer stakes
        send(txmod.new_stake(newcomer["pub"], C(1500), C(1), 0), newcomer["priv"],
             "newcomer stakes 1,500 CRN (bonded, but personhood 0 → not yet a steward)")
        time.sleep(3)
        # attesters vouch for the newcomer
        for i, at in enumerate(attesters):
            send(txmod.new_attest(at["pub"], newcomer["addr"], C(0), 0), at["priv"],
                 f"attester-{i+1} vouches for the newcomer")
        time.sleep(4)

        # ---- verify newcomer is now an active steward --------------------
        stew = get(node + "/api/stewards") or []
        names = {founder["addr"]: "founder", **{s["addr"]: s["name"] for s in stewards}}
        is_active = any(r["address"] == newcomer["addr"] for r in stew)
        bal = get(node + f"/api/balance/{newcomer['addr']}")
        print(f"\n[4] Result:")
        print(f"    newcomer staked : {bal['stake_crn']:,.0f} CRN, personhood {bal['personhood']}")
        print(f"    active stewards : {len(stew)}  " + ("(newcomer is now one of them ✓)" if is_active else "(newcomer not yet active)"))
        heads = [get(u + "/health") for u in urls]
        h0 = heads[0]
        print(f"    network         : height {h0['height']}, finalized {h0['finalized_height']}, "
              f"all agree: {len({(h['height'], h['hash']) for h in heads if h}) == 1}")
        print(f"    supply issued   : {get(urls[0] + '/api/supply')['issued_crn']:,.0f} CRN "
              f"(5 CRN/block, earned by the stewards)")
        ok = is_active and h0["finalized_height"] > 0
        print("\n" + ("✓ REHEARSAL PASSED — the full launch lifecycle works over a live network."
                      if ok else "✗ something didn't complete; see above."))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=3)
            except Exception:
                p.kill()
        print("\n(testnet shut down)")


if __name__ == "__main__":
    main()
