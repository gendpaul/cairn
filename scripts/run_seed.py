"""Run a Cairn testnet SEED node — the one command that stands up a public network.

A seed does three jobs so that anyone who reads your announcement can not only *join*
but actually *participate*:

  1. Block production + finality — it holds the founding-steward keys, so it produces
     blocks and finalizes checkpoints on its own until independent stewards arrive.
  2. Faucet — it hands out test CRN (from the community pool) so a newcomer can meet
     the minimum stake.
  3. Attestation — it holds the trusted attester keys and vouches for newcomers on
     request, giving them the personhood a staked wallet needs to become a steward.

It reads the artifacts produced by scripts/make_genesis.py:
    launch/genesis.json        (public — safe to publish)
    launch/keys.SECRET.json    (secret — the founding/attester/community private keys)

Run (on the always-on host):
    python scripts/run_seed.py --host 0.0.0.0 --port 9000

Then publish genesis.json and tell people to join with:
    python scripts/join.py --genesis <URL-or-path to genesis.json> --peers http://YOUR_IP:9000

⚠  TESTNET ONLY. This node holds the founding-steward, community, AND attester keys on
   one machine — fine for a valueless testnet you bootstrap yourself, NEVER for a network
   that secures real value. On mainnet these keys live on separate, secured machines and
   attestations come from a real proof-of-personhood source, not a node handing them out.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn.httpnode import HttpNode

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEF_GENESIS = os.path.join(ROOT, "launch", "genesis.json")
DEF_KEYS = os.path.join(ROOT, "launch", "keys.SECRET.json")

# Which named keys in keys.SECRET.json are founding stewards (produce blocks) vs. the
# funding pool vs. the attesters. Matches scripts/make_genesis.py.
STEWARD_PREFIXES = ("founder", "steward")
FAUCET_NAME = "community-pool"
ATTESTER_PREFIX = "attester"


def main():
    ap = argparse.ArgumentParser(description="Run a Cairn testnet seed (steward + faucet + attester).")
    ap.add_argument("--genesis", default=DEF_GENESIS, help="path to the published genesis.json")
    ap.add_argument("--keys", default=DEF_KEYS, help="path to keys.SECRET.json")
    ap.add_argument("--host", default="0.0.0.0", help='bind address ("0.0.0.0" to accept remote joiners)')
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--peers", default="", help="comma-separated other seed URLs")
    ap.add_argument("--stewards", default=None,
                    help="comma-separated key NAMES from the keys file to run as stewards "
                         "(default: all founding stewards). Use this to SPLIT keys across "
                         "seeds — the same steward key must never run on two machines, or it "
                         "will double-sign and be slashed.")
    ap.add_argument("--slot", type=float, default=None, help="override block slot seconds (defaults to genesis round_duration)")
    ap.add_argument("--grant-crn", type=float, default=2000.0, help="faucet grant per request")
    ap.add_argument("--no-faucet", action="store_true", help="don't run the faucet")
    ap.add_argument("--no-attest", action="store_true", help="don't hold attester keys")
    args = ap.parse_args()

    with open(args.genesis) as f:
        g = json.load(f)
    with open(args.keys) as f:
        keys = json.load(f)

    genesis_block = g.get("genesis", g)
    params = g.get("params", {})
    round_duration = float(params.get("round_duration", 2.0))
    slot = args.slot if args.slot is not None else round_duration

    # Founding-steward keys → this seed produces blocks and finalizes. With --stewards
    # you pick a SUBSET by name so each key runs on exactly one seed (no double-signing).
    if args.stewards:
        want = {s.strip() for s in args.stewards.split(",") if s.strip()}
        missing = want - set(keys)
        if missing:
            sys.exit(f"--stewards names not found in keys file: {sorted(missing)}")
        steward_keys = {keys[n]["address"]: keys[n]["priv"] for n in want}
    else:
        steward_keys = {v["address"]: v["priv"] for name, v in keys.items()
                        if name.startswith(STEWARD_PREFIXES)}
    # Faucet source = community pool.
    faucet = None
    if not args.no_faucet and FAUCET_NAME in keys:
        cp = keys[FAUCET_NAME]
        # Only fund an address whose balance is below this, so the faucet can't be
        # drained by repeated requests to already-funded wallets.
        faucet = {"pub": cp["pub"], "priv": cp["priv"],
                  "grant_crn": args.grant_crn, "fee_crn": 0.5, "min_balance_crn": 1000.0}
    # Attester keys → this seed can grant personhood on request.
    attesters = [] if args.no_attest else [
        {"pub": v["pub"], "priv": v["priv"]}
        for name, v in keys.items() if name.startswith(ATTESTER_PREFIX)]

    config = {
        "id": "seed",
        "host": args.host,
        "port": args.port,
        "slot_seconds": slot,
        "peers": [p.strip() for p in args.peers.split(",") if p.strip()],
        "keys": steward_keys,
        "faucet": faucet,
        "attesters": attesters,
        "finality": True,
        "require_chain_id": g.get("require_chain_id", True),
        "params": params,
        "genesis": genesis_block,
    }

    nid = g.get("network_id", "?")
    print("=" * 68)
    print("CAIRN TESTNET SEED")
    print("=" * 68)
    print(f"network id : {nid}")
    print(f"stewards   : {len(steward_keys)} founding key(s) held (produces + finalizes)")
    print(f"faucet     : {'ON — grants %.0f CRN/request' % args.grant_crn if faucet else 'off'}")
    print(f"attester   : {'ON — %d trusted key(s) held' % len(attesters) if attesters else 'off'}")
    print(f"block time : {round_duration}s")
    print(f"listening  : http://{args.host}:{args.port}")
    print()
    print("Tell newcomers to join with:")
    print(f"    python scripts/join.py --genesis genesis.json --peers http://YOUR_PUBLIC_IP:{args.port}")
    print("Newcomer path to becoming a steward:")
    print(f"    python -m cairn.wallet fund   <ADDRESS>     # get test CRN")
    print(f"    python -m cairn.wallet stake  <PRIV> 1500 1 0")
    print(f"    python -m cairn.wallet attest <ADDRESS>     # gain personhood")
    print("=" * 68)
    HttpNode(config).serve()


if __name__ == "__main__":
    main()
