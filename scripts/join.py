"""Join a Cairn network in one command.

Point it at a published genesis file and a seed peer, and it starts a fully-
validating node — no hand-editing config. Two modes:

  * SYNC (default): validate and relay. Anyone can run this to support the network.
  * STEWARD (--new or --key): the node also holds a steward key, so once that key is
    staked and attested it will produce blocks and earn rewards.

Examples:
  # just help secure the network
  python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000

  # run with a fresh key you can later stake to become a steward
  python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000 --new

  # expose to other machines (LAN / internet), pick a port
  python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000 \
        --host 0.0.0.0 --port 9000 --new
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

from cairn import crypto
from cairn.httpnode import HttpNode


def load_genesis(path_or_url: str) -> dict:
    if path_or_url.startswith(("http://", "https://")):
        import urllib.request
        with urllib.request.urlopen(path_or_url, timeout=10) as r:
            return json.loads(r.read())
    with open(path_or_url) as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser(description="Join a Cairn network.")
    ap.add_argument("--genesis", required=True, help="path or URL to the published genesis.json")
    ap.add_argument("--peers", default="", help="comma-separated peer URLs (seed nodes)")
    ap.add_argument("--host", default="127.0.0.1", help='"0.0.0.0" to accept remote peers')
    ap.add_argument("--port", type=int, default=9000)
    ap.add_argument("--slot", type=float, default=2.0, help="block slot seconds (match the network)")
    ap.add_argument("--key", help="steward private key hex (run as this steward)")
    ap.add_argument("--new", action="store_true", help="generate a fresh steward key and save it")
    ap.add_argument("--id", default=None)
    args = ap.parse_args()

    g = load_genesis(args.genesis)
    genesis_block = g.get("genesis", g)   # accept either {genesis:{...}} or a bare genesis
    network_id = g.get("network_id", "?")

    keys = {}
    if args.key:
        pub = crypto.public_key_hex(args.key)
        keys[crypto.address_from_public_key(pub)] = args.key
        mode = "STEWARD (existing key)"
    elif args.new:
        priv, pub = crypto.generate_keypair()
        addr = crypto.address_from_public_key(pub)
        keys[addr] = priv
        keyfile = os.path.abspath("node_key.SECRET.json")
        with open(keyfile, "w") as f:
            json.dump({"address": addr, "pub": pub, "priv": priv}, f, indent=2)
        print(f"Generated a fresh steward key:")
        print(f"  address : {addr}")
        print(f"  saved   : {keyfile}  (KEEP THIS SECRET)")
        print(f"  To become a steward: fund this address, stake it, and get it attested.\n")
        mode = "STEWARD (new key)"
    else:
        mode = "SYNC / validate only"

    peers = [p.strip() for p in args.peers.split(",") if p.strip()]
    config = {
        "id": args.id or f"node-{args.port}",
        "host": args.host,
        "port": args.port,
        "slot_seconds": args.slot,
        "peers": peers,
        "keys": keys,
        "finality": True,
        "require_chain_id": g.get("require_chain_id", True),
        "params": g.get("params", {}),        # consensus params from the published genesis
        "genesis": genesis_block,
    }

    print(f"Joining network {network_id[:16]}… as {mode}")
    print(f"  peers: {peers or '(none — will only serve, not sync)'}")
    print(f"  open  http://localhost:{args.port}  to watch the chain.\n")
    HttpNode(config).serve()


if __name__ == "__main__":
    main()
