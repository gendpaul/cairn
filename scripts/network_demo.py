"""Networking demo: several Cairn nodes gossip and converge on one chain.

Three steward-nodes — each holding only its OWN key — plus a late-joining
spectator that syncs the whole chain from its peers and validates it.

Run:  python scripts/network_demo.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto
from cairn.blockchain import Blockchain, GenesisAllocation
from cairn.p2p import Node, Network
from cairn import transaction as txmod


def C(n): return int(round(n * PEBBLES_PER_CRN))
def W():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def make_genesis():
    stewards = [W() for _ in range(3)]
    users = [W() for _ in range(2)]
    allocs = [GenesisAllocation(s["addr"], balance=C(1000), stake=C(3000), pub=s["pub"]) for s in stewards]
    allocs += [GenesisAllocation(u["addr"], balance=C(5000)) for u in users]
    return stewards, users, allocs


def main():
    print("=" * 66)
    print("CAIRN NETWORK DEMO — nodes gossip, produce, and converge")
    print("=" * 66)
    stewards, users, allocs = make_genesis()

    # Each node runs its own independent chain from the identical genesis, and
    # holds ONLY its own steward key.
    nodes = []
    for i, s in enumerate(stewards):
        chain = Blockchain(allocs)
        nodes.append(Node(f"node-{i+1}", chain, keys={s["addr"]: s["priv"]}))
    net = Network(nodes)
    names = {s["addr"]: f"node-{i+1}" for i, s in enumerate(stewards)}
    print(f"\nStarted {len(nodes)} steward-nodes, fully connected, all at genesis "
          f"{nodes[0].tip_hash[:12]}…")

    # Run rounds. Each round: a user tx is gossiped, then the elected leader
    # (whichever node holds that key) produces a block and floods it to peers.
    nonces = {u["addr"]: 0 for u in users}
    print("\nProducing blocks across the network:")
    for r in range(1, 9):
        src, dst = users[r % 2], users[(r + 1) % 2]
        tx = txmod.new_transfer(src["pub"], dst["addr"], C(10 + r), C(1), nonces[src["addr"]])
        tx.sign(src["priv"]); nonces[src["addr"]] += 1
        nodes[r % len(nodes)].submit_local(tx)         # injected at one node...
        block = net.round()                             # ...leader builds the block
        who = names.get(block.producer, "?")
        conv = "✓ all agree" if net.converged() else "✗ diverged"
        print(f"  round {r}: block #{block.height} by {who} "
              f"({len(block.transactions)} tx) → {conv} @ {nodes[0].tip_hash[:12]}…")

    print(f"\nConverged: {net.converged()}  "
          f"(every node at height {nodes[0].height}, tip {nodes[0].tip_hash[:12]}…)")
    roots = {n.chain.tip.state_root for n in nodes}
    print(f"Identical state root across all nodes: {len(roots) == 1}")

    # A brand-new spectator node joins late and syncs the whole chain from peers.
    print("\nA fresh node joins late and syncs from the network:")
    late = Node("late-joiner", Blockchain(allocs))       # no steward key, starts at genesis
    print(f"  before sync: height {late.height}")
    for n in nodes:
        late.connect(n)
    late.sync()
    print(f"  after sync : height {late.height}, tip {late.tip_hash[:12]}… "
          f"(matches network: {late.tip_hash == nodes[0].tip_hash})")

    # Everyone independently re-validates their chain from genesis.
    print("\nIndependent audits:")
    all_ok = True
    for n in nodes + [late]:
        ok, _ = n.chain.audit()
        all_ok = all_ok and ok
        print(f"  {n.id:<12}: {'OK' if ok else 'FAIL'} (height {n.height})")
    print("\nEvery node reached the same chain by gossip alone, and each one "
          "verified it from scratch. That is decentralisation in miniature.")
    sys.exit(0 if all_ok and net.converged() else 1)


if __name__ == "__main__":
    main()
