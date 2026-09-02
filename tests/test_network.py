"""Unit tests for the peer-to-peer layer: gossip, convergence, sync, liveness.

Run from the repo root:  python -m unittest discover -s tests
"""

import unittest

from cairn import PEBBLES_PER_CRN, crypto
from cairn import transaction as txmod
from cairn.blockchain import Blockchain, GenesisAllocation
from cairn.p2p import Node, Network


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def make_net(n=3, extra_users=1):
    stewards = [wallet() for _ in range(n)]
    users = [wallet() for _ in range(extra_users)]
    allocs = [GenesisAllocation(s["addr"], balance=C(500), stake=C(3000), pub=s["pub"]) for s in stewards]
    allocs += [GenesisAllocation(u["addr"], balance=C(5000)) for u in users]
    nodes = [Node(f"n{i}", Blockchain(allocs), keys={s["addr"]: s["priv"]})
             for i, s in enumerate(stewards)]
    return Network(nodes), nodes, stewards, users, allocs


class TestNetwork(unittest.TestCase):
    def test_converges(self):
        net, nodes, *_ = make_net()
        for _ in range(12):
            net.round()
        self.assertTrue(net.converged())
        self.assertEqual(len({n.chain.tip.state_root for n in nodes}), 1)

    def test_tx_gossip_reaches_all(self):
        net, nodes, stewards, users, _ = make_net()
        tx = txmod.new_transfer(users[0]["pub"], stewards[0]["addr"], C(5), C(1), 0).sign(users[0]["priv"])
        nodes[1].submit_local(tx)
        for n in nodes:
            self.assertTrue(any(t.txid == tx.txid for t in n.chain.mempool))

    def test_late_joiner_syncs(self):
        net, nodes, _, _, allocs = make_net()
        for _ in range(8):
            net.round()
        late = Node("late", Blockchain(allocs))
        for n in nodes:
            late.connect(n)
        late.sync()
        self.assertEqual(late.tip_hash, nodes[0].tip_hash)
        self.assertTrue(late.chain.audit()[0])

    def test_tampered_block_rejected(self):
        net, nodes, *_ = make_net()
        for _ in range(4):
            net.round()
        good = nodes[0].chain.blocks[-1]
        from cairn.block import Block
        forged = Block.from_dict(good.to_dict())
        forged.reward_summary = {"evil": True}
        ok, _ = nodes[1].chain.accept_block(forged)
        self.assertFalse(ok)

    def test_weak_subjectivity_rejects_conflicting_fork(self):
        net, nodes, _, _, allocs = make_net()
        for _ in range(8):
            net.round()
        good = nodes[0].chain
        # A fresh node anchored to a trusted checkpoint from the real chain...
        fresh = Blockchain(allocs)
        fresh.weak_subjectivity = (4, good.blocks[4].hash)
        # ...accepts the real chain (which contains that block).
        self.assertTrue(fresh.try_adopt(good.blocks)[0])
        # ...but refuses a fork that disagrees at the anchor height.
        forked = list(good.blocks)
        forged = __import__("cairn.block", fromlist=["Block"]).Block.from_dict(forked[4].to_dict())
        forged.timestamp += 1
        forked[4] = forged
        fresh2 = Blockchain(allocs)
        fresh2.weak_subjectivity = (4, good.blocks[4].hash)
        ok, msg = fresh2.try_adopt(forked)
        self.assertFalse(ok)
        self.assertIn("weak-subjectivity", msg)

    def test_liveness_on_offline_leader(self):
        net, nodes, *_ = make_net(n=4)
        primary = nodes[0].chain.next_leader(0)
        offline = next(n for n in nodes if primary in n.keys)
        block = net.round(offline=frozenset({offline.id}))
        self.assertIsNotNone(block)
        self.assertGreater(block.round_no, 0)
        self.assertNotEqual(block.producer, primary)
        online = [n for n in nodes if n is not offline]
        self.assertEqual(len({n.tip_hash for n in online}), 1)


if __name__ == "__main__":
    unittest.main()
