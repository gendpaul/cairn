"""
proto.test_sync — verified sync + checkpoint + eclipse-bound tests (Phase VII §7, V-015/017/014).
Run: python -m proto.test_sync
"""
import os, tempfile, unittest
from .crypto_core import SuiteRegistry
from .node import Node
from .consensus_min import Block, proposer_for
from .monetary import FixedPolicy
from .p2p import P2PNode, SEEN_CAP

reg = SuiteRegistry()


class TestVerifiedSync(unittest.TestCase):
    def _mk(self, name, blocks=5):
        d = tempfile.mkdtemp()
        n = Node(os.path.join(d, name + ".db"), {"v": 100}, reg, policy=FixedPolicy(50))
        n.genesis([("v", 0, 100)])
        for h in range(1, blocks + 1):
            n.apply_block(Block(h, n.stored_root(), proposer_for(h, ["v"]), 50, []))
        return n

    def test_snapshot_verified_against_independent_checkpoint(self):
        n = self._mk("src")
        snap = n.snapshot(); trusted_root = n.stored_root(); h = n.height()
        gs = n.genesis_supply()
        # honest snapshot matches the INDEPENDENT checkpoint root
        self.assertTrue(Node.verify_snapshot_against_checkpoint(snap, trusted_root, h,
                                                                n.policy, gs))
        # tampered snapshot: flip one leaf value -> must FAIL even though a peer might claim
        # the original root
        k = next(iter(snap)); snap_bad = dict(snap); snap_bad[k] = b"\x00tampered"
        self.assertFalse(Node.verify_snapshot_against_checkpoint(snap_bad, trusted_root, h,
                                                                 n.policy, gs))
        # wrong trusted root (peer-supplied mismatch) also fails
        self.assertFalse(Node.verify_snapshot_against_checkpoint(snap, b"\x00" * 48, h,
                                                                 n.policy, gs))
        n.close()

    def test_bounded_seen_cache(self):
        d = tempfile.mkdtemp()
        n = Node(os.path.join(d, "p.db"), {"v": 100}, reg, policy=FixedPolicy(0)); n.genesis([("v", 0, 100)])
        p = P2PNode(n, "127.0.0.1", 0, [])
        for i in range(SEEN_CAP + 5000):
            p._mark_seen(f"id{i}")
        # cache is bounded, not unbounded
        self.assertLessEqual(len(p.seen), SEEN_CAP)
        self.assertLessEqual(len(p._seen_order), SEEN_CAP)
        n.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
