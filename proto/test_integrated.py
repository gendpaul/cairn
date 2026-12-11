"""
proto.test_integrated — adversarial tests of the integrated node (M1b+M3+M4).
Run: python -m unittest proto.test_integrated -v
"""
import os, sqlite3, tempfile, unittest
from .crypto_core import SuiteRegistry, address
from .consensus_min import Tx, sign_tx, Block, execute_block, proposer_for, FinalityTracker
from .txmodel import State, ModuleRegistry, StateError
from .node import Node
from .monetary import FixedPolicy

reg = SuiteRegistry()

def mkacct():
    pk, sk = reg.get(0x0001).keygen()
    return address(0x0001, pk), pk, sk

def mktx(frm, pk, sk, to, amount, nonce, fee=0):
    return sign_tx(reg, Tx(frm, to, amount, nonce, fee, 0x0001, pk), sk)


class TestIntegrated(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.A, self.Apk, self.Ask = mkacct()
        self.B, self.Bpk, self.Bsk = mkacct()
        self.V1, self.V1pk, self.V1sk = mkacct()
        self.V2, self.V2pk, self.V2sk = mkacct()
        self.validators = {self.V1: 100, self.V2: 100}

    def _node(self, name="n", reward=0):
        n = Node(os.path.join(self.dir, name + ".db"), self.validators, reg, policy=FixedPolicy(reward))
        if n.height() == 0:
            n.genesis([(self.A, 1_000, 0), (self.B, 0, 0),
                       (self.V1, 0, 100), (self.V2, 0, 100)])
        return n

    # ---- happy path: tx -> block -> finality ----
    def test_block_and_finality(self):
        n = self._node(reward=50)
        prop = proposer_for(1, list(self.validators))
        blk = Block(1, n.stored_root(), prop, reward=50, txs=[mktx(self.A, self.Apk, self.Ask, self.B, 100, 1, fee=1)])
        n.apply_block(blk)
        self.assertEqual(n.state.balance(self.B), 100)
        self.assertEqual(n.state.balance(self.A), 1_000 - 101)
        # proposer got reward+fee
        self.assertEqual(n.state.balance(prop), 51)
        ft = FinalityTracker(self.validators)
        ft.precommit(1, self.V1, blk.new_root); self.assertFalse(ft.finalized(1, blk.new_root))
        ft.precommit(1, self.V2, blk.new_root); self.assertTrue(ft.finalized(1, blk.new_root))
        n.close()

    # ---- cross-node state-root agreement ----
    def test_cross_node_root_agreement(self):
        n1, n2 = self._node("n1"), self._node("n2")
        for h in range(1, 6):
            prop = proposer_for(h, list(self.validators))
            txs = [mktx(self.A, self.Apk, self.Ask, self.B, 10, h)]
            b1 = Block(h, n1.stored_root(), prop, reward=0, txs=txs)
            n1.apply_block(b1)
            b2 = Block(h, n2.stored_root(), prop, reward=0, txs=txs)  # same txs, independent node
            n2.apply_block(b2)
        self.assertEqual(n1.stored_root(), n2.stored_root())    # independent nodes agree
        n1.close(); n2.close()

    # ---- invalid signature rejected ----
    def test_invalid_signature(self):
        n = self._node()
        tx = mktx(self.A, self.Apk, self.Ask, self.B, 10, 1)
        tx.sig = b"\x00" * len(tx.sig)                          # corrupt
        blk = Block(1, n.stored_root(), proposer_for(1, list(self.validators)), 0, [tx])
        with self.assertRaises(ValueError): n.apply_block(blk)
        self.assertEqual(n.height(), 0)                        # nothing committed
        n.close()

    # ---- address/pubkey mismatch (can't spend from an address you don't own) ----
    def test_address_binding(self):
        n = self._node()
        tx = Tx(self.A, self.B, 10, 1, 0, 0x0001, self.Bpk)     # claims A but uses B's pk
        tx = sign_tx(reg, tx, self.Bsk)
        blk = Block(1, n.stored_root(), proposer_for(1, list(self.validators)), 0, [tx])
        with self.assertRaises(ValueError): n.apply_block(blk)
        n.close()

    # ---- double-spend / overspend rejected ----
    def test_overspend(self):
        n = self._node()
        tx = mktx(self.A, self.Apk, self.Ask, self.B, 10_000, 1)   # > balance
        blk = Block(1, n.stored_root(), proposer_for(1, list(self.validators)), 0, [tx])
        with self.assertRaises(StateError): n.apply_block(blk)
        n.close()

    # ---- nonce replay / duplicate tx rejected ----
    def test_duplicate_and_replay(self):
        n = self._node()
        t1 = mktx(self.A, self.Apk, self.Ask, self.B, 10, 1)
        blk = Block(1, n.stored_root(), proposer_for(1, list(self.validators)), 0, [t1, t1])
        with self.assertRaises(ValueError): n.apply_block(blk)    # duplicate in block
        # replay across blocks: nonce already used
        n2 = self._node("n2")
        n2.apply_block(Block(1, n2.stored_root(), proposer_for(1, list(self.validators)), 0, [mktx(self.A,self.Apk,self.Ask,self.B,10,1)]))
        with self.assertRaises(StateError):
            n2.apply_block(Block(2, n2.stored_root(), proposer_for(2, list(self.validators)), 0, [mktx(self.A,self.Apk,self.Ask,self.B,10,1)]))
        n.close(); n2.close()

    # ---- unauthorized minting: transfers never increase supply; modules can't mint ----
    def test_no_unauthorized_mint(self):
        n = self._node(reward=50)
        s0 = n.state.supply()
        # block has a transfer (100) AND the permitted issuance (50): supply rises by EXACTLY
        # the issuance — the transfer mints nothing (conservation).
        n.apply_block(Block(1, n.stored_root(), proposer_for(1, list(self.validators)), 50,
                            [mktx(self.A, self.Apk, self.Ask, self.B, 100, 1)]))
        self.assertEqual(n.state.supply(), s0 + 50)            # +50 issuance only, NOT +150
        # a module CANNOT write account/supply keys — its view is prefix-scoped
        mods = ModuleRegistry(); mods.register("opt", 1)
        view = mods.view(n.state, "opt")
        view.put(b"x", b"1")
        # the module key is namespaced; account balances & supply are untouched
        self.assertTrue(n.state.t.get(b"mod:opt:x") == b"1")
        self.assertEqual(n.state.supply(), s0 + 50)
        n.close()

    # ---- invalid block: bad parent root / non-contiguous ----
    def test_invalid_block_structure(self):
        n = self._node()
        with self.assertRaises(ValueError):
            n.apply_block(Block(1, b"\x00"*48, proposer_for(1, list(self.validators)), 0, []))  # bad parent
        with self.assertRaises(ValueError):
            n.apply_block(Block(2, n.stored_root(), proposer_for(2, list(self.validators)), 0, []))  # skips height 1
        n.close()

    # ---- state-root mismatch (claimed != computed) rejected ----
    def test_root_mismatch_rejected(self):
        n = self._node()
        blk = Block(1, n.stored_root(), proposer_for(1, list(self.validators)), reward=0, txs=[])
        blk.new_root = b"\xff"*48                               # lie about the result
        with self.assertRaises(ValueError): n.apply_block(blk)
        self.assertEqual(n.height(), 0)
        n.close()

    # ---- restart safety (graceful) ----
    def test_restart(self):
        n = self._node()
        for h in range(1, 4):
            n.apply_block(Block(h, n.stored_root(), proposer_for(h, list(self.validators)), reward=0, txs=[]))
        root, height = n.stored_root(), n.height(); n.close()
        n2 = Node(os.path.join(self.dir, "n.db"), self.validators, reg, policy=FixedPolicy(0))
        self.assertEqual(n2.height(), height)
        self.assertEqual(n2.stored_root(), root)
        self.assertTrue(n2.recover_and_verify())
        n2.close()

    # ---- interrupted write rolls back to last complete block ----
    def test_interrupted_write(self):
        n = self._node(); n.apply_block(Block(1, n.stored_root(), proposer_for(1, list(self.validators)), reward=0, txs=[]))
        good_root = n.stored_root(); n.close()
        raw = sqlite3.connect(os.path.join(self.dir, "n.db"))
        raw.execute("PRAGMA journal_mode=WAL"); raw.execute("BEGIN")
        raw.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (b"acct:x", b"junk"))
        raw.execute("UPDATE meta SET v=? WHERE k='height'", (b"\x02",))
        raw.close()                                             # abrupt: no commit
        n2 = Node(os.path.join(self.dir, "n.db"), self.validators, reg, policy=FixedPolicy(0))
        self.assertEqual(n2.height(), 1)
        self.assertEqual(n2.stored_root(), good_root)
        self.assertTrue(n2.recover_and_verify())
        n2.close()

    # ---- snapshot recovery: a fresh node syncs from a verified snapshot ----
    def test_snapshot_recovery(self):
        n = self._node()
        for h in range(1, 4):
            n.apply_block(Block(h, n.stored_root(), proposer_for(h, list(self.validators)), reward=0,
                                txs=[mktx(self.A, self.Apk, self.Ask, self.B, 5, h)]))
        snap, root, height = n.snapshot(), n.stored_root(), n.height()
        n3 = Node.from_snapshot(os.path.join(self.dir, "n3.db"), self.validators, snap, height, root, reg)
        self.assertEqual(n3.stored_root(), root)               # synced node matches
        self.assertTrue(n3.recover_and_verify())
        n.close(); n3.close()

    # ---- partition then recovery: a lagging node catches up to the same root ----
    def test_partition_catchup(self):
        n1, n2 = self._node("n1"), self._node("n2")
        blocks = []
        for h in range(1, 5):
            prop = proposer_for(h, list(self.validators))
            b = Block(h, n1.stored_root(), prop, reward=0, txs=[mktx(self.A, self.Apk, self.Ask, self.B, 3, h)])
            n1.apply_block(b); blocks.append((b.height, b.proposer, b.reward, b.txs))
        # n2 was partitioned; now replays the same blocks and converges
        for (h, prop, reward, txs) in blocks:
            n2.apply_block(Block(h, n2.stored_root(), prop, reward=0, txs=txs))
        self.assertEqual(n1.stored_root(), n2.stored_root())
        n1.close(); n2.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
