"""
proto.test_m1 — crash-recovery + SMT persistence validation (M1).
Separates (correction #3): graceful restart | interrupted write (abrupt) | corruption.
Run:  python -m unittest proto.test_m1 -v
"""
import os, sqlite3, tempfile, unittest
from .smt import SparseMerkleTree as SMT
from .blockstore import BlockStore


class TestSMTPersistence(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.path = os.path.join(self.dir, "bs.db")

    # ---- GRACEFUL restart: clean close() then reopen ----
    def test_graceful_restart(self):
        bs = BlockStore(self.path)
        bs.apply_block(1, {b"a": b"1", b"b": b"2"})
        bs.apply_block(2, {b"a": b"9"})
        h, root = bs.height(), bs.stored_root()
        bs.close()                                   # graceful
        bs2 = BlockStore(self.path)
        self.assertEqual(bs2.height(), h)
        self.assertEqual(bs2.smt.root(), root)       # SMT rebuilt from leaves matches
        self.assertTrue(bs2.recover_and_verify())
        bs2.close()

    # ---- ABRUPT termination / INTERRUPTED write: txn never commits ----
    def test_interrupted_write_rolls_back(self):
        bs = BlockStore(self.path)
        bs.apply_block(1, {b"a": b"1"})
        good_root = bs.stored_root(); bs.close()
        # simulate a crash mid-block: raw connection opens a txn, writes, never commits
        raw = sqlite3.connect(self.path)
        raw.execute("PRAGMA journal_mode=WAL")
        raw.execute("BEGIN")
        raw.execute("INSERT INTO leaves(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (b"a", b"CORRUPT"))
        raw.execute("UPDATE meta SET v=? WHERE k='height'", ((2).to_bytes(8, "big"),))
        raw.close()                                  # <-- abrupt: close without commit
        # reopen: must be back at block 1 (atomic rollback), not the partial block 2
        bs2 = BlockStore(self.path)
        self.assertEqual(bs2.height(), 1)
        self.assertEqual(bs2.stored_root(), good_root)
        self.assertEqual(bs2.smt.get(b"a"), b"1")    # NOT "CORRUPT"
        self.assertTrue(bs2.recover_and_verify())
        bs2.close()

    # ---- CORRUPTION: bit-rot in a committed leaf is DETECTED by root check ----
    def test_corruption_detected(self):
        bs = BlockStore(self.path)
        bs.apply_block(1, {b"a": b"1", b"b": b"2"})
        bs.close()
        # corrupt a leaf value directly in the DB file (simulated bit-rot)
        raw = sqlite3.connect(self.path)
        raw.execute("UPDATE leaves SET value=? WHERE key=?", (b"TAMPERED", b"a"))
        raw.commit(); raw.close()
        bs2 = BlockStore(self.path)
        # recomputed root from tampered leaves must NOT match the stored root
        self.assertFalse(bs2.recover_and_verify())
        bs2.close()

    # ---- deterministic replay across independent processes (same leaves -> same root) ----
    def test_cross_process_determinism(self):
        bs = BlockStore(self.path)
        for i in range(100):
            bs.apply_block(i + 1, {f"k{i}".encode(): f"v{i}".encode()})
        root = bs.stored_root(); leaves = dict(bs.db.execute("SELECT key,value FROM leaves"))
        bs.close()
        # independent rebuild in a fresh tree (simulating another node/process)
        other = SMT()
        for k, v in leaves.items():
            other.update(k, v)
        self.assertEqual(other.root(), root)

    # ---- malformed / oversized input protection ----
    def test_malformed_input_rejected(self):
        t = SMT()
        with self.assertRaises(ValueError): t.update(b"", b"x")        # empty key
        with self.assertRaises(ValueError): t.update(b"k", b"x" * (1 << 21))  # >1MiB value

    # ---- non-contiguous block rejected ----
    def test_noncontiguous_block(self):
        bs = BlockStore(self.path)
        bs.apply_block(1, {b"a": b"1"})
        with self.assertRaises(ValueError):
            bs.apply_block(3, {b"b": b"2"})
        bs.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
