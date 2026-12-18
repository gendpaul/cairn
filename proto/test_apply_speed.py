"""
proto.test_apply_speed: faster block apply, with the same results.
Run: python -m proto.test_apply_speed

- the state tree's cached hashes give byte-identical roots: a fixed root computed by the previous
  code, and roots after every update (overwrites and new keys) against the reference
  SparseMerkleTree; proofs still verify;
- catching up commits once per reply: a 30-block run is ONE commit; another reader sees nothing of
  it until then, then all of it;
- a refused certificate inside a run keeps the blocks before it, durably;
- a write error inside a run keeps the blocks before it and nothing of the failing block: the
  database reopens at the last good height with a state that matches its root;
- a block's effect is applied once, from its checked trial: the synced node reaches the source
  chain's exact root (each block's root is checked as it applies);
- each block's id is computed once while catching up and handed on (the certificate store gets
  the ids of the blocks as verified); addresses of known keys come from a bounded memo and are
  the same as computed afresh.
"""
import hashlib, json, os, random, sqlite3, tempfile, unittest
from .jmt import JMT
from .smt import SparseMerkleTree
from .certstore import CertStore
from . import crypto_core as CC
from .crypto_core import SuiteRegistry
from .evidence import SUITE, block_id
from .p2p import block_from_dict
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .test_live_sync import _mk_vals, _build_chain
from . import finality

reg = SuiteRegistry()
POLICY = ScheduleGPolicy(sum(1_000_000 * PEB // 4 + 100 for _ in range(4)))
GOLDEN = ("31008f960afbd57b65514c0db00d8c77e145b40ab5c25c09fd2ddada9a20beba"
          "e6d82af1ca936fda47371e342372572c")      # proto/jmt.py before the caches, same updates


class TestTree(unittest.TestCase):
    def test_fixed_root_from_previous_code(self):
        t = JMT()
        for i in range(300):
            k = hashlib.sha256(b"k%d" % (i % 97)).digest()[: 1 + i % 32]
            t.update(k, hashlib.sha256(b"v%d" % i).digest()[: i % 40])
        self.assertEqual(t.root().hex(), GOLDEN)

    def test_every_root_matches_reference(self):
        for seed in range(5):
            r = random.Random(seed); a, ref = JMT(), SparseMerkleTree(); keys = []
            for n in range(300):
                if keys and r.random() < 0.6: k = r.choice(keys)
                else: k = r.randbytes(r.randint(1, 40)); keys.append(k)
                v = r.randbytes(r.randint(0, 64))
                a.update(k, v); ref.update(k, v)
                if n % (1 + seed) == 0:
                    self.assertEqual(a.root(), ref.root(), (seed, n))
            self.assertEqual(a.root(), ref.root())
            root = a.root()
            for k in keys[:15]:
                kind, val, sib = a.prove(k)
                self.assertEqual(kind, "inclusion"); self.assertTrue(JMT.verify(root, k, kind, val, sib))
            kind, val, sib = a.prove(b"absent key")
            self.assertEqual(kind, "non-inclusion"); self.assertTrue(JMT.verify(root, b"absent key", kind, val, sib))


class TestAddressMemo(unittest.TestCase):
    def test_same_addresses_and_bounded(self):
        keys = [reg.get(SUITE).keygen()[0] for _ in range(5)]
        fresh = [CC.address_from_hash(SUITE, hashlib.sha384(pk).digest()[:CC.ADDR_TRUNC]) for pk in keys]
        self.assertEqual([CC.address(SUITE, pk) for pk in keys], fresh)
        self.assertEqual([CC.address(SUITE, pk) for pk in keys], fresh, "from the memo")
        for i in range(CC._ADDR_MEMO_CAP + 10):
            CC.address(SUITE, i.to_bytes(8, "big"))
        self.assertLessEqual(len(CC._ADDR_MEMO), CC._ADDR_MEMO_CAP)
        self.assertEqual(CC.address(SUITE, keys[0]), fresh[0])


class TestBatchedCatchUp(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.vals = _mk_vals(4)
        cs_path, self.root, self.genesis, _gs, _a, _b = _build_chain(self.d, self.vals, 30, POLICY)
        self.cs = CertStore(cs_path)
        self.items = self.cs.get_range(1, 30)
        self.path = os.path.join(self.d, "j.db")
        self.nd = self._open(); self.nd.genesis(self.genesis)

    def _open(self):
        return Node(self.path, {v[0]: 100 for v in self.vals}, reg, policy=POLICY)

    def tearDown(self):
        self.cs.close()
        try: self.nd.close()
        except Exception: pass
        import shutil; shutil.rmtree(self.d, ignore_errors=True)

    def _disk_height(self):
        other = sqlite3.connect(self.path)
        try:
            from . import codec
            r = other.execute("SELECT v FROM meta WHERE k='height'").fetchone()
            return codec.decode(r[0]) if r else 0
        finally:
            other.close()

    def test_one_commit_per_run_and_exact_root(self):
        log = []
        self.nd.db.set_trace_callback(log.append)
        self.assertEqual(finality.sync_from_dicts(self.nd, self.items, reg), 30)
        self.nd.db.set_trace_callback(None)
        self.assertEqual(sum(1 for s in log if s.strip().upper() == "COMMIT"), 1, "one commit for 30 blocks")
        self.assertEqual(self.nd.height(), 30)
        self.assertEqual(self.nd.stored_root(), self.root, "each block applied once, same root")
        self.assertEqual(self._disk_height(), 30)

    def test_block_ids_computed_once_and_handed_on(self):
        ids = []; calls = []
        from . import consensus_min as CM
        real, real_cm = finality.block_id, CM.block_id
        finality.block_id = lambda b: calls.append(b.height) or real(b)
        CM.block_id = lambda b: calls.append(("again", b.height)) or real_cm(b)
        try:
            self.assertEqual(finality.sync_from_dicts(self.nd, self.items, reg, ids), 30)
        finally:
            finality.block_id, CM.block_id = real, real_cm
        self.assertEqual(calls, list(range(1, 31)), "once per block, not again when executing")
        self.assertEqual(ids, [(it["height"], block_id(block_from_dict(it["blk"]))) for it in self.items])
        self.assertEqual(self.nd.stored_root(), self.root)

    def test_nothing_visible_until_the_run_commits(self):
        with self.nd.batch():
            self.assertEqual(finality.sync_from_dicts(self.nd, self.items[:10], reg), 10)
            self.assertEqual(self.nd.height(), 10)
            self.assertEqual(self._disk_height(), 0)
        self.assertEqual(self._disk_height(), 10)

    def test_refused_certificate_keeps_what_came_before(self):
        bad = json.loads(json.dumps(self.items))
        for v in bad[11]["cert"]: v["sig"] = "00" + v["sig"][2:]
        self.assertEqual(finality.sync_from_dicts(self.nd, bad, reg), 11)
        self.nd.close(); self.nd = self._open()
        self.assertEqual(self.nd.height(), 11)
        self.assertTrue(self.nd.recover_and_verify())

    def test_write_error_keeps_earlier_blocks_and_none_of_the_failing_one(self):
        real = Node._write_block
        def failing(cur, dirty, height, root, vset_hist, final):
            if height == 6:
                for k, v in dirty.items():                 # part of the block is written, then the disk fails
                    cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) "
                                "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
                raise sqlite3.OperationalError("database or disk is full")
            return real(cur, dirty, height, root, vset_hist, final)
        self.nd._write_block = failing
        with self.assertRaises(sqlite3.OperationalError):
            finality.sync_from_dicts(self.nd, self.items, reg)
        self.nd.close(); self.nd = self._open()
        self.assertEqual(self.nd.height(), 5)
        self.assertTrue(self.nd.recover_and_verify(), "no part of block 6 on disk")
        self.assertEqual(finality.sync_from_dicts(self.nd, self.items[5:], reg), 25)
        self.assertEqual(self.nd.stored_root(), self.root)


if __name__ == "__main__":
    unittest.main(verbosity=2)
