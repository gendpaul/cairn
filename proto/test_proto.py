"""
proto.test_proto — automated correctness + security tests for the Phase III prototype.
Run:  python -m unittest proto.test_proto -v
ISOLATED PROTOTYPE. No networking, no production state.
"""
import os, tempfile, unittest
from . import codec, state as st
from .crypto_core import SuiteRegistry, Status, address
from .store import Store
from .ledger import Ledger, Record, sign_record, verify_record, demo_interpreter


class TestCrypto(unittest.TestCase):
    def setUp(self): self.reg = SuiteRegistry()

    def test_sign_verify_roundtrip(self):
        for sid in (0x0001, 0x0002, 0x0010):
            spec = self.reg.get(sid)
            pk, sk = spec.keygen()
            self.assertEqual(len(pk), spec.pk_len)
            sig = self.reg.sign(sid, "tx", sk, b"hello")
            self.assertTrue(self.reg.verify(sid, "tx", pk, b"hello", sig))

    def test_tamper_rejected(self):
        pk, sk = self.reg.get(0x0001).keygen()
        sig = self.reg.sign(0x0001, "tx", sk, b"pay 10")
        self.assertFalse(self.reg.verify(0x0001, "tx", pk, b"pay 20", sig))

    def test_cross_context_replay_rejected(self):
        pk, sk = self.reg.get(0x0001).keygen()
        sig = self.reg.sign(0x0001, "tx", sk, b"m")
        # same bytes, different domain -> must fail
        self.assertFalse(self.reg.verify(0x0001, "vote", pk, b"m", sig))

    def test_unknown_suite_rejected(self):
        with self.assertRaises(ValueError):
            self.reg.get(0xBEEF)

    def test_non_active_suite_cannot_sign(self):
        self.reg.set_status(0x0010, Status.DEPRECATED)
        pk, sk = self.reg.get(0x0010).keygen()
        with self.assertRaises(ValueError):
            self.reg.sign(0x0010, "tx", sk, b"m")   # deprecated = verify-only

    def test_retired_suite_verify_rejected(self):
        pk, sk = self.reg.get(0x0001).keygen()
        sig = self.reg.sign(0x0001, "tx", sk, b"m")
        self.reg.set_status(0x0001, Status.RETIRED)
        self.assertFalse(self.reg.verify(0x0001, "tx", pk, b"m", sig))

    def test_address_binds_suite(self):
        pk, _ = self.reg.get(0x0001).keygen()
        a = address(0x0001, pk)
        self.assertTrue(a.startswith("crn1q") and len(a) == 65)
        from .crypto_core import parse_address
        self.assertEqual(parse_address(a)[0], 0x0001, "the suite is inside the checksummed address")


class TestCodec(unittest.TestCase):
    def test_roundtrip(self):
        for x in [0, 1, 127, 128, 2**40, b"", b"\x00\xff", "cairn",
                  [1, b"x", "y"], {"b": 2, "a": 1, "z": [1, 2]}]:
            self.assertEqual(codec.decode(codec.encode(x)), x)

    def test_canonical_map_order(self):
        self.assertEqual(codec.encode({"a": 1, "b": 2}), codec.encode({"b": 2, "a": 1}))

    def test_trailing_bytes_rejected(self):
        with self.assertRaises(ValueError):
            codec.decode(codec.encode(1) + b"\x00")

    def test_bool_rejected(self):
        with self.assertRaises(TypeError):
            codec.encode(True)


class TestState(unittest.TestCase):
    def test_root_deterministic(self):
        a = {b"k2": b"v2", b"k1": b"v1"}
        b = {b"k1": b"v1", b"k2": b"v2"}
        self.assertEqual(st.merkle_root(a), st.merkle_root(b))

    def test_root_changes_on_value(self):
        self.assertNotEqual(st.merkle_root({b"k": b"v"}), st.merkle_root({b"k": b"w"}))

    def test_inclusion_proof(self):
        s = {f"k{i}".encode(): f"v{i}".encode() for i in range(17)}
        root = st.merkle_root(s)
        p = st.inclusion_proof(s, b"k7")
        self.assertTrue(st.verify_proof(root, b"k7", b"v7", p))
        self.assertFalse(st.verify_proof(root, b"k7", b"WRONG", p))


class TestStoreRecovery(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "s.db")

    def _apply_three(self, store):
        r1 = store.apply(1, b"r1", {b"a": b"1"})
        r2 = store.apply(2, b"r2", {b"b": b"2"})
        r3 = store.apply(3, b"r3", {b"a": b"9"})
        return r1, r2, r3

    def test_crash_recovery(self):
        s = Store(self.path)
        _, _, r3 = self._apply_three(s)
        h, root = s.height(), s.root()
        s.close()
        # simulate crash + restart
        s2 = Store(self.path)
        self.assertEqual(s2.height(), h)
        self.assertEqual(s2.root(), root)
        self.assertEqual(s2.get(b"a"), b"9")
        s2.close()

    def test_deterministic_replay(self):
        s = Store(self.path)
        self._apply_three(s)
        final_root = s.root(); entries = s.log_entries(); final_state = s.snapshot()
        s.close()
        # replay log into a FRESH store, recompute roots
        path2 = os.path.join(self.dir, "replay.db")
        s2 = Store(path2)
        # re-derive writes from the same records via a known mapping (prototype: re-apply raw)
        s2.apply(1, b"r1", {b"a": b"1"})
        s2.apply(2, b"r2", {b"b": b"2"})
        s2.apply(3, b"r3", {b"a": b"9"})
        self.assertEqual(s2.root(), final_root)
        self.assertEqual(s2.snapshot(), final_state)
        # per-step roots match the original log
        for (h, rec, root), (h2, rec2, root2) in zip(entries, s2.log_entries()):
            self.assertEqual(root, root2)
        s2.close()

    def test_noncontiguous_height_rejected(self):
        s = Store(self.path)
        s.apply(1, b"r", {b"a": b"1"})
        with self.assertRaises(ValueError):
            s.apply(3, b"r", {b"b": b"2"})
        s.close()


class TestLedger(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.reg = SuiteRegistry()
        self.store = Store(os.path.join(self.dir, "l.db"))
        self.led = Ledger(self.reg, self.store, demo_interpreter)
        self.pk, self.sk = self.reg.get(0x0001).keygen()

    def _rec(self, nonce, key, val):
        body = codec.encode({"nonce": nonce, "key": key, "val": val})
        return sign_record(self.reg, 0x0001, self.sk, self.pk, body)

    def test_submit_and_persist(self):
        self.led.submit(self._rec(1, b"color", b"blue"))
        sender = address(0x0001, self.pk)
        self.assertEqual(self.store.get(("reg:" + sender + ":").encode() + b"color"), b"blue")

    def test_replay_rejected(self):
        r = self._rec(1, b"k", b"v")
        self.led.submit(r)
        with self.assertRaises(ValueError):   # same nonce again
            self.led.submit(r)

    def test_tampered_record_rejected(self):
        r = self._rec(1, b"k", b"v")
        bad = Record(r.suite_id, r.pubkey, codec.encode({"nonce": 1, "key": b"k", "val": b"HACKED"}), r.signature)
        self.assertFalse(verify_record(self.reg, bad))
        with self.assertRaises(ValueError):
            self.led.submit(bad)

    def test_nonce_sequence(self):
        for n in (1, 2, 3):
            self.led.submit(self._rec(n, b"k", str(n).encode()))
        self.assertEqual(self.store.height(), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
