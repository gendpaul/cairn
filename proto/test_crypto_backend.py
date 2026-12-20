"""
proto.test_crypto_backend -- the liboqs signing backend (V-018).

  - liboqs is loaded, new enough, and reports the standard FIPS 204/205/203 sizes
  - SuiteRegistry signs and verifies ML-DSA-44 through liboqs, and crypto_core never imports pqcrypto
  - cross-verification with the previous backend (pqcrypto 1.0.0) in both directions, with keys
    made by either library (skipped when pqcrypto is not installed)
  - NIST ACVP vectors (keyGen, sigGen deterministic + hedged, sigVer) for ML-DSA-44/65 when the
    vector files are present (CAIRN_ACVP_DIR or audit/acvp_vectors; see
    audit/pq_bench/acvp_conformance.py for where they come from)
  - ML-KEM-768 wrappers

Run: python -m proto.test_crypto_backend
"""
import ctypes
import json
import os
import random
import subprocess
import sys
import unittest

from proto import crypto_core as cc
from proto import pq_backend as pb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = pb.liboqs()
PQ = pb.pqcrypto_or_none()
N_CROSS = int(os.environ.get("CAIRN_CROSS_N", "200"))


def _msgs(n, seed):
    r = random.Random(seed)
    out = [b"", b"\x00", bytes(range(256))]
    while len(out) < n:
        out.append(r.randbytes(r.choice((1, 32, 64, 200, 1000, r.randrange(0, 5000)))))
    return out


class TestLiboqsBackend(unittest.TestCase):
    def test_version_and_path(self):
        self.assertGreaterEqual(pb._parse_version(LIB.version), pb.LIBOQS_MIN_VERSION)
        self.assertTrue(cc.BACKEND_NAME.startswith("liboqs "))

    def test_sizes(self):
        for alg, (pk_len, sk_len, sig_len) in pb.SIG_SIZES.items():
            pk, sk = LIB.keygen(alg)
            self.assertEqual((len(pk), len(sk)), (pk_len, sk_len), alg)
            self.assertEqual(len(LIB.sign(alg, sk, b"m")), sig_len, alg)
        self.assertEqual(pb.SIG_SIZES[pb.ML_DSA_44], (1312, 2560, 2420))

    def test_roundtrip_and_rejections(self):
        pk, sk = LIB.keygen(pb.ML_DSA_44)
        sig = LIB.sign(pb.ML_DSA_44, sk, b"hello")
        self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, b"hello", sig))
        self.assertFalse(LIB.verify(pb.ML_DSA_44, pk, b"hellO", sig))
        bad = bytearray(sig); bad[100] ^= 1
        self.assertFalse(LIB.verify(pb.ML_DSA_44, pk, b"hello", bytes(bad)))
        pk2, _ = LIB.keygen(pb.ML_DSA_44)
        self.assertFalse(LIB.verify(pb.ML_DSA_44, pk2, b"hello", sig))
        # wrong lengths never reach native code
        self.assertFalse(LIB.verify(pb.ML_DSA_44, pk[:-1], b"hello", sig))
        self.assertFalse(LIB.verify(pb.ML_DSA_44, pk, b"hello", sig + b"\x00"))
        with self.assertRaises(ValueError):
            LIB.sign(pb.ML_DSA_44, sk[:-1], b"x")

    def test_hedged_signing(self):
        # liboqs ML-DSA signs in the default "hedged" mode (fresh randomness per signature):
        # two signatures of one message differ, and both verify.
        pk, sk = LIB.keygen(pb.ML_DSA_44)
        a, b = LIB.sign(pb.ML_DSA_44, sk, b"m"), LIB.sign(pb.ML_DSA_44, sk, b"m")
        self.assertNotEqual(a, b)
        self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, b"m", a))
        self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, b"m", b))

    def test_plain_sign_is_empty_context(self):
        # OQS_SIG_sign is FIPS 204 ML-DSA.Sign with an empty context string: the bytes signed are
        # exactly the bytes crypto_core passes in (its own domain prefix + message).
        pk, sk = LIB.keygen(pb.ML_DSA_44)
        s1 = LIB.sign(pb.ML_DSA_44, sk, b"m")
        self.assertTrue(LIB.verify_ctx(pb.ML_DSA_44, pk, b"m", s1, b""))
        self.assertFalse(LIB.verify_ctx(pb.ML_DSA_44, pk, b"m", s1, b"x"))
        s2 = LIB.sign_ctx(pb.ML_DSA_44, sk, b"m", b"")
        self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, b"m", s2))

    def test_threads(self):
        # several threads signing and verifying at once (bft_net verifies from worker threads)
        import concurrent.futures as cf
        pk, sk = LIB.keygen(pb.ML_DSA_44)
        def job(i):
            m = i.to_bytes(4, "big") * 10
            s = LIB.sign(pb.ML_DSA_44, sk, m)
            return LIB.verify(pb.ML_DSA_44, pk, m, s) and not LIB.verify(pb.ML_DSA_44, pk, m + b"x", s)
        with cf.ThreadPoolExecutor(4) as ex:
            self.assertTrue(all(ex.map(job, range(200))))


class TestRegistryUsesLiboqs(unittest.TestCase):
    def test_suites_are_liboqs(self):
        reg = cc.SuiteRegistry()
        for sid in (0x0001, 0x0002, 0x0010):
            self.assertEqual(reg.get(sid).backend, "liboqs")
        spec = reg.get(0x0001)
        self.assertEqual((spec.pk_len, spec.sig_len), (1312, 2420))
        reg.set_status(0x0001, cc.Status.DEPRECATED)
        self.assertEqual(reg.get(0x0001).backend, "liboqs")

    def test_registry_signs_with_liboqs(self):
        # A registry signature is a plain liboqs ML-DSA-44 signature of the domain-prefixed bytes.
        reg = cc.SuiteRegistry()
        pk, sk = reg.get(1).keygen()
        sig = reg.sign(1, "tx", sk, b"body")
        self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, reg._domain_msg("tx", 1, b"body"), sig))
        self.assertTrue(reg.verify(1, "tx", pk, b"body", sig))
        self.assertFalse(reg.verify(1, "vote", pk, b"body", sig))

    def test_release_path_never_imports_pqcrypto(self):
        code = ("import sys; import proto.crypto_core, proto.consensus_min, proto.wallet_core; "
                "print('pqcrypto' in sys.modules or any(m.startswith('pqcrypto') for m in sys.modules))")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(out.stdout.strip(), "False")

    def test_missing_library_fails_loudly(self):
        code = "import proto.crypto_core"
        env = dict(os.environ, CAIRN_LIBOQS="/nonexistent/liboqs.so")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                             text=True, env=env)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("liboqs", out.stderr)
        self.assertIn("BackendUnavailable", out.stderr)


@unittest.skipIf(PQ is None, "pqcrypto not installed (optional cross-check)")
class TestCrossVerifyPqcrypto(unittest.TestCase):
    """liboqs and the previous backend accept each other's keys and signatures."""

    def _cross(self, alg, n, seed):
        msgs = _msgs(n, seed)
        lk = LIB.keygen(alg)
        pk_ = PQ.keygen(alg)
        for m in msgs:
            # liboqs key, liboqs signs -> pqcrypto verifies
            s = LIB.sign(alg, lk[1], m)
            self.assertTrue(PQ.verify(alg, lk[0], m, s))
            # pqcrypto key, pqcrypto signs -> liboqs verifies
            s = PQ.sign(alg, pk_[1], m)
            self.assertTrue(LIB.verify(alg, pk_[0], m, s))
            # a secret key made by pqcrypto (old key files) signs with liboqs -> both verify
            s = LIB.sign(alg, pk_[1], m)
            self.assertTrue(LIB.verify(alg, pk_[0], m, s) and PQ.verify(alg, pk_[0], m, s))
            # a liboqs secret key signs with pqcrypto -> liboqs verifies
            s = PQ.sign(alg, lk[1], m)
            self.assertTrue(LIB.verify(alg, lk[0], m, s))
            # both reject a changed message
            self.assertFalse(PQ.verify(alg, lk[0], m + b"!", LIB.sign(alg, lk[1], m)))
            self.assertFalse(LIB.verify(alg, pk_[0], m + b"!", PQ.sign(alg, pk_[1], m)))
        return len(msgs)

    def test_ml_dsa_44(self):
        self._cross(pb.ML_DSA_44, N_CROSS, 44)

    def test_ml_dsa_44_many_keys(self):
        r = random.Random(7)
        for _ in range(max(20, N_CROSS // 5)):
            m = r.randbytes(r.randrange(0, 300))
            pk, sk = PQ.keygen(pb.ML_DSA_44)
            self.assertTrue(PQ.verify(pb.ML_DSA_44, pk, m, LIB.sign(pb.ML_DSA_44, sk, m)))
            pk, sk = LIB.keygen(pb.ML_DSA_44)
            self.assertTrue(LIB.verify(pb.ML_DSA_44, pk, m, PQ.sign(pb.ML_DSA_44, sk, m)))

    def test_ml_dsa_65(self):
        self._cross(pb.ML_DSA_65, max(10, N_CROSS // 10), 65)

    def test_slh_dsa(self):
        self._cross(pb.SLH_DSA_SHA2_128S, 2, 128)

    def test_registry_old_signatures_still_verify(self):
        # A transaction/vote signed before the switch (pqcrypto over the same domain-prefixed
        # preimage) verifies through the new registry, and the reverse.
        reg = cc.SuiteRegistry()
        pk, sk = PQ.keygen(pb.ML_DSA_44)
        for ctx in ("tx", "vote", "p2p", "peer", "keycheck"):
            body = os.urandom(150)
            old = PQ.sign(pb.ML_DSA_44, sk, reg._domain_msg(ctx, 1, body))
            self.assertTrue(reg.verify(1, ctx, pk, body, old))
            new = reg.sign(1, ctx, sk, body)
            self.assertTrue(PQ.verify(pb.ML_DSA_44, pk, reg._domain_msg(ctx, 1, body), new))
        self.assertEqual(cc.address(1, pk), cc.address(1, pk))

    def test_malformed_verdicts_agree(self):
        # Nodes on the old and the new library must give the SAME verdict on a damaged signature,
        # or a mixed network could split. Mutate valid signatures (anywhere, c~, z, hint bytes,
        # hint counts) and compare verdicts.
        r = random.Random(1204)
        A = pb.ML_DSA_44
        keys = [LIB.keygen(A), PQ.keygen(A)]
        hs = 32 + 2304                      # hint section of an ML-DSA-44 signature (84 bytes)
        for i in range(max(400, N_CROSS * 2)):
            pk, sk = keys[i % 2]
            m = r.randbytes(r.randrange(0, 200))
            s = bytearray(LIB.sign(A, sk, m) if i % 3 else PQ.sign(A, sk, m))
            orig = bytes(s)
            k = i % 5
            if k == 0: s[r.randrange(len(s))] ^= 1 << r.randrange(8)
            elif k == 1: s[r.randrange(32)] ^= 1 << r.randrange(8)
            elif k == 2: s[32 + r.randrange(2304)] = 0xFF
            elif k == 3: s[hs + r.randrange(80)] = r.randrange(256)
            else: s[hs + 80 + r.randrange(4)] = r.choice((0, 80, 81, 255))
            a, b = LIB.verify(A, pk, m, bytes(s)), PQ.verify(A, pk, m, bytes(s))
            self.assertEqual(a, b, (i, k))
            if a:
                self.assertEqual(bytes(s), orig)    # only an unchanged signature may still verify

    def test_kem_cross(self):
        from pqcrypto.kem import ml_kem_768 as K
        pk, sk = cc.kem_keygen()
        ct, ss = K.encaps(pk)
        self.assertEqual(cc.kem_decaps(sk, ct), ss)
        pk2, sk2 = K.keygen()
        ct2, ss2 = cc.kem_encaps(pk2)
        self.assertEqual(K.decaps(sk2, ct2), ss2)


def _acvp_dir():
    for d in (os.environ.get("CAIRN_ACVP_DIR"), os.path.join(ROOT, "audit", "acvp_vectors")):
        if d and os.path.exists(os.path.join(d, "sigver_expected.json")):
            return d
    return None


ACVP = _acvp_dir()


class _InjectRandom:
    """Feeds fixed bytes to liboqs's randombytes (ACVP keyGen seed / sigGen rnd). Test only:
    the release code always uses the system source."""
    def __init__(self):
        self.lib = LIB.lib
        self.lib.OQS_randombytes_custom_algorithm.restype = None
        self.lib.OQS_randombytes_switch_algorithm.restype = ctypes.c_int
        self.lib.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
        self.queue = b""
        CB = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
        self.cb = CB(self._fill)
        self.lib.OQS_randombytes_custom_algorithm.argtypes = [CB]

    def _fill(self, buf, n):
        assert len(self.queue) >= n, "liboqs asked for more randomness than the vector supplies"
        chunk, self.queue = self.queue[:n], self.queue[n:]
        ctypes.memmove(buf, chunk, n)

    def __enter__(self):
        self.lib.OQS_randombytes_custom_algorithm(self.cb)
        return self

    def __exit__(self, *a):
        assert self.lib.OQS_randombytes_switch_algorithm(b"system") == 0


@unittest.skipIf(ACVP is None, "ACVP vector files not present (set CAIRN_ACVP_DIR)")
class TestACVP(unittest.TestCase):
    ALGS = {"ML-DSA-44": pb.ML_DSA_44, "ML-DSA-65": pb.ML_DSA_65}

    @staticmethod
    def _load(name):
        with open(os.path.join(ACVP, name + ".json")) as f:
            return json.load(f)

    @staticmethod
    def _exp(e):
        return {t["tcId"]: t for g in e["testGroups"] for t in g["tests"]}

    def test_keygen(self):
        p, exp = self._load("keygen_prompt"), self._exp(self._load("keygen_expected"))
        n = 0
        with _InjectRandom() as rnd:
            for g in p["testGroups"]:
                alg = self.ALGS.get(g["parameterSet"])
                if alg is None:
                    continue
                for t in g["tests"]:
                    rnd.queue = bytes.fromhex(t["seed"])
                    pk, sk = LIB.keygen(alg)
                    self.assertEqual(rnd.queue, b"")
                    self.assertEqual(pk.hex(), exp[t["tcId"]]["pk"].lower(), t["tcId"])
                    self.assertEqual(sk.hex(), exp[t["tcId"]]["sk"].lower(), t["tcId"])
                    n += 1
        self.assertEqual(n, 50)
        print(f"\n  ACVP keyGen ML-DSA-44/65: {n}/{n} match", file=sys.stderr)

    def test_siggen_pure_external(self):
        p, exp = self._load("siggen_prompt"), self._exp(self._load("siggen_expected"))
        n = {True: 0, False: 0}
        with _InjectRandom() as rnd:
            for g in p["testGroups"]:
                alg = self.ALGS.get(g["parameterSet"])
                if alg is None or g.get("preHash") != "pure" or g.get("signatureInterface") != "external":
                    continue
                det = bool(g["deterministic"])
                for t in g["tests"]:
                    rnd.queue = bytes(32) if det else bytes.fromhex(t["rnd"])
                    sig = LIB.sign_ctx(alg, bytes.fromhex(t["sk"]), bytes.fromhex(t["message"]),
                                       bytes.fromhex(t.get("context") or ""))
                    self.assertEqual(rnd.queue, b"")
                    self.assertEqual(sig.hex(), exp[t["tcId"]]["signature"].lower(), t["tcId"])
                    n[det] += 1
        self.assertEqual((n[True], n[False]), (30, 30))
        print(f"\n  ACVP sigGen ML-DSA-44/65 pure: deterministic {n[True]}/30, hedged {n[False]}/30 match",
              file=sys.stderr)

    def test_sigver_pure_external(self):
        p, exp = self._load("sigver_prompt"), self._exp(self._load("sigver_expected"))
        n = good = bad = 0
        for g in p["testGroups"]:
            alg = self.ALGS.get(g["parameterSet"])
            if alg is None or g.get("preHash") != "pure" or g.get("signatureInterface") != "external":
                continue
            for t in g["tests"]:
                pk = bytes.fromhex(t.get("pk") or g.get("pk"))
                res = LIB.verify_ctx(alg, pk, bytes.fromhex(t["message"]),
                                     bytes.fromhex(t["signature"]),
                                     bytes.fromhex(t.get("context") or ""))
                want = bool(exp[t["tcId"]]["testPassed"])
                self.assertEqual(res, want, t["tcId"])
                n += 1; good += want; bad += not want
        self.assertEqual(n, 30)
        print(f"\n  ACVP sigVer ML-DSA-44/65 pure: {n}/{n} agree ({good} valid, {bad} invalid)",
              file=sys.stderr)


class TestKEM(unittest.TestCase):
    def test_roundtrip_and_sizes(self):
        pk, sk = cc.kem_keygen()
        self.assertEqual((len(pk), len(sk)), (cc.KEM_PK_LEN, cc.KEM_SK_LEN))
        ct, ss = cc.kem_encaps(pk)
        self.assertEqual((len(ct), len(ss)), (cc.KEM_CT_LEN, cc.KEM_SS_LEN))
        self.assertEqual(cc.kem_decaps(sk, ct), ss)
        ct2, ss2 = cc.kem_encaps(pk)
        self.assertNotEqual(ss, ss2)

    def test_tampered_ciphertext_gives_other_secret(self):
        pk, sk = cc.kem_keygen()
        ct, ss = cc.kem_encaps(pk)
        bad = bytearray(ct); bad[0] ^= 1
        self.assertNotEqual(cc.kem_decaps(sk, bytes(bad)), ss)

    def test_bad_lengths(self):
        pk, sk = cc.kem_keygen()
        ct, _ = cc.kem_encaps(pk)
        with self.assertRaises(ValueError):
            cc.kem_encaps(pk[:-1])
        with self.assertRaises(ValueError):
            cc.kem_decaps(sk, ct[:-1])
        with self.assertRaises(ValueError):
            cc.kem_decaps(sk[:-1], ct)

    def test_invalid_public_key_rejected(self):
        # FIPS 203 encapsulation-key check: coefficients must be < q (3329). All-0xFF bytes encode
        # coefficients of 4095, which liboqs must refuse.
        with self.assertRaises(ValueError):
            cc.kem_encaps(b"\xff" * cc.KEM_PK_LEN)


if __name__ == "__main__":
    unittest.main(verbosity=2)
