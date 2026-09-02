"""Unit tests for the ECVRF (edwards25519) used by the randomness beacon.

Run:  python -m unittest tests.test_vrf
"""

import unittest

from cairn import crypto, vrf


class TestVRF(unittest.TestCase):
    def test_curve_matches_ed25519(self):
        # The VRF public key must equal the standard Ed25519 public key — this
        # validates the entire edwards25519 implementation.
        for _ in range(5):
            priv, pub = crypto.generate_keypair()
            derived = vrf.point_compress(vrf.public_point_from_seed(priv)).hex()
            self.assertEqual(derived, pub)

    def test_prove_verify_roundtrip(self):
        priv, pub = crypto.generate_keypair()
        beta, proof = vrf.prove(priv, b"input-alpha")
        self.assertEqual(vrf.verify(pub, b"input-alpha", proof), beta)

    def test_output_is_deterministic(self):
        priv, _ = crypto.generate_keypair()
        b1, p1 = vrf.prove(priv, b"x")
        b2, p2 = vrf.prove(priv, b"x")
        self.assertEqual(b1, b2)
        self.assertEqual(p1, p2)

    def test_beta_from_proof_matches(self):
        priv, _ = crypto.generate_keypair()
        beta, proof = vrf.prove(priv, b"y")
        self.assertEqual(vrf.beta_from_proof(proof), beta)

    def test_wrong_input_fails(self):
        priv, pub = crypto.generate_keypair()
        _, proof = vrf.prove(priv, b"a")
        self.assertIsNone(vrf.verify(pub, b"b", proof))

    def test_wrong_key_fails(self):
        priv, _ = crypto.generate_keypair()
        _, other_pub = crypto.generate_keypair()
        _, proof = vrf.prove(priv, b"a")
        self.assertIsNone(vrf.verify(other_pub, b"a", proof))

    def test_tampered_proof_fails(self):
        priv, pub = crypto.generate_keypair()
        _, proof = vrf.prove(priv, b"a")
        # Flip the last byte to a guaranteed-different value (avoid a no-op tamper).
        last = proof[-2:]
        tampered = proof[:-2] + ("00" if last != "00" else "01")
        self.assertIsNone(vrf.verify(pub, b"a", tampered))
        self.assertIsNone(vrf.verify(pub, b"a", "00" * 96))

    def test_rejects_low_order_gamma(self):
        # A proof whose Gamma is the identity point must be rejected (subgroup check).
        priv, pub = crypto.generate_keypair()
        identity_gamma = vrf.point_compress(vrf.IDENTITY).hex()
        forged = identity_gamma + "00" * 64
        self.assertIsNone(vrf.verify(pub, b"a", forged))

    def test_subgroup_helper(self):
        # The base point and derived pubkeys are in the prime-order subgroup.
        self.assertTrue(vrf.in_prime_subgroup(vrf.B))
        priv, _ = crypto.generate_keypair()
        self.assertTrue(vrf.in_prime_subgroup(vrf.public_point_from_seed(priv)))

    def test_different_inputs_differ(self):
        priv, _ = crypto.generate_keypair()
        b1, _ = vrf.prove(priv, b"input-1")
        b2, _ = vrf.prove(priv, b"input-2")
        self.assertNotEqual(b1, b2)

    def test_output_unpredictable_without_key(self):
        # Different keys on the same input give different outputs (can't predict
        # another steward's beacon contribution).
        outs = set()
        for _ in range(5):
            priv, _ = crypto.generate_keypair()
            b, _ = vrf.prove(priv, b"same-input")
            outs.add(b)
        self.assertEqual(len(outs), 5)


if __name__ == "__main__":
    unittest.main()
