"""Unit tests for Cairn's primitives: crypto, transactions, consensus, identity.

Run from the repo root:  python -m unittest discover -s tests
"""

import unittest

from cairn import PEBBLES_PER_CRN, consensus, crypto
from cairn import transaction as txmod
from cairn.identity import ValidatorRegistry, Attester, REQUIRED_ATTESTERS


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return priv, pub, crypto.address_from_public_key(pub)


class TestCrypto(unittest.TestCase):
    def test_keypair_and_address(self):
        priv, pub, addr = wallet()
        self.assertEqual(crypto.public_key_hex(priv), pub)
        self.assertTrue(addr.startswith("crn1"))
        self.assertTrue(crypto.is_valid_address(addr))

    def test_sign_and_verify(self):
        priv, pub, _ = wallet()
        sig = crypto.sign(priv, b"hello")
        self.assertTrue(crypto.verify(pub, sig, b"hello"))
        self.assertFalse(crypto.verify(pub, sig, b"tampered"))

    def test_signature_deterministic(self):
        priv, _, _ = wallet()
        self.assertEqual(crypto.sign(priv, b"x"), crypto.sign(priv, b"x"))

    def test_bad_address_rejected(self):
        self.assertFalse(crypto.is_valid_address("crn1xyz"))
        self.assertFalse(crypto.is_valid_address("nope"))


class TestTransactions(unittest.TestCase):
    def test_transfer_signature(self):
        priv, pub, _ = wallet()
        _, _, to = wallet()
        tx = txmod.new_transfer(pub, to, C(10), C(1), 0).sign(priv)
        self.assertTrue(tx.is_structurally_valid())

    def test_tampered_amount_fails(self):
        priv, pub, _ = wallet()
        _, _, to = wallet()
        tx = txmod.new_transfer(pub, to, C(10), C(1), 0).sign(priv)
        tx.amount = C(999)                       # tamper after signing
        self.assertFalse(tx.is_signature_valid())

    def test_wrong_key_cannot_sign(self):
        priv1, pub1, _ = wallet()
        priv2, _, _ = wallet()
        _, _, to = wallet()
        tx = txmod.new_transfer(pub1, to, C(1), C(0), 0)
        with self.assertRaises(ValueError):
            tx.sign(priv2)                       # key doesn't match sender_pub

    def test_txid_stable(self):
        priv, pub, _ = wallet()
        _, _, to = wallet()
        tx = txmod.new_transfer(pub, to, C(1), C(0), 0).sign(priv)
        self.assertEqual(tx.txid, txmod.Transaction.from_dict(tx.to_dict()).txid)


class TestConsensusMath(unittest.TestCase):
    def test_score_is_integer(self):
        self.assertIsInstance(consensus.stewardship_score(C(2500), 3, 1000), int)

    def test_below_min_stake_scores_zero(self):
        self.assertEqual(consensus.stewardship_score(C(50), 0, 1000), 0)

    def test_zero_personhood_scores_zero(self):
        self.assertEqual(consensus.stewardship_score(C(5000), 0, 0), 0)

    def test_sqrt_is_concave_anti_whale(self):
        small = consensus.stewardship_score(C(2500), 0, 1000)
        big = consensus.stewardship_score(C(10000), 0, 1000)   # 4x stake
        self.assertLess(big, 4 * small)                        # < 4x weight
        self.assertGreater(big, small)

    def test_contribution_bonus_caps(self):
        self.assertEqual(consensus.contribution_bonus_milli(1000), 1000)  # capped at +100%
        self.assertEqual(consensus.contribution_bonus_milli(1), 20)

    def test_influence_cap_bounds_whale(self):
        views = [
            consensus.StewardView("whale", C(100000), 0, 1000),
            consensus.StewardView("a", C(2500), 0, 1000),
            consensus.StewardView("b", C(2500), 0, 1000),
            consensus.StewardView("c", C(2500), 0, 1000),
        ]
        w = consensus.effective_weights(views, 300)
        self.assertLessEqual(w[0] / sum(w), 0.301)             # capped at ~30%

    def test_election_deterministic(self):
        views = [consensus.StewardView(a, C(3000), 0, 1000) for a in ("a", "b", "c")]
        seed = "deadbeef" * 8
        self.assertEqual(consensus.elect_leader(views, seed),
                         consensus.elect_leader(views, seed))

    def test_election_round_changes_seed(self):
        # Different rounds generally pick from the same set but via a different seed.
        views = [consensus.StewardView(a, C(3000), 0, 1000) for a in ("a", "b", "c")]
        seeds = {consensus.election_seed("beacon", r) for r in range(5)}
        self.assertEqual(len(seeds), 5)                        # all distinct

    def test_no_stewards_returns_none(self):
        self.assertIsNone(consensus.elect_leader([], "abc"))


class TestIdentity(unittest.TestCase):
    def test_unattested_is_zero(self):
        reg = ValidatorRegistry()
        _, _, addr = wallet()
        self.assertEqual(reg.personhood_milli(addr), 0)

    def test_genesis_verified_is_full(self):
        reg = ValidatorRegistry()
        _, _, addr = wallet()
        reg.verify_genesis(addr)
        self.assertEqual(reg.personhood_milli(addr), 1000)

    def test_attestations_build_personhood(self):
        reg = ValidatorRegistry()
        _, _, addr = wallet()
        ats = [Attester.create() for _ in range(REQUIRED_ATTESTERS)]
        for at in ats:
            reg.add_trusted_attester(at.pub)
            reg.record_attestation(at.pub, addr)
        self.assertEqual(reg.personhood_milli(addr), 1000)

    def test_untrusted_attester_rejected(self):
        reg = ValidatorRegistry()
        _, _, addr = wallet()
        rogue = Attester.create()                              # not added as trusted
        ok, _ = reg.record_attestation(rogue.pub, addr)
        self.assertFalse(ok)
        self.assertEqual(reg.personhood_milli(addr), 0)

    def test_splitting_does_not_beat_identity(self):
        # Without personhood, splitting wins; with a zero-personhood gate it loses.
        whole = consensus.stewardship_score(C(90000), 0, 1000)
        split = 30 * consensus.stewardship_score(C(3000), 0, 0)   # clones unattested
        self.assertEqual(split, 0)
        self.assertGreater(whole, split)


if __name__ == "__main__":
    unittest.main()
