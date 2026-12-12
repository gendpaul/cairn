"""
proto.test_guard_safety — double-sign-guard pruning & recovery safety (Phase IX §3, V-030).
Run: python -m proto.test_guard_safety

Verifies that bounding the guard's memory (prune) and recovering a validator (restart, snapshot
restore, DB restoration) cannot weaken historical signing safety. Also pins the ONE residual
hazard — a restore that drops the on-disk vote log — and shows set_floor() closes it.
"""
import os, tempfile, unittest
from .bft_net import DoubleSignGuard
from .bft import PREVOTE, PRECOMMIT


def _g(d, name="v.votes"):
    return DoubleSignGuard(os.path.join(d, name))


class TestGuardSafety(unittest.TestCase):
    def test_same_height_multistep_allowed(self):
        # prevote then precommit at the SAME height must both be allowed (different steps),
        # even though high_water == that height.
        d = tempfile.mkdtemp(); g = _g(d)
        self.assertTrue(g.can_sign(10, 0, PREVOTE, "B")); g.record(10, 0, PREVOTE, "B")
        self.assertTrue(g.can_sign(10, 0, PRECOMMIT, "B")); g.record(10, 0, PRECOMMIT, "B")
        self.assertTrue(g.can_sign(10, 1, PREVOTE, "C"))     # a later round at same height is fine

    def test_conflicting_same_slot_refused(self):
        d = tempfile.mkdtemp(); g = _g(d)
        g.record(5, 0, PREVOTE, "B")
        self.assertFalse(g.can_sign(5, 0, PREVOTE, "C"))     # conflicting value, same (h,r,s)
        self.assertTrue(g.can_sign(5, 0, PREVOTE, "B"))      # identical re-sign is idempotent-safe

    def test_restart_reloads_log_and_blocks_equivocation(self):
        d = tempfile.mkdtemp()
        g = _g(d); g.record(7, 0, PRECOMMIT, "B"); g.record(8, 0, PREVOTE, "X")
        del g
        g2 = _g(d)                                           # simulate crash + restart
        self.assertEqual(g2.high_water, 8)
        self.assertFalse(g2.can_sign(7, 0, PRECOMMIT, "C"), "must not equivocate across restart")
        self.assertTrue(g2.can_sign(9, 0, PREVOTE, "Y"), "forward progress still allowed")

    def test_prune_preserves_safety_below_watermark(self):
        d = tempfile.mkdtemp(); g = _g(d)
        for h in range(1, 300):
            g.record(h, 0, PRECOMMIT, f"B{h}")
        n_before = len(g.signed)
        g.prune(250)                                         # bound memory
        self.assertLess(len(g.signed), n_before)             # memory dropped
        self.assertEqual(g.high_water, 299)                  # watermark preserved
        # a pruned past height can STILL NOT be re-signed with a conflicting value
        self.assertFalse(g.can_sign(100, 0, PRECOMMIT, "EVIL"))
        # (it was pruned from the map, but h < high_water refuses it)
        self.assertTrue(g.can_sign(300, 0, PRECOMMIT, "ok"))  # new height still allowed

    def test_snapshot_restore_without_log_is_a_hazard_then_fixed(self):
        # ORIGINAL node signs up to height 100 (log at path A).
        dA = tempfile.mkdtemp(); gA = _g(dA)
        gA.record(100, 0, PRECOMMIT, "B100")
        self.assertEqual(gA.high_water, 100)

        # A snapshot/DB restore to a FRESH datadir B that does NOT carry the vote log starts with
        # an EMPTY guard: it has no memory of having signed height 100. This is the residual hazard.
        dB = tempfile.mkdtemp(); gB = _g(dB)
        self.assertEqual(gB.high_water, 0)
        self.assertTrue(gB.can_sign(100, 0, PRECOMMIT, "CONFLICT"),
                        "demonstrates the hazard: a log-less restore would permit equivocation")

        # MITIGATION: the operator re-establishes the watermark with the highest height the
        # identity could have signed (carried out-of-band / from the trusted checkpoint height).
        gB2 = _g(tempfile.mkdtemp())
        gB2.set_floor(100)
        self.assertFalse(gB2.can_sign(100, 0, PRECOMMIT, "CONFLICT"),
                         "set_floor closes the hazard: refuse signing at/below the restore floor")
        self.assertFalse(gB2.can_sign(50, 0, PREVOTE, "x"))  # anything at/below the floor refused
        self.assertTrue(gB2.can_sign(101, 0, PREVOTE, "ok"), "signing resumes strictly above floor")

    def test_floor_allows_forward_after_catchup(self):
        # after a restore with floor=H, once the node has synced above H it signs normally
        g = _g(tempfile.mkdtemp()); g.set_floor(500)
        self.assertFalse(g.can_sign(500, 0, PRECOMMIT, "a"))
        self.assertTrue(g.can_sign(501, 0, PRECOMMIT, "a"))
        g.record(501, 0, PRECOMMIT, "a")
        self.assertFalse(g.can_sign(501, 0, PRECOMMIT, "b"))  # still no equivocation above floor


if __name__ == "__main__":
    unittest.main(verbosity=2)
