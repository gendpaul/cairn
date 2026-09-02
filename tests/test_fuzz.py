"""A bounded property-based fuzz test — random hostile input must never break the
core invariants (full campaign lives in scripts/fuzz.py).

Run:  python -m unittest tests.test_fuzz
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from fuzz import Fuzzer


class TestFuzz(unittest.TestCase):
    def test_invariants_hold_under_hostile_input(self):
        # A few seeds, short runs — Fuzzer.run() asserts every invariant each block
        # (supply conservation, no negatives, cap, finality safety) and finishes with
        # a deterministic independent replay + full audit.
        for seed in (1, 7, 42):
            Fuzzer(seed).run(40)


if __name__ == "__main__":
    unittest.main()
