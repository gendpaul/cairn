"""Cairn — a reference implementation of a new Layer-1 blockchain.

Cairn is built around a novel consensus mechanism, Proof of Stewardship (PoSt),
and a native token, CRN. See WHITEPAPER.md for the full concept.

This package is a *reference / prototype* implementation intended to prove the
design runs end to end. It is deliberately single-process and uses floating
point for stewardship weights; a production chain would use deterministic
integer math and real peer-to-peer networking. Those simplifications are called
out in the code where they occur.
"""

__version__ = "0.1.0"
COIN = "CRN"
PEBBLES_PER_CRN = 100_000_000  # smallest unit: a "pebble". Pebbles make a cairn.
