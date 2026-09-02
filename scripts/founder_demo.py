"""Founder allocation model: a founding steward + a vested grant.

Shows how the founder starts receiving an allocation:
  - a bonded stake makes them a founding steward, EARNING block rewards + the
    commons dividend from block 0 (immediately spendable), and
  - a founder grant that is locked at genesis and VESTS linearly over time, so it
    can't be dumped on day one.

Run:  python scripts/founder_demo.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto
from cairn.blockchain import Blockchain, GenesisAllocation


def C(n): return int(round(n * PEBBLES_PER_CRN))
def crn(p): return f"{p / PEBBLES_PER_CRN:,.2f}"
def W():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


VEST_BLOCKS = 20   # short, for the demo; a real grant might vest over years of blocks


def main():
    print("=" * 64)
    print("CAIRN — FOUNDER ALLOCATION (founding steward + vested grant)")
    print("=" * 64)

    founder = W()
    cofounders = [W() for _ in range(2)]   # other founding stewards, for liveness

    allocs = [
        # Founder: a vested grant of 1,000 CRN (locked, vesting over VEST_BLOCKS)
        # PLUS a bonded stake of 3,000 CRN that makes them a founding steward.
        GenesisAllocation(founder["addr"], balance=C(1000), stake=C(3000),
                          pub=founder["pub"], vest_blocks=VEST_BLOCKS),
    ]
    for cf in cofounders:
        allocs.append(GenesisAllocation(cf["addr"], balance=C(500), stake=C(3000), pub=cf["pub"]))

    chain = Blockchain(allocs)
    keys = {w["addr"]: w["priv"] for w in [founder] + cofounders}

    def report(label):
        h = chain.height
        acct = chain.state.account(founder["addr"])
        locked = chain.state.locked_of(founder["addr"], h)
        spend = chain.state.spendable_of(founder["addr"], h)
        print(f"  {label:<22} height {h:>2} | balance {crn(acct.balance):>9} CRN | "
              f"locked {crn(locked):>8} | spendable {crn(spend):>9} | stake {crn(acct.stake)}")

    print(f"\nFounder address: {founder['addr']}")
    print(f"Grant: 1,000 CRN vesting over {VEST_BLOCKS} blocks; stake: 3,000 CRN (steward)\n")
    report("At genesis")

    print("\nProducing blocks (founder earns steward rewards; grant vests):")
    for r in range(1, VEST_BLOCKS + 5):
        chain.produce_block(keys[chain.next_leader()])
        if r in (1, 5, 10, VEST_BLOCKS // 2, VEST_BLOCKS, VEST_BLOCKS + 4):
            report(f"after block {r}")

    print("\nAudit:", chain.audit()[1])
    acct = chain.state.account(founder["addr"])
    rewards = acct.balance - C(1000)
    print(f"\nSummary for the founder:")
    print(f"  • Earned from stewarding so far : {crn(rewards)} CRN (spendable immediately)")
    print(f"  • Vested grant fully unlocked   : {crn(C(1000))} CRN by block {VEST_BLOCKS}")
    print(f"  • Consensus power stays capped  : the 30% influence cap means holding")
    print(f"    a founder allocation never lets you dominate blocks or governance.")


if __name__ == "__main__":
    main()
