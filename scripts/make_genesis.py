"""Generate a real Cairn launch genesis from the finalized tokenomics.

Turns the agreed numbers into concrete artifacts so that "launch = publish the
genesis" is a single reproducible step:

  * fresh wallets for the founder, founding stewards, attesters, community, treasury
  * genesis allocations at the finalized amounts, with the founder grant VESTED
  * a public genesis file (addresses + public keys only) whose block hash IS the
    network id — the thing you publish
  * a SECRET keys file (private keys) that must be kept offline and never shared
  * a launch-parameters manifest documenting the consensus values to set in code

Run:  python scripts/make_genesis.py            (writes to ./launch/)
      python scripts/make_genesis.py --stewards 9 --vest-years 4 --block-seconds 10

The founder allocation follows the locked plan: 3% of supply vested over 4 years,
PLUS a founding-steward stake (so most upside is earned by mining, not granted).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, crypto, consensus
from cairn.blockchain import Blockchain, GenesisAllocation

# ---- finalized tokenomics (CRN) -------------------------------------------
MAX_SUPPLY_CRN = 100_000_000
GENESIS_CRN = 10_000_000            # 10% at genesis, 90% earned via emission
FOUNDER_GRANT_CRN = 3_000_000      # 3% of supply, vested
STEWARD_STAKE_POOL_CRN = 2_000_000  # bonded stake for the founding steward set
COMMUNITY_CRN = 3_000_000          # fair-launch / airdrop pool
TREASURY_CRN = 2_000_000           # governed ecosystem treasury

# Consensus values intended for the live network (currently code constants).
LAUNCH_PARAMS = {
    "max_supply_crn": MAX_SUPPLY_CRN,
    "initial_subsidy_crn": 5,
    "halving_interval_blocks": 9_000_000,
    "finality_epoch_blocks": 120,
    "unbonding_period_blocks": 60_480,
    "min_steward_stake_crn": 1_000,
    "influence_cap_pct": 30,
    "block_seconds": 10,
    "require_chain_id": True,
}


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def new_wallet(name):
    priv, pub = crypto.generate_keypair()
    return {"name": name, "priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stewards", type=int, default=7, help="number of founding stewards (incl. founder)")
    ap.add_argument("--vest-years", type=float, default=4.0)
    ap.add_argument("--block-seconds", type=float, default=10.0)
    ap.add_argument("--network", default="cairn-testnet",
                    help='network label in the genesis (e.g. "cairn-testnet", "cairn-mainnet")')
    ap.add_argument("--founder-cold", action="store_true",
                    help="founder holds the vested grant as a COLD, balance-only account (no stake, "
                         "not a steward, no pubkey published) so its key never goes online; the "
                         "--stewards count then refers to separate hot founding-steward keys.")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "launch"))
    args = ap.parse_args()

    blocks_per_year = 365.25 * 86400 / args.block_seconds
    vest_blocks = int(args.vest_years * blocks_per_year)
    LAUNCH_PARAMS["block_seconds"] = args.block_seconds

    print("=" * 68)
    print("CAIRN — GENESIS GENERATOR")
    print("=" * 68)

    # ---- wallets ----------------------------------------------------------
    founder = new_wallet("founder")
    attesters = [new_wallet("attester-1"), new_wallet("attester-2")]
    community = new_wallet("community-pool")
    treasury = new_wallet("treasury")

    stake_pool = C(STEWARD_STAKE_POOL_CRN)

    # ---- allocations ------------------------------------------------------
    allocs = []
    if args.founder_cold:
        # Founder holds the vested grant COLD: balance only, no stake, not a steward, and
        # no pubkey in the public genesis — the key never has to go online. All stewarding
        # is done by SEPARATE hot founding-steward keys (--stewards of them).
        stewards = [new_wallet(f"steward-{i}") for i in range(1, args.stewards + 1)]
        stake_each = stake_pool // len(stewards)
        stake_remainder = stake_pool - stake_each * len(stewards)
        allocs.append(GenesisAllocation(founder["addr"], balance=C(FOUNDER_GRANT_CRN),
                                        vest_blocks=vest_blocks))
        for i, s in enumerate(stewards):
            allocs.append(GenesisAllocation(s["addr"], stake=stake_each + (stake_remainder if i == 0 else 0),
                                            pub=s["pub"]))
    else:
        # Founder is also a hot founding steward: vested grant (balance) + a stake share (+ dust).
        stewards = [founder] + [new_wallet(f"steward-{i}") for i in range(1, args.stewards)]
        stake_each = stake_pool // len(stewards)
        stake_remainder = stake_pool - stake_each * len(stewards)
        allocs.append(GenesisAllocation(founder["addr"], balance=C(FOUNDER_GRANT_CRN),
                                        stake=stake_each + stake_remainder, pub=founder["pub"],
                                        vest_blocks=vest_blocks))
        for s in stewards[1:]:
            allocs.append(GenesisAllocation(s["addr"], stake=stake_each, pub=s["pub"]))
    # Community + treasury: liquid holdings (to be distributed / governed).
    allocs.append(GenesisAllocation(community["addr"], balance=C(COMMUNITY_CRN)))
    allocs.append(GenesisAllocation(treasury["addr"], balance=C(TREASURY_CRN)))

    # Live consensus parameters (the real values, not the fast demo defaults).
    params = consensus.ChainParams(
        initial_subsidy=C(LAUNCH_PARAMS["initial_subsidy_crn"]),
        halving_interval=LAUNCH_PARAMS["halving_interval_blocks"],
        epoch_length=LAUNCH_PARAMS["finality_epoch_blocks"],
        unbonding_period=LAUNCH_PARAMS["unbonding_period_blocks"],
        min_stake=C(LAUNCH_PARAMS["min_steward_stake_crn"]),
        round_duration=float(args.block_seconds),
    )
    trusted = [a["pub"] for a in attesters]
    chain = Blockchain(allocs, trusted_attesters=trusted, require_chain_id=True, params=params)
    network_id = chain.blocks[0].hash

    # ---- sanity checks ----------------------------------------------------
    total = chain.state.total_supply()
    founder_locked = chain.state.locked_of(founder["addr"], 0)
    assert total == C(GENESIS_CRN), f"genesis supply {total} != {C(GENESIS_CRN)}"
    assert founder_locked == C(FOUNDER_GRANT_CRN), "founder grant should be fully locked at genesis"
    assert chain.state.spendable_of(founder["addr"], 0) == 0, "founder grant must be unspendable at genesis"
    assert chain.audit()[0], "genesis chain must audit clean"

    # ---- write artifacts --------------------------------------------------
    os.makedirs(args.out, exist_ok=True)
    genesis = {
        "network": args.network,
        "network_id": network_id,
        "genesis": {
            "allocations": [
                {"address": a.address, "balance": a.balance, "stake": a.stake,
                 "pub": a.pub, "vest_blocks": a.vest_blocks}
                for a in allocs
            ],
            "trusted_attesters": trusted,
        },
        "require_chain_id": True,
        "params": params.to_dict(),         # machine-usable consensus params (committed in network id)
        "launch_params": LAUNCH_PARAMS,     # human-readable manifest
        "vesting": {"founder_grant_crn": FOUNDER_GRANT_CRN, "vest_blocks": vest_blocks,
                    "vest_years": args.vest_years},
        "roles": {  # public addresses, for transparency
            "founder": founder["addr"],
            "founding_stewards": [s["addr"] for s in stewards],
            "attesters": [a["addr"] for a in attesters],
            "community_pool": community["addr"],
            "treasury": treasury["addr"],
        },
    }
    # Include the founder key even in cold mode (where it isn't in `stewards`); dedupe by
    # name so the non-cold case (founder is stewards[0]) doesn't double-count it.
    key_wallets = list({w["name"]: w for w in [founder] + stewards + attesters + [community, treasury]}.values())
    keys = {w["name"]: {"address": w["addr"], "pub": w["pub"], "priv": w["priv"]}
            for w in key_wallets}

    gpath = os.path.join(args.out, "genesis.json")
    kpath = os.path.join(args.out, "keys.SECRET.json")
    with open(gpath, "w") as f:
        json.dump(genesis, f, indent=2)
    with open(kpath, "w") as f:
        json.dump(keys, f, indent=2)

    # ---- report -----------------------------------------------------------
    def crn(p): return f"{p/PEBBLES_PER_CRN:,.0f}"
    print(f"\nGenesis distribution ({GENESIS_CRN:,} CRN = 10% of {MAX_SUPPLY_CRN:,} cap):")
    print(f"  Founder grant   : {FOUNDER_CRN_LINE(FOUNDER_GRANT_CRN)}  vested over {args.vest_years}y "
          f"({vest_blocks:,} blocks) — locked at genesis"
          f"{'  [COLD: balance only, no stake, not a steward]' if args.founder_cold else ''}")
    print(f"  Founding stakes : {STEWARD_STAKE_POOL_CRN:>10,} CRN  across {len(stewards)} "
          f"{'hot ' if args.founder_cold else ''}stewards ({crn(stake_each)} CRN each)")
    print(f"  Community pool  : {COMMUNITY_CRN:>10,} CRN")
    print(f"  Treasury        : {TREASURY_CRN:>10,} CRN")
    print(f"  Genesis total   : {crn(total)} CRN  (verified == 10,000,000)")
    print(f"\nNetwork id (genesis hash): {network_id}")
    print(f"\nEmission: {MAX_SUPPLY_CRN - GENESIS_CRN:,} CRN earned via block rewards "
          f"({LAUNCH_PARAMS['initial_subsidy_crn']} CRN/block, halving every "
          f"{LAUNCH_PARAMS['halving_interval_blocks']:,} blocks).")
    print(f"\nWrote:")
    print(f"  {gpath}   (PUBLIC — this is what you publish at launch)")
    print(f"  {kpath}   (SECRET — private keys)")
    print("\n⚠  keys.SECRET.json holds every private key. Keep it OFFLINE, never commit it,")
    print("   and separate the founder key from the rest. Losing it means losing the funds;")
    print("   leaking it means losing control.")
    print("\n⚠  FOR A REAL LAUNCH: regenerate this on YOUR OWN air-gapped/secure machine.")
    print("   Keys produced in a shared or AI session must be treated as compromised —")
    print("   never hold real value with them. This run is a demonstration of the process.")
    print("\nThe consensus params (subsidy, halving, epoch, unbonding, min-stake, round time)")
    print("are baked into genesis.json under 'params' and committed in the network id, so the")
    print("network runs exactly the values published here — no code changes needed. Nodes join")
    print("with:  python scripts/join.py --genesis genesis.json --peers http://SEED:9000")


def FOUNDER_CRN_LINE(crn_amount):
    return f"{crn_amount:>10,} CRN"


if __name__ == "__main__":
    main()
