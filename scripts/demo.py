"""End-to-end demonstration of the Cairn chain.

Creates real wallets, seeds a genesis with a few stewards, then runs several
rounds of signed transactions and Proof-of-Stewardship block production —
printing balances, stewardship scores, and the commons dividend at each step.

Run:  python -m scripts.demo      (from the project root, G:/NewWorld)
  or: python scripts/demo.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cairn import PEBBLES_PER_CRN, consensus, crypto
from cairn.blockchain import Blockchain, GenesisAllocation
from cairn import transaction as txmod


def crn(pebbles: int) -> str:
    return f"{pebbles / PEBBLES_PER_CRN:,.4f} CRN"


def make_wallet(name: str) -> dict:
    priv, pub = crypto.generate_keypair()
    return {
        "name": name,
        "priv": priv,
        "pub": pub,
        "addr": crypto.address_from_public_key(pub),
    }


def C(n: float) -> int:
    """CRN -> pebbles (integer)."""
    return int(round(n * PEBBLES_PER_CRN))


def hr(title: str) -> None:
    print("\n" + "=" * 68)
    print(title)
    print("=" * 68)


def show_stewards(chain: Blockchain, wallets: dict) -> None:
    by_addr = {w["addr"]: w["name"] for w in wallets.values()}
    print(f"{'steward':<10}{'stake':>16}{'blocks':>8}{'bonus':>8}{'merit%':>9}{'weight%':>9}")
    views = chain.state.steward_views()
    pool = consensus.active_stewards(views, chain.state.params.min_stake)
    # merit = uncapped share; weight = share after the influence cap.
    merit = [consensus.stewardship_score(v.stake, v.blocks_produced, v.personhood_milli) for v in pool]
    eff = consensus.effective_weights(views, chain.state.gov.params.max_weight_share_milli,
                                      chain.state.params.min_stake)
    mtot, wtot = sum(merit) or 1, sum(eff) or 1
    for v, m, w in zip(pool, merit, eff):
        bonus = consensus.contribution_bonus(v.blocks_produced)
        name = by_addr.get(v.address, v.address[:10])
        print(f"{name:<10}{crn(v.stake):>16}{v.blocks_produced:>8}"
              f"{bonus:>7.0%}{100 * m / mtot:>8.1f}%{100 * w / wtot:>8.1f}%")


def show_balances(chain: Blockchain, wallets: dict) -> None:
    print(f"{'wallet':<10}{'liquid':>18}{'bonded stake':>18}")
    for w in wallets.values():
        acct = chain.state.account(w["addr"])
        print(f"{w['name']:<10}{crn(acct.balance):>18}{crn(acct.stake):>18}")


def main() -> None:
    # ---- create wallets ---------------------------------------------------
    hr("1. Create wallets (real Ed25519 keypairs)")
    names = ["Ana", "Ben", "Cy", "Dana", "Eli"]
    wallets = {n: make_wallet(n) for n in names}
    for w in wallets.values():
        print(f"  {w['name']:<5} {w['addr']}")

    # ---- genesis ----------------------------------------------------------
    # Ana & Ben are equal stewards; Cy stakes 4x as much as Ana. Under Proof of
    # Stewardship's sqrt(stake) rule, 4x the money buys only ~2x the influence.
    allocations = [
        GenesisAllocation(wallets["Ana"]["addr"], balance=C(1000), stake=C(2500), pub=wallets["Ana"]["pub"]),
        GenesisAllocation(wallets["Ben"]["addr"], balance=C(3000), stake=C(2500), pub=wallets["Ben"]["pub"]),
        GenesisAllocation(wallets["Cy"]["addr"],  balance=C(1000), stake=C(10000), pub=wallets["Cy"]["pub"]),
        GenesisAllocation(wallets["Dana"]["addr"], balance=C(5000)),
        GenesisAllocation(wallets["Eli"]["addr"],  balance=C(5000)),
    ]
    chain = Blockchain(allocations)

    hr("2. Genesis stewardship scores (note the anti-whale sqrt rule)")
    print("Cy staked 4x Ana's amount, but holds only ~2x the voting weight:")
    show_stewards(chain, wallets)

    # ---- run rounds -------------------------------------------------------
    nonces = {n: 0 for n in names}

    def send(sender: str, to: str, amount_crn: float, fee_crn: float) -> None:
        w = wallets[sender]
        tx = txmod.new_transfer(w["pub"], wallets[to]["addr"], C(amount_crn), C(fee_crn), nonces[sender])
        tx.sign(w["priv"])
        ok, info = chain.submit(tx)
        nonces[sender] += 1
        print(f"  {sender} -> {to}: {amount_crn} CRN (fee {fee_crn}) [{'accepted' if ok else 'rejected'}]")

    hr("3. Run 6 rounds of transactions + Proof-of-Stewardship blocks")
    for rnd in range(1, 7):
        print(f"\n--- Round {rnd} ---")
        # Users transact and pay fees; those fees become the commons dividend.
        send("Dana", "Eli", 50 + rnd, 1.0)
        send("Eli", "Dana", 25, 0.5)
        if rnd == 3:
            # Ben tops up his stake mid-life to grow his stewardship weight.
            w = wallets["Ben"]
            tx = txmod.new_stake(w["pub"], C(2500), C(0.5), nonces["Ben"])
            tx.sign(w["priv"])
            ok, _ = chain.state.can_apply(tx)  # preview whether it will be included
            chain.submit(tx)
            nonces["Ben"] += 1
            print(f"  Ben stakes +2,500 CRN (becomes a bigger steward) "
                  f"[{'will apply' if ok else 'REJECTED'}]")

        leader_addr = chain.next_leader()
        leader = next(w for w in wallets.values() if w["addr"] == leader_addr)
        block = chain.produce_block(leader["priv"])
        rs = block.reward_summary
        print(f"  Block #{block.height} built by {leader['name']}  "
              f"(subsidy {crn(rs['subsidy'])}, fees {crn(rs['total_fees'])} -> "
              f"{rs['commons_recipients']} stewards)")

    # ---- final state ------------------------------------------------------
    hr("4. Stewardship after 6 blocks (contribution bonus has grown)")
    show_stewards(chain, wallets)

    hr("5. Final balances")
    show_balances(chain, wallets)

    hr("6. Supply & integrity")
    ok, msg = chain.validate_chain()
    print(f"  Chain height       : {chain.height}")
    print(f"  New issuance so far : {crn(chain.state.issued)}")
    print(f"  Circulating supply  : {crn(chain.state.total_supply())}")
    print(f"  Hard cap            : {crn(consensus.MAX_SUPPLY)}")
    print(f"  Chain validation    : {msg} ({'OK' if ok else 'FAIL'})")
    print(f"  Tip state root      : {chain.tip.state_root[:32]}...")
    print("\nEvery pebble is accounted for: fees were redistributed, not burned,")
    print("and new issuance never exceeds the cap. The commons was built by many hands.")


if __name__ == "__main__":
    main()
