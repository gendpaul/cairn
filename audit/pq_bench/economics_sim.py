#!/usr/bin/env python3
"""
Cairn century-scale monetary / security simulation  (reproducible)
==================================================================
Models emission, security budget, validator viability, attack cost, and wealth
concentration over 100 years, under adverse price/fee/adoption scenarios.

IMPORTANT: Cairn's committed params are DEMO values (consensus.py):
    INITIAL_SUBSIDY=50 CRN/block, SUBSIDY_HALVING_INTERVAL=500 blocks, 2s blocks.
That halves every ~17 min and emits all 90M in hours -> NOT a production schedule.
This sim therefore uses PROPOSED PRODUCTION params and states them explicitly.

Core thesis under test (directive): "do not assume appreciation solves security."
In PoS, economic security ~ fiat value of stake an attacker must acquire/risk. If
the token's fiat value is ~0, no emission design can fund security in fiat terms.

Decimal SI. No network, no keys, no side effects. Pure arithmetic + a tiny Gini calc.
"""
import math

CRN = 1
MAX_SUPPLY = 100_000_000 * CRN
GENESIS_ALLOC = 10_000_000 * CRN          # 10% founder/genesis (disclosed)
EMISSION = MAX_SUPPLY - GENESIS_ALLOC     # 90M to block rewards
BLOCK_TIME = 2.0                          # seconds (Cairn slot)
BLOCKS_PER_YEAR = 365.25 * 24 * 3600 / BLOCK_TIME   # ~15.78M

# Proposed PRODUCTION schedule: ~4-year halving (Bitcoin-like cadence).
HALVING_YEARS = 4
HALVING_INTERVAL = int(BLOCKS_PER_YEAR * HALVING_YEARS)     # ~63.1M blocks
# initial subsidy so geometric sum ~ EMISSION: sum = s0 * H * 2  => s0 = EMISSION/(2H)
INITIAL_SUBSIDY = EMISSION / (2 * HALVING_INTERVAL)         # CRN/block

# Optional perpetual tail (Monero-style) to keep paying validators after emission.
TAIL_SUBSIDY_CRN = 0.0   # set >0 to model a tail; breaks the hard cap

def subsidy(height):
    h = height // HALVING_INTERVAL
    s = (INITIAL_SUBSIDY / (2**h)) if h < 64 else 0.0
    return max(s, TAIL_SUBSIDY_CRN)

def emission_schedule(years=100):
    """Return per-year (issued_this_year, cumulative_supply)."""
    out = []
    issued = GENESIS_ALLOC
    for y in range(years):
        start = int(y*BLOCKS_PER_YEAR); end = int((y+1)*BLOCKS_PER_YEAR)
        # sample subsidy at midpoints of halving segments (approx; exact enough yearly)
        yr_issue = 0.0
        step = max(1, (end-start)//200)
        for b in range(start, end, step):
            yr_issue += subsidy(b)*step
        if TAIL_SUBSIDY_CRN == 0:
            yr_issue = min(yr_issue, max(0, MAX_SUPPLY - issued))
        issued += yr_issue
        out.append((y+1, yr_issue, issued))
    return out

def gini(shares):
    s = sorted(shares); n = len(s); cum = 0; tot = sum(s)
    if tot == 0: return 0.0
    for i, x in enumerate(s, 1): cum += i*x
    return (2*cum)/(n*tot) - (n+1)/n

def attack_cost_fraction(weight_fn, holders, target_frac=1/3, cap_milli=300):
    """
    Fiat-free: fraction of TOTAL STAKE an attacker must control to reach target_frac
    of total WEIGHT, under weight_fn (linear vs sqrt) with a 30% per-identity cap.
    Returns stake_fraction_needed. Lower = cheaper to attack.
    Attacker modeled as splitting stake across Sybil identities to dodge the cap,
    each capped at cap_milli/1000 of total weight.
    """
    total_weight = sum(weight_fn(h) for h in holders)
    # Honest weight after cap (approx: cap each holder)
    def capped(w, tw): return min(w, tw*cap_milli/1000)
    tw = total_weight
    honest_w = sum(capped(weight_fn(h), tw) for h in holders)
    # attacker needs target_frac of (honest_w + attacker_w). With Sybils, attacker
    # weight from stake S split into k identities each <= cap: but sqrt makes splitting
    # LESS efficient (sqrt(S/k)*k = sqrt(S)*sqrt(k) grows), while cap limits per-id.
    # We solve numerically for attacker stake fraction f of total stake.
    total_stake = sum(holders)
    for f in [i/1000 for i in range(1, 1000)]:
        S = f*total_stake
        # best Sybil split for attacker under sqrt: many identities -> weight ~ cap each,
        # but need enough stake per id to matter; approximate attacker weight:
        if weight_fn(100) == 100:  # linear
            aw = S
        else:  # sqrt: splitting into k ids of S/k each -> total sqrt weight = sqrt(S)*sqrt(k)
            # unbounded benefit from splitting, but each id capped at cap*tw; and MIN_STAKE floor
            k = max(1, int(S/ (100)))  # min stake 100 CRN per identity
            aw = math.sqrt(S/k)*k if k>0 else 0
        aw_capped = aw  # attacker's many ids each under cap individually (Sybil dodges cap)
        if aw_capped >= target_frac*(honest_w + aw_capped):
            return f
    return 1.0

def report():
    print("="*110)
    print("CAIRN CENTURY-SCALE MONETARY / SECURITY SIMULATION")
    print("="*110)
    print(f"PROPOSED production params (NOT the demo values in consensus.py):")
    print(f"  block_time={BLOCK_TIME}s  blocks/yr={BLOCKS_PER_YEAR:,.0f}  halving~{HALVING_YEARS}yr "
          f"({HALVING_INTERVAL:,} blocks)")
    print(f"  initial_subsidy={INITIAL_SUBSIDY:.4f} CRN/block  genesis={GENESIS_ALLOC:,} "
          f"({GENESIS_ALLOC/MAX_SUPPLY:.0%})  emission={EMISSION:,}  cap={MAX_SUPPLY:,}")

    print("\n[1] EMISSION & INFLATION over 100 years (fixed cap, no tail)")
    sched = emission_schedule(100)
    print(f"{'yr':>4}{'issued/yr':>14}{'cum supply':>16}{'annual infl%':>14}")
    for y, iss, cum in sched:
        if y in (1,2,3,4,5,8,12,16,20,30,40,50,100):
            infl = iss/(cum-iss)*100 if cum>iss else 0
            print(f"{y:>4}{iss:>14,.0f}{cum:>16,.0f}{infl:>13.2f}%")

    print("\n[2] SECURITY BUDGET under PRICE scenarios (subsidy only; fees added in [3])")
    print("    Annual issuance in fiat = issued/yr * price. 'do not assume appreciation.'")
    for price in [10.0, 1.0, 0.10, 0.01, 0.0]:
        print(f"  price=${price:>6.2f}/CRN :", end="")
        for y in [1,5,20,50,100]:
            iss = next(i for (yy,i,c) in sched if yy==y)
            print(f"  yr{y}=${iss*price:,.0f}", end="")
        print()

    print("\n[3] VALIDATOR VIABILITY: does staking yield cover operating cost?")
    print("    op cost ~ $30/mo = $360/yr (pruned node). staker needs yield_fiat > op_cost.")
    op_cost = 360.0
    staked_frac = 0.5   # half of supply staked
    for price in [1.0, 0.10, 0.01]:
        for y in [1, 20, 50, 100]:
            iss = next(i for (yy,i,c) in sched if yy==y)
            cum = next(c for (yy,i,c) in sched if yy==y)
            staked = cum*staked_frac
            # subsidy distributed to stakers pro-rata; yield rate:
            yield_rate = iss/staked if staked>0 else 0
            # a validator with MIN_STAKE 100 CRN:
            v_stake_crn = 100
            v_reward_crn = v_stake_crn*yield_rate
            v_reward_fiat = v_reward_crn*price
            ok = "OK" if v_reward_fiat>op_cost else "LOSS"
            if y in (1,50,100) and price in (1.0,0.01):
                print(f"  price=${price:<5} yr{y:<3}: yield={yield_rate*100:5.2f}%/yr  "
                      f"100-CRN validator earns ${v_reward_fiat:8.2f}/yr vs ${op_cost} cost -> {ok}"
                      f"  (break-even stake={op_cost/(yield_rate*price) if yield_rate*price>0 else float('inf'):,.0f} CRN)")

    print("\n[4] ATTACK COST: stake fraction to reach 1/3 weight (finality attack), linear vs sqrt")
    # synthetic holder distribution: power-law (realistic crypto concentration)
    import random; random.seed(1)
    holders = [max(100, int(1_000_000/(i**1.3))) for i in range(1, 2001)]  # 2000 holders, skewed
    lin = attack_cost_fraction(lambda h: h, holders, 1/3)
    sq  = attack_cost_fraction(lambda h: math.isqrt(int(h)), holders, 1/3)
    print(f"  linear weighting : attacker needs ~{lin*100:.1f}% of total stake for 1/3 weight")
    print(f"  sqrt weighting   : attacker needs ~{sq*100:.1f}% of total stake for 1/3 weight")
    print(f"  (sqrt is only safer if Sybil splitting is PREVENTED; with free Sybils sqrt can be WORSE)")
    print(f"  Gini(stake)={gini(holders):.3f}  Gini(linear weight)={gini(holders):.3f}  "
          f"Gini(sqrt weight)={gini([math.isqrt(h) for h in holders]):.3f}")

    print("\n[5] KEY FINDING")
    print("  - Fixed cap => security budget (in TOKEN units) -> 0 as subsidy halves to dust.")
    print("  - If price>0 and fees grow, fee revenue must replace subsidy (model in report).")
    print("  - If price ~ 0: NO emission design funds fiat security. Validators run at a loss")
    print("    and leave; economic security collapses regardless of monetary policy.")
    print("  - sqrt weighting reduces concentration ONLY if Sybil identity is bounded; else it")
    print("    can make attacks CHEAPER (splitting stake raises weight). Ties to Program A.")

if __name__ == "__main__":
    report()
