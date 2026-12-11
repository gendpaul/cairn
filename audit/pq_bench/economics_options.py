#!/usr/bin/env python3
"""
Cairn monetary-policy options comparison (reproducible).
Models 5 options over 100 years. Base emission = ACTUAL testnet genesis schedule:
  initial_subsidy=5 CRN/block, halving=9,000,000 blocks, block=5s.
Corrects the contradictory "fixed-cap + tail" framing: a perpetual tail is NOT a
fixed max supply. Decimal SI. Pure arithmetic.
"""
GEN = 10_000_000          # genesis allocation (CRN)
EMISSION_CAP = 90_000_000 # primary block-reward emission (CRN)
BLOCK_S = 5.0
BPY = 365.25*24*3600/BLOCK_S          # ~6,311,520 blocks/yr
HALVING = 9_000_000                    # blocks (~1.426 yr)
S0 = 5.0                               # CRN/block initial

def primary_subsidy(height):
    h = height // HALVING
    return S0/(2**h) if h < 64 else 0.0

def supply_curve(years, tail=0.0, harmonic_tau=None, cap_primary=True):
    """Return list of (year, issued_yr, cum_supply, infl%)."""
    out=[]; issued=GEN; primary_left=EMISSION_CAP
    for y in range(years):
        start=int(y*BPY); end=int((y+1)*BPY); step=max(1,(end-start)//200)
        yr=0.0
        for b in range(start,end,step):
            s=primary_subsidy(b)
            if cap_primary:
                take=min(s*step, primary_left); primary_left-=take; yr+=take
            else:
                yr+=s*step
            # perpetual components
            if harmonic_tau is not None:
                yr += (S0/(1+ b/(BPY*harmonic_tau)))*step*0  # placeholder; harmonic handled below
        if tail>0:
            yr += tail*BPY            # constant perpetual tail
        if harmonic_tau is not None:
            # declining perpetual: subsidy ~ S0_tail/(1+y/tau) applied yearly
            yr += (0.5/(1+y/harmonic_tau))*BPY   # 0.5 CRN/block start, harmonic decay
        issued+=yr
        infl = yr/(issued-yr)*100 if issued>yr else 0
        out.append((y+1,yr,issued,infl))
    return out

def at(curve, yr): return next(r for r in curve if r[0]==yr)

def show(name, curve):
    print(f"\n{name}")
    print(f"  {'yr':>4}{'issued/yr':>14}{'cum supply':>16}{'infl%':>9}")
    for y in (1,5,10,20,50,100):
        _,iss,cum,infl=at(curve,y)
        print(f"  {y:>4}{iss:>14,.0f}{cum:>16,.0f}{infl:>8.3f}%")

if __name__=="__main__":
    print("="*86)
    print("CAIRN MONETARY POLICY OPTIONS (base = genesis schedule 5 CRN/blk, 9M halving, 5s)")
    print("="*86)
    print(f"genesis={GEN:,}  primary emission cap={EMISSION_CAP:,}  blocks/yr={BPY:,.0f}  halving~{HALVING/BPY:.2f}yr")

    A = supply_curve(100, tail=0.0, cap_primary=True)
    show("OPTION A — strict 100M max supply (hard cap; subsidy->0)", A)

    B01 = supply_curve(100, tail=0.1, cap_primary=True)
    show("OPTION B — fixed primary + CONSTANT tail 0.1 CRN/blk (NOT fixed cap; grows forever)", B01)
    print(f"    perpetual tail issuance = {0.1*BPY:,.0f} CRN/yr forever; supply at yr100 = {at(B01,100)[2]:,.0f} and rising")

    C = supply_curve(100, harmonic_tau=10, cap_primary=True)
    show("OPTION C — declining PERPETUAL issuance (harmonic tail; grows, ever slower)", C)

    print("\nOPTION D — fee-funded security (= Option A supply; security entirely from fees post-emission)")
    print("    supply identical to A; security budget after ~yr30 = fee revenue ONLY (demand-dependent).")

    print("\nOPTION E — adaptive emission (issuance targets a staking/security ratio)")
    print("    supply bounded between A and B depending on realized participation; not fixed, not runaway.")

    print("\n[SECURITY-BUDGET CROSSOVER] annual subsidy value at $1/CRN")
    for label,c in [("A/D",A),("B(0.1 tail)",B01),("C(harmonic)",C)]:
        vals=" ".join(f"yr{y}=${at(c,y)[1]:,.0f}" for y in (10,30,50,100))
        print(f"  {label:12}: {vals}")
    print("\nKEY: A/D subsidy -> ~0 by yr50 (security must come from fees). B/C keep a perpetual")
    print("floor but DILUTE holders forever and still fail if price~0 (no policy secures a worthless token).")
