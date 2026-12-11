"""
century_issuance.py — Program D: century-scale issuance comparison (Phase IV §5).
Compares capped (A-G) and perpetual (H-J) schedules on ONE normalized basis.
Reproducible; pure stdlib. Run:  python century_issuance.py
"""
import math

CAP = 100_000_000          # proposed max supply (CRN) — UNDECIDED, under review
GENESIS = 10_000_000       # historical testnet genesis allocation (10% of cap)
ISSUABLE = CAP - GENESIS   # 90M to be issued as rewards under capped models
BLOCKS_PER_YEAR = 365.25 * 24 * 3600 / 5.0    # 5s blocks -> ~6.31M blocks/yr
HORIZONS = [1, 5, 10, 25, 50, 100, 200]

def halving_schedule(halving_years, label):
    """Geometric halving. Initial subsidy set so the INFINITE sum == ISSUABLE (true cap)."""
    # sum over periods of s0 * (1/2)^k * blocks_per_period = ISSUABLE
    # = s0 * blocks_per_period * 2  (geometric sum 1/(1-1/2))
    bpp = BLOCKS_PER_YEAR * halving_years
    s0 = ISSUABLE / (bpp * 2)
    def cum_supply(years):
        # integrate issuance up to `years`
        full = int(years // halving_years)
        frac = (years - full*halving_years) / halving_years
        total = 0.0
        for k in range(full):
            total += s0 * (0.5**k) * bpp
        total += s0 * (0.5**full) * bpp * frac
        return GENESIS + total
    return label, cum_supply, ("capped", s0)

def finite_linear(span_years, label):
    """Linear decline to zero over span_years; total issued == ISSUABLE."""
    # issuance rate r(t) = r0*(1 - t/span); integral 0..span = r0*span/2 = ISSUABLE
    r0 = 2*ISSUABLE/span_years
    def cum_supply(years):
        t = min(years, span_years)
        issued = r0*t - r0*t*t/(2*span_years)
        return GENESIS + issued
    return label, cum_supply, ("capped", r0/BLOCKS_PER_YEAR)

def perpetual_tail(tail_pct, label):
    """Constant tail: fixed % of a reference supply per year, forever (NOT capped)."""
    base = CAP
    annual = base * tail_pct/100
    def cum_supply(years):
        return GENESIS + annual*years   # simplified: constant absolute tail
    return label, cum_supply, ("perpetual", annual)

def declining_perpetual(label):
    """Harmonic-style declining perpetual: annual = ISSUABLE/(10*(1+t/10))... never terminates, diverges slowly."""
    def cum_supply(years):
        # integral of k/(1+t) dt = k*ln(1+t); pick k so yr1 issuance ~ sane
        k = ISSUABLE/20
        return GENESIS + k*math.log(1+years)
    return label, cum_supply, ("perpetual", "~ISSUABLE/20/(1+t)")

MODELS = [
    halving_schedule(1.43, "A. testnet (1.43yr halving)"),
    halving_schedule(4,  "B. 4-year halving"),
    halving_schedule(8,  "C. 8-year halving"),
    halving_schedule(12, "D. 12-year halving"),
    halving_schedule(16, "E. 16-year halving"),
    halving_schedule(20, "F. 20-year halving"),
    finite_linear(120,   "G. 120yr linear-to-zero"),
    declining_perpetual("H. declining perpetual (~ln)"),
    perpetual_tail(0.5,  "I. constant tail 0.5%/yr"),
    # J (adaptive) handled narratively — depends on realized demand/security
]

def inflation(cum, years, dt=0.5):
    a = cum(years); b = cum(years+dt)
    return (b-a)/a * (1/dt) * 100 if a>0 else 0

print("="*110)
print("PROGRAM D — century-scale issuance (CAP=100M proposed/UNDECIDED; genesis 10M; 5s blocks)")
print("Capped models set initial subsidy so TOTAL issuance == 90M (the cap is real).")
print("="*110)
hdr = "model".ljust(32) + "".join(f"{f'yr{h}':>11}" for h in HORIZONS)
print("\nCUMULATIVE SUPPLY (CRN, millions):")
print(hdr)
for label, cum, meta in MODELS:
    row = label.ljust(32) + "".join(f"{cum(h)/1e6:>11.2f}" for h in HORIZONS)
    print(row)
print(f"\n{'(cap = 100.00M; perpetual models exceed it by design)':>90}")

print("\nANNUAL INFLATION (%) at each horizon:")
print(hdr)
for label, cum, meta in MODELS:
    row = label.ljust(32) + "".join(f"{inflation(cum,h):>11.2f}" for h in HORIZONS)
    print(row)

print("\nSHARE OF ULTIMATE ISSUABLE (90M) RELEASED by year (capped models) / abs supply (perpetual):")
print("model".ljust(32)+f"{'yr1':>9}{'yr5':>9}{'yr10':>9}{'yr25':>9}{'yr50':>9}{'yr100':>9}")
for label, cum, meta in MODELS:
    if meta[0]=="capped":
        vals=[(cum(h)-GENESIS)/ISSUABLE*100 for h in (1,5,10,25,50,100)]
        print(label.ljust(32)+"".join(f"{v:>8.1f}%" for v in vals))

print("\nINITIAL ANNUAL SUBSIDY (CRN/yr, yr1) — validator reward scale:")
for label, cum, meta in MODELS:
    print(f"  {label.ljust(32)} yr1 issuance = {(cum(1)-GENESIS):>14,.0f} CRN   [{meta[0]}]")
