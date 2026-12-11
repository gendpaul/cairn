"""
schedule_g_corrected.py — Phase VII §4. Regenerate the monetary schedule DIRECTLY from the
canonical, consensus-ENFORCED implementation (proto.monetary.ScheduleGPolicy) — the same code
the node runs. Fixes the Phase VI indexing inconsistency and machine-generates every figure.

Indexing (made explicit): year_reward uses a 0-based year index y = (height-1)//BPY.
Calendar year Y (1-based) corresponds to y = Y-1. Years y = 0..L-1 are nonzero (L=128 => the
LAST nonzero year is calendar year 128); reward is 0 from calendar year 129 on.
Run: python audit/pq_bench/schedule_g_corrected.py
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from proto.monetary import ScheduleGPolicy, CAP_PEB, CAP_CRN, PEB, BPY

def table(genesis_crn):
    g = genesis_crn * PEB
    p = ScheduleGPolicy(g)                         # canonical enforced policy
    print(f"\n{'='*100}")
    print(f"Schedule G — genesis {genesis_crn:,} CRN | issuable {p.issuable//PEB:,} CRN | L={p.L}y | BPY={BPY:,}")
    print('='*100)
    print(f"{'calYr':>5}{'yIdx':>5}{'reward CRN/blk':>17}{'annual CRN':>15}"
          f"{'cumulative CRN':>18}{'supply CRN':>16}{'annual infl %':>14}")
    prev_supply = g
    for Y in range(1, 201):
        y = Y - 1
        rwd = p.year_reward(y)                      # per-block reward this calendar year
        annual = rwd * BPY                          # annual issuance (consistent with reward)
        cum = p.cumulative(Y * BPY)                 # cumulative AFTER calendar year Y
        supply = g + cum
        infl = (annual / prev_supply * 100) if prev_supply > 0 else None
        if Y <= 10 or Y % 10 == 0 or Y in (127, 128, 129, 200):
            print(f"{Y:>5}{y:>5}{rwd/PEB:>17.8f}{annual/PEB:>15,.0f}{cum/PEB:>18,.2f}"
                  f"{supply/PEB:>16,.2f}" + (f"{infl:>14.4f}" if infl is not None else f"{'n/a':>14}"))
        prev_supply = supply
    # residual + max vs circulating
    final_cum = p.cumulative(p.L * BPY)
    residual = p.issuable - final_cum
    print(f"\n  terminal (calendar year 128, y=127) per-block reward = {p.year_reward(127)/PEB:.10f} CRN  (LAST nonzero)")
    print(f"  calendar year 129 (y=128) per-block reward = {p.year_reward(128)} CRN  (zero; issuance ended)")
    print(f"  MAX PERMITTED supply (cap) = {CAP_CRN:,.2f} CRN")
    print(f"  final CIRCULATING supply   = {(g+final_cum)/PEB:,.8f} CRN")
    print(f"  rounding residual (unissued) = {residual} peb = {residual/PEB:.8f} CRN  (floor artifact, never minted)")
    print(f"  cumulative <= issuable : {final_cum <= p.issuable}   final supply <= cap : {g+final_cum <= CAP_PEB}")
    return residual

print("CAIRN SCHEDULE G — CORRECTED, MACHINE-GENERATED (Phase VII §4)")
print("Generated from proto.monetary.ScheduleGPolicy (the consensus-enforced code).")

residuals = {}
for genesis in [0, 1_000_000, 2_000_000, 3_670_000, 10_000_000]:
    residuals[genesis] = table(genesis)

print(f"\n{'='*100}\nSUMMARY — residual (unissued dust) by genesis assumption\n{'='*100}")
for g, r in residuals.items():
    print(f"  genesis {g:>12,} CRN -> residual {r/PEB:>12.8f} CRN unissued; "
          f"max permitted {CAP_CRN:,} CRN always respected")
print("""
CORRECTIONS vs the Phase VI table:
 * Indexing made explicit: calendar year Y (1-based) uses year index y=Y-1. The Phase VI
   table showed 'year 128' with a 0 per-block reward column BUT a nonzero annual column — a
   1-based/0-based mismatch. Correct reading: the LAST nonzero issuance is calendar year 128
   (y=127); per-block reward becomes 0 from calendar year 129 (y=128). No value changed, the
   LABELS were inconsistent; here reward and annual columns are drawn from the same y.
 * 'Reported final nonzero block reward': it is year_reward(127) (calendar year 128), not a
   reward at height 128*BPY (which is year_reward(128)=0).
 * Annual inflation is annual_issuance / prior-year supply; the ~99% year-2 figure is real but
   reflects a tiny year-1 base, not an anomaly.
 * Rounding residual is the floor truncation summed over L years; it is UNISSUED, never minted,
   and differs by genesis assumption (table above). No discretionary mint reclaims it.
 * MAX PERMITTED supply (100,000,000 CRN, the cap) is distinct from final CIRCULATING supply
   (genesis + cumulative issuance), which is strictly below the cap by the residual.
All figures above are machine-generated from the enforced implementation.
""")
