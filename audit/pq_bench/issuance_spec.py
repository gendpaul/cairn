"""
issuance_spec.py — formal integer issuance spec + supply-bound proof (Phase V §1).
Schedules F (20yr halving) and G (finite linear-decline, ~128yr). All arithmetic in
PEBBLES (integers). Proves cumulative issuance <= authorized issuable supply, so
total supply <= 100,000,000 CRN, including integer rounding. Pure stdlib.
Run: python issuance_spec.py
"""
PEB = 100_000_000                      # pebbles per CRN (8 decimals)
CAP_CRN = 100_000_000
CAP_PEB = CAP_CRN * PEB                 # 1e16 pebbles — the hard cap
BPY = round(365.25 * 86400 / 5)         # blocks/year at 5s = 6,311,520

def issuable(genesis_crn):
    return CAP_PEB - genesis_crn * PEB

# ---------------- Schedule F: integer halving, 20-year interval ----------------
class ScheduleF:
    def __init__(self, genesis_crn, halving_years=20):
        self.H = halving_years * BPY
        self.s0 = issuable(genesis_crn) // (2 * self.H)     # floor => 2*s0*H <= issuable
    def reward(self, height):               # pebbles at this block height
        k = height // self.H
        return self.s0 >> k                 # integer halving; ->0 after ~log2(s0) periods
    def cumulative(self, height):           # exact cumulative issuance up to (excl.) `height`
        total = 0; k = 0
        while True:
            r = self.s0 >> k
            if r == 0: break
            start = k * self.H
            if height <= start: break
            n = min(self.H, height - start)
            total += r * n; k += 1
        return total
    def terminal_height(self):
        k = 0
        while (self.s0 >> k) > 0: k += 1
        return k * self.H

# ---------------- Schedule G: finite linear decline over L years ----------------
class ScheduleG:
    def __init__(self, genesis_crn, L_years=128):
        self.L = L_years
        self.iss = issuable(genesis_crn)
        self.tri = self.L * (self.L + 1) // 2          # sum of weights (L-y)
    def year_reward(self, y):               # constant reward per block during year y
        if y >= self.L: return 0
        return (self.iss * (self.L - y)) // (BPY * self.tri)   # floor
    def reward(self, height):
        return self.year_reward(height // BPY)
    def cumulative_year(self, year):        # exact cumulative at end of `year`
        return sum(self.year_reward(y) * BPY for y in range(min(year, self.L)))
    def cumulative(self, height):
        full = height // BPY; rem = height - full * BPY
        tot = self.cumulative_year(full)
        tot += self.year_reward(full) * rem
        return tot

def yearly_table(sched, name, genesis_crn):
    print(f"\n=== Schedule {name} (genesis {genesis_crn:,} CRN; issuable {issuable(genesis_crn)/PEB:,.0f} CRN) ===")
    print(f"{'yr':>4}{'reward CRN/blk':>16}{'annual CRN':>16}{'cumulative CRN':>18}{'supply CRN':>16}{'infl %':>9}")
    for y in [1,5,10,25,50,100,150,200]:
        h = y * BPY
        cum = sched.cumulative(h)
        cum_prev = sched.cumulative((y-1)*BPY)
        annual = cum - cum_prev
        supply = genesis_crn*PEB + cum
        infl = annual / cum_prev * 100 if cum_prev>0 else float('inf')
        r = sched.reward(h)
        print(f"{y:>4}{r/PEB:>16.6f}{annual/PEB:>16,.0f}{cum/PEB:>18,.2f}{supply/PEB:>16,.2f}"
              + (f"{infl:>9.3f}" if cum_prev>0 else f"{'n/a':>9}"))

def prove_bound(sched, name, genesis_crn):
    iss = issuable(genesis_crn)
    if isinstance(sched, ScheduleF):
        total = sched.cumulative(sched.terminal_height() + 1)
    else:
        total = sched.cumulative_year(sched.L)
    supply = genesis_crn*PEB + total
    print(f"\n[PROOF {name}] total issued = {total:,} peb ({total/PEB:,.4f} CRN)")
    print(f"           issuable bound = {iss:,} peb ({iss/PEB:,.4f} CRN)")
    print(f"           issued <= issuable : {total <= iss}  (dust unissued = {(iss-total)/PEB:.8f} CRN)")
    print(f"           FINAL SUPPLY = {supply:,} peb = {supply/PEB:,.6f} CRN  <= 100,000,000 : {supply <= CAP_PEB}")
    return total <= iss and supply <= CAP_PEB

if __name__ == "__main__":
    print("="*96); print("CAIRN ISSUANCE FORMAL SPEC — integer pebbles, supply-bound proof"); print("="*96)
    print(f"CAP = {CAP_CRN:,} CRN = {CAP_PEB:,} peb ; blocks/year = {BPY:,} (5s blocks)")
    G0 = 10_000_000       # nominal genesis for schedule math (allocation UNDECIDED)
    F = ScheduleF(G0, 20); G = ScheduleG(G0, 128)
    yearly_table(F, "F (20yr halving)", G0)
    yearly_table(G, "G (128yr linear decline)", G0)
    print("\n" + "="*96); print("SUPPLY-BOUND PROOFS (exact integer)"); print("="*96)
    okF = prove_bound(F, "F", G0); okG = prove_bound(G, "G", G0)
    # boundary / exceptional conditions
    print("\n[boundary conditions]")
    print(f"  F terminal height = {F.terminal_height():,} blocks (~{F.terminal_height()/BPY:.1f} yr); reward 0 after.")
    print(f"  G terminal: reward hits 0 at year {G.L}; year_reward(L)= {G.year_reward(G.L)} (==0).")
    print("  Rewards are a function of HEIGHT, not wall-clock: block-time drift changes the")
    print("  calendar mapping but NOT cumulative issuance -> cap invariant to block production rate.")
    print("  A skipped/missed height issues no reward (or issues once when produced): cumulative")
    print("  can only be <= schedule, never above. No state transition can exceed the cap.")
    print(f"\nALL BOUNDS HOLD: {okF and okG}")
