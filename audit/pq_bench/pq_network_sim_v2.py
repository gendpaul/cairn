#!/usr/bin/env python3
"""
Cairn PQ network resource simulation  v2  (CORRECTED; supersedes pq_network_sim.py)
===================================================================================
Corrections vs v1 (all flagged in PHASE_II_CRITICAL_REVIEW.md):

  C1. UNITS. v1 divided by 1024 but labelled GB/TB (binary magnitude, decimal SI
      label). v2 is consistent DECIMAL SI (1 kB = 1000 B, 1 GB = 1e9 B), which is
      how disks and bandwidth are sold. Binary (GiB) shown once for reference.
  C2. ACTIVE-STATE GROWTH. v1's "pruned node = constant regardless of chain age"
      was WRONG: it modelled only the rolling block window and explicitly dropped
      per-account public-key state. Account pubkeys live in ACTIVE state forever
      (needed to verify future txs) and grow with adoption; they are NOT pruned.
      v2 models active state = accounts x per-account-bytes.
  C3. PK IN PER-TX COST. v1 dedup path dropped pk from the stored tx. Correct for
      the recurring tx (pk is in state, not re-stored), but v2 accounts for the
      one-time pk write into active state separately (C2).
  C4. VERIFY-ONLY != FULL PROCESSING. v1 reported crypto verify as ~1.35% of a core
      at 1000 TPS and implied throughput headroom. v2 reports verify-only AND an
      explicit (labelled, NOT measured) full-processing multiplier band, and states
      plainly that end-to-end TPS is gated by state I/O, not crypto.

Decimal SI throughout. No network, no keys, no side effects.
"""
SEC_PER_YEAR = 365.25 * 24 * 3600

# (pk_bytes, sig_bytes, verify_us @4GHz)  -- sources in PQ_SIGNATURE_BENCHMARKS.md
SUITES = {
    "Ed25519(classical)": (32,   64,   94.0),
    "ML-DSA-44":          (1312, 2420, 13.5),
    "ML-DSA-65":          (1952, 3309, 23.0),
    "Falcon-512":         (897,  666,  31.0),
    "SLH-DSA-128s":       (32,   7856, 250.0),
}
TX_BODY = 150
DB_OVERHEAD = 1.25
ACCT_META = 64          # balance + nonce + flags per account (est)
ADDR_BYTES = 48         # SHA-384 address hash in state (est)

TPS_LEVELS = [1, 10, 25, 50, 100, 500, 1000]
YEARS = [1, 5, 10, 25, 50, 100]
# Full-processing cost band relative to bare signature verify (est; NOT measured).
# Dominated by state trie reads/writes + decode + root update + mempool, not crypto.
FULLPROC_LOW, FULLPROC_HIGH = 5, 50

def dec(nbytes):
    """Decimal SI, consistent labels."""
    for unit in ["B", "kB", "MB", "GB", "TB", "PB"]:
        if abs(nbytes) < 1000 or unit == "PB":
            return f"{nbytes:,.1f} {unit}"
        nbytes /= 1000

def recurring_tx_bytes(sig):
    # recurring tx: body + signature (pk already in active state, C3)
    return (TX_BODY + sig) * DB_OVERHEAD

def per_account_state_bytes(pk):
    return (ADDR_BYTES + pk + ACCT_META) * DB_OVERHEAD

def report():
    print("="*120)
    print("CAIRN PQ NETWORK RESOURCE SIMULATION v2 (CORRECTED; decimal SI = 1 GB = 1e9 B)")
    print("="*120)
    print("Reference: 1 TB (decimal) = 0.909 TiB (binary). All tables below are decimal SI.")

    print("\n[1] Recurring tx stored bytes (body+sig, pk in state) and sustained bandwidth (decimal)")
    print(f"{'suite':22}{'tx_bytes':>10}{'@10TPS':>13}{'@100TPS':>13}{'@1000TPS':>14}")
    for s,(pk,sig,v) in SUITES.items():
        tb = recurring_tx_bytes(sig)
        print(f"{s:22}{tb:>10.0f}{dec(tb*10)+'/s':>13}{dec(tb*100)+'/s':>13}{dec(tb*1000)+'/s':>14}")

    print("\n[2] ARCHIVAL history growth (all sigs retained) -- decimal")
    for s,(pk,sig,v) in SUITES.items():
        tb = recurring_tx_bytes(sig)
        print(f"  {s}")
        print("    TPS  " + "".join(f"{str(y)+'yr':>12}" for y in YEARS))
        for tps in TPS_LEVELS:
            row = f"    {tps:>4} "
            for y in YEARS:
                row += f"{dec(tb*tps*SEC_PER_YEAR*y):>12}"
            print(row)

    print("\n[3] ACTIVE-STATE size vs ADOPTION (C2: grows with accounts, NOT pruned)")
    print("    per-account pubkey lives in state forever to verify future txs")
    accts = [1_000_000, 10_000_000, 100_000_000, 1_000_000_000]
    print(f"{'suite':22}{'pk':>6}" + "".join(f"{str(a//1_000_000)+'M acct':>14}" for a in accts))
    for s,(pk,sig,v) in SUITES.items():
        pab = per_account_state_bytes(pk)
        row = f"{s:22}{pk:>6}"
        for a in accts:
            row += f"{dec(pab*a):>14}"
        print(row)

    print("\n[4] PRUNED FULL NODE total = active state (grows) + rolling W-day window (bounded)")
    print("    CORRECTION of v1: total is NOT constant in chain age; it tracks ADOPTION.")
    for s in ["ML-DSA-44", "Falcon-512", "SLH-DSA-128s"]:
        pk,sig,v = SUITES[s]; pab = per_account_state_bytes(pk); tb = recurring_tx_bytes(sig)
        print(f"  {s}:")
        for acct in [1_000_000, 10_000_000, 100_000_000]:
            state = pab*acct
            for W in [30]:
                for tps in [10, 100]:
                    win = tb*tps*SEC_PER_YEAR*(W/365.25)
                    print(f"    {acct//1_000_000:>4}M acct, {W}d window @ {tps:>4}TPS : "
                          f"state={dec(state):>9} + window={dec(win):>9} = {dec(state+win):>9}")

    print("\n[5] CRYPTO VERIFY cost (verify-only) -- fraction of ONE 4GHz core")
    print(f"{'suite':22}" + "".join(f"{str(t)+'TPS':>11}" for t in TPS_LEVELS))
    for s,(pk,sig,v) in SUITES.items():
        row = f"{s:22}"
        for tps in TPS_LEVELS:
            frac = (v*1e-6)*tps
            row += (f"{frac*100:>9.2f}%" if frac < 1 else f"{'>'+str(round(frac,1))+'c':>11}")
        print(row)

    print("\n[6] FULL PROCESSING (C4: verify is NOT the bottleneck; state I/O is).")
    print(f"    Est band = verify x [{FULLPROC_LOW},{FULLPROC_HIGH}] (NOT measured; needs real impl).")
    print(f"    ML-DSA-44 @ various TPS, cores needed for END-TO-END processing:")
    pk,sig,v = SUITES["ML-DSA-44"]
    for tps in [100, 500, 1000]:
        lo = (v*1e-6)*tps*FULLPROC_LOW
        hi = (v*1e-6)*tps*FULLPROC_HIGH
        print(f"      {tps:>4}TPS : verify={ (v*1e-6)*tps*100:.2f}% core ; "
              f"full-proc ~{lo:.2f}-{hi:.2f} core-equiv (state I/O dominated, UNMEASURED)")
    print("    => Do NOT infer achievable TPS from verify headroom. Full-processing TPS")
    print("       must be measured on the real persistent-state implementation.")

if __name__ == "__main__":
    report()
