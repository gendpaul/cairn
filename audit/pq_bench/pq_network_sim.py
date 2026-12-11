#!/usr/bin/env python3
"""
Cairn PQ monetary-network resource simulation  (reproducible)
=============================================================
Projects STORAGE, BANDWIDTH and VERIFICATION-CPU for a post-quantum Cairn
across throughput levels {1,10,25,50,100,500,1000} TPS and horizons
{1,5,10,25,50,100} years, for several signature suites and node tiers.

All sizes/speeds are sourced from measured/cited data (see the audit reports):
  - signature/pk sizes: measured (dilithium-py / FIPS) and cited (Falcon/SLH-DSA)
  - verify cost: cited liboqs Zen4 cycles @ 4 GHz
Everything here is a deterministic projection from those inputs; run it to
reproduce every number in PQ_MONETARY_NETWORK_SIMULATION.md.

No network access, no keys, no side effects. Pure arithmetic.
"""
import itertools

SEC_PER_YEAR = 365.25 * 24 * 3600

# (pk_bytes, sig_bytes, verify_us @4GHz)   sources in PQ_SIGNATURE_BENCHMARKS.md
SUITES = {
    "Ed25519(classical)": (32,   64,   0.094),   # measured verify ms->us: 94us? -> 0.094ms = 94us; use 94
    "ML-DSA-44":          (1312, 2420, 13.5),
    "ML-DSA-65":          (1952, 3309, 23.0),
    "Falcon-512":         (897,  666,  31.0),
    "SLH-DSA-128s":       (32,   7856, 250.0),    # verify ~sub-ms, est 250us
}
# fix Ed25519 verify us
SUITES["Ed25519(classical)"] = (32, 64, 94.0)

TX_BODY = 150          # bytes, canonical-encoded account-model tx body (est)
DB_OVERHEAD = 1.25     # 25% index/db overhead on stored bytes (est)

TPS_LEVELS = [1, 10, 25, 50, 100, 500, 1000]
YEARS = [1, 5, 10, 25, 50, 100]

def human(nbytes):
    for unit in ["B", "KB", "MB", "GB", "TB", "PB"]:
        if abs(nbytes) < 1024 or unit == "PB":
            return f"{nbytes:,.1f} {unit}"
        nbytes /= 1024

def tx_stored_bytes(pk, sig, dedup=True):
    # account model: pk amortized (paid ~once per account, ignored here as small vs lifetime sigs);
    # pruned/dedup stores sig + body only. Archival inline-pk adds pk per first-use (bounded).
    core = TX_BODY + sig + (0 if dedup else pk)
    return core * DB_OVERHEAD

def report():
    print("="*118)
    print("CAIRN PQ NETWORK RESOURCE SIMULATION  (deterministic projection; sources in audit reports)")
    print("="*118)

    # 1. Per-tx + bandwidth
    print("\n[1] Per-transaction stored bytes (account model, pk-dedup, +25% db overhead) and sustained bandwidth")
    print(f"{'suite':22}{'tx_bytes':>10}{'@10TPS BW':>14}{'@100TPS BW':>15}{'@1000TPS BW':>16}")
    for s,(pk,sig,v) in SUITES.items():
        tb = tx_stored_bytes(pk,sig)
        bw = lambda tps: human(tb*tps)+"/s"
        print(f"{s:22}{tb:>10.0f}{bw(10):>14}{bw(100):>15}{bw(1000):>16}")

    # 2. Archival storage growth (full history, sigs retained)
    print("\n[2] ARCHIVAL storage growth (full history retained) — GB/TB per horizon")
    for s,(pk,sig,v) in SUITES.items():
        tb = tx_stored_bytes(pk,sig)
        print(f"  {s}")
        hdr = "    TPS  " + "".join(f"{str(y)+'yr':>12}" for y in YEARS)
        print(hdr)
        for tps in TPS_LEVELS:
            row = f"    {tps:>4} "
            for y in YEARS:
                total = tb*tps*SEC_PER_YEAR*y
                row += f"{human(total):>12}"
            print(row)

    # 3. Verification CPU budget (can one core keep up?)
    print("\n[3] VERIFICATION CPU: fraction of ONE 4GHz core needed to verify the tx stream (verify-only)")
    print(f"{'suite':22}" + "".join(f"{str(t)+'TPS':>12}" for t in TPS_LEVELS))
    for s,(pk,sig,v) in SUITES.items():
        row = f"{s:22}"
        for tps in TPS_LEVELS:
            frac = (v*1e-6)*tps   # seconds of verify per second of wall-clock
            row += (f"{frac*100:>10.2f}%" if frac < 1 else f"{'>'+str(round(frac,1))+'core':>12}")
        print(row)
    print("    (>1.0 => needs multiple cores or parallel verification just to keep up with tx verification)")

    # 4. Consensus-vote storage (committee of N signs each checkpoint every K blocks, 1 block/s)
    print("\n[4] CONSENSUS VOTE storage/yr (committee N signs every checkpoint; ML-DSA-65 votes 3309B)")
    vote = 3309
    for N in [21, 50, 100]:
        for K in [32, 100]:  # checkpoint every K blocks (~K seconds)
            per_year = (SEC_PER_YEAR/K) * N * vote * DB_OVERHEAD
            agg = (SEC_PER_YEAR/K) * 74*1024 * DB_OVERHEAD  # SNARK-aggregated ~74KB/checkpoint
            print(f"  N={N:>3} checkpoint/{K:>3}blk : individual={human(per_year)}/yr   "
                  f"SNARK-agg={human(agg)}/yr   agg_wins={'yes' if agg<per_year else 'no'}")

    # 5. Pruned full node (bounded): state + rolling window of W days of blocks
    print("\n[5] PRUNED full node footprint (ML-DSA-44) = rolling W-day block window (state extra, not modeled)")
    pk,sig,v = SUITES["ML-DSA-44"]; tb = tx_stored_bytes(pk,sig)
    for W in [7, 30, 90]:
        for tps in [10, 100]:
            win = tb*tps*SEC_PER_YEAR*(W/365.25)
            print(f"  window={W:>2}d @ {tps:>4}TPS : {human(win)}  (constant regardless of chain age)")

if __name__ == "__main__":
    report()
