"""
ephemeral_retention.py — Program E: retention-window & set-growth model (Phase IV §6).
Models the growth of permanent integrity sets vs rolling validation state across the
required windows. Reproducible, stdlib. Run: python ephemeral_retention.py
"""
BLOCK_S = 5.0
BLOCKS_PER_DAY = int(86400/BLOCK_S)          # 17,280
WINDOWS = {"10 blk":10, "20 blk":20, "100 blk":100, "1000 blk":1000,
           "1 day":BLOCKS_PER_DAY, "7 day":7*BLOCKS_PER_DAY, "30 day":30*BLOCKS_PER_DAY}
TX_RATES = [1, 10, 100]                      # tx/s (shielded notes)
# per-note sizes (PQ shielded, rough): commitment 48B(SHA-384), nullifier 48B,
# encrypted note ~200B, PQ proof (STARK/lattice) 10-50KB (LARGE — the frontier cost)
C_B, N_B, ENC_B = 48, 48, 200
PROOF_B = 20_000                             # optimistic PQ proof size placeholder

print("="*92)
print("PROGRAM E — ephemeral retention & set growth (5s blocks; PQ-shielded notes)")
print("="*92)
print(f"blocks/day = {BLOCKS_PER_DAY:,}")

print("\n[1] ROLLING WINDOW on-disk size (commitments+nullifiers+enc notes+proofs held):")
print("window".ljust(10)+"blocks".rjust(9)+ "".join(f"{f'{r}tx/s':>16}" for r in TX_RATES))
for name,wb in WINDOWS.items():
    row=name.ljust(10)+f"{wb:>9,}"
    for r in TX_RATES:
        notes = r*BLOCK_S*wb
        gib = notes*(C_B+N_B+ENC_B+PROOF_B)/2**30
        row+=f"{gib:>14.3f}G"
    print(row)

print("\n[2] PERMANENT set growth (cannot be pruned without risking double-spend/supply):")
print("  nullifier+commitment set only (no proofs/enc notes kept permanently)")
print("rate".ljust(8)+f"{'per day':>14}{'1yr':>14}{'10yr':>16}{'100yr':>18}")
for r in TX_RATES:
    per_day = r*86400
    def sz(n): return n*(C_B+N_B)/2**30
    print(f"{r:>3}tx/s".ljust(8)+f"{per_day:>14,}"
          +f"{sz(per_day*365):>12.2f}G"+f"{sz(per_day*365*10):>14.2f}G"
          +f"{sz(per_day*365*100):>16.2f}G")

print("\n[3] interpretation")
print("  - ROLLING window is dominated by PROOF size, not notes. At 100tx/s a 7-day")
print("    window is ~hundreds of GB IF full proofs are retained -> proofs must NOT be")
print("    kept in the rolling set; only commitments+nullifiers need persistence.")
print("  - PERMANENT nullifier set grows UNBOUNDED: at 10tx/s ~30GB/yr, ~295GB/10yr.")
print("    This is the real scaling problem: double-spend prevention needs the nullifier")
print("    set (or an accumulator with non-membership proofs), which cannot be pruned")
print("    like historical blocks. 'Pruning' frees block bodies, NOT the nullifier set.")
