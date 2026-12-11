"""
Cairn Phase III isolated prototype package.

Architecture-neutral foundations ONLY (authorized Phase III engineering):
  crypto_core  compiled PQ signatures + versioned suite registry (agility)
  codec        canonical deterministic binary serialization
  state        hash-based authenticated state commitment (SHA-384 Merkle)
  store        persistent SQLite storage + crash recovery + deterministic replay
  ledger       neutral signed-record pipeline (does NOT commit to account vs UTXO)

Does not import or modify the original cairn/ package. No networking, no consensus,
no production deployment. See audit/*PROTOTYPE_REPORT.md for measured results.
"""
