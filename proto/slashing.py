"""
proto.slashing — provisional equivocation slashing policy (Phase VIII §5, V-024).

Deterministic and bounded. The penalty FRACTION is an explicitly PROVISIONAL TESTNET parameter;
no reviewed economic penalty rule is finalized. Slashing BURNS stake (reduces supply) so monetary
conservation is preserved and the 100M cap is trivially respected.
"""
from __future__ import annotations

# PROVISIONAL TESTNET PARAMETER — not a finalized economic rule.
SLASH_FRACTION_BPS = 500           # 5.00% of the offender's stake per proven equivocation


def slash_amount(stake: int, bps: int = SLASH_FRACTION_BPS) -> int:
    """Deterministic integer penalty: floor(stake * bps / 10_000), bounded to [0, stake]."""
    if stake <= 0:
        return 0
    return max(0, min(stake, (stake * bps) // 10_000))
