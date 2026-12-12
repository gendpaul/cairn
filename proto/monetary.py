"""
proto.monetary — canonical, consensus-enforced monetary policy (Phase VII §3, V-010).

Every validating node computes permitted issuance from CONSENSUS PARAMETERS + block height
alone — no discretionary reward is trusted from a block. The 100M cap is enforced
INDEPENDENTLY of the schedule (a hard ceiling in State.mint_issuance), so even a buggy or
malicious schedule cannot exceed it.

Schedule G is implemented PROVISIONALLY for experimental testnet only (NOT a final monetary
decision). Integer pebbles throughout; floor() guarantees cumulative issuance <= issuable.
"""
from __future__ import annotations

PEB = 10**8                         # pebbles per CRN (8 decimals; smallest unit = Pebble)
CAP_CRN = 100_000_000
CAP_PEB = CAP_CRN * PEB             # 10^16 — the hard maximum native supply
BPY = round(365.25 * 86400 / 5)    # blocks/year at 5s = 6,311,520


class Policy:
    """Interface: permitted_reward(height) -> int pebbles. height 0 = genesis (no reward)."""
    def permitted_reward(self, height: int) -> int: raise NotImplementedError
    def describe(self) -> str: return self.__class__.__name__


class ScheduleGPolicy(Policy):
    """Finite linear decline over L years. Canonical integer implementation."""
    def __init__(self, genesis_supply_peb: int, L_years: int = 128, bpy: int = BPY):
        if genesis_supply_peb < 0:
            raise ValueError("negative genesis supply")
        if genesis_supply_peb > CAP_PEB:
            raise ValueError(f"genesis supply {genesis_supply_peb} exceeds cap {CAP_PEB}")
        self.genesis = genesis_supply_peb
        self.L = L_years
        self.bpy = bpy
        self.issuable = CAP_PEB - genesis_supply_peb
        self.tri = L_years * (L_years + 1) // 2

    def year_reward(self, y: int) -> int:
        if y < 0 or y >= self.L:
            return 0
        return (self.issuable * (self.L - y)) // (self.bpy * self.tri)   # floor

    def permitted_reward(self, height: int) -> int:
        if height <= 0:
            return 0                       # genesis block issues nothing
        return self.year_reward((height - 1) // self.bpy)   # block 1..bpy => year 0

    def cumulative(self, height: int) -> int:
        """Exact cumulative issuance after `height` blocks (for invariant checks)."""
        if height <= 0:
            return 0
        full_years = (height - 1) // self.bpy
        total = sum(self.year_reward(y) * self.bpy for y in range(full_years))
        blocks_into = height - full_years * self.bpy        # blocks in the current year
        total += self.year_reward(full_years) * blocks_into
        return total

    def describe(self) -> str:
        return (f"ScheduleG(genesis={self.genesis} peb, L={self.L}y, bpy={self.bpy}, "
                f"issuable={self.issuable} peb)")


class FixedPolicy(Policy):
    """TEST/BENCH ONLY — constant reward. NOT a valid production monetary policy."""
    def __init__(self, reward: int): self.r = reward
    def permitted_reward(self, height: int) -> int: return self.r if height >= 1 else 0
    def describe(self) -> str: return f"FixedPolicy({self.r}) [TEST-ONLY]"


# ---- experimental/stress vs production issuance classification (Phase IX §6, V-010) ----
# Mainnet economics are NOT finalized (standing directive: "Do not finalize mainnet economics").
# Until a production genesis allocation + schedule are ratified, NO run may be classified as
# production issuance. This makes the stress-vs-production distinction MACHINE-CHECKABLE: numbers
# observed during accelerated stress testing can never be mistaken for the intended production
# schedule, because no production schedule is defined to be mistaken for.
PRODUCTION_GENESIS_PEB = None          # unset => mainnet economics unfinalized


def is_production_genesis(genesis_supply_peb: int) -> bool:
    """True only if mainnet economics are finalized AND this genesis equals the ratified one.
    Always False while PRODUCTION_GENESIS_PEB is None."""
    return PRODUCTION_GENESIS_PEB is not None and genesis_supply_peb == PRODUCTION_GENESIS_PEB


def run_class(genesis_supply_peb: int, policy: "Policy") -> str:
    """Classify a run's monetary regime: 'test-only' (FixedPolicy), 'production' (ratified
    genesis + schedule — currently unreachable), or 'experimental-stress' (everything else,
    including the 72h soak). Reports/tools tag supply figures with this so they are never read
    as production issuance."""
    if isinstance(policy, FixedPolicy):
        return "test-only"
    if is_production_genesis(genesis_supply_peb):
        return "production"
    return "experimental-stress"


def validate_genesis_supply(total_peb: int) -> None:
    """Genesis supply must be a non-negative integer not exceeding the cap."""
    if not isinstance(total_peb, int) or total_peb < 0:
        raise ValueError("genesis supply must be a non-negative integer")
    if total_peb > CAP_PEB:
        raise ValueError(f"genesis supply {total_peb} exceeds hard cap {CAP_PEB}")


def check_supply_invariant(supply_peb: int, height: int, policy: Policy,
                           genesis_supply_peb: int) -> None:
    """Independent invariant: 0 <= supply <= cap, and (for ScheduleG) supply never exceeds
    genesis + scheduled cumulative issuance. Raises on violation. Used on apply/replay/sync."""
    if supply_peb < 0:
        raise ValueError("negative supply")
    if supply_peb > CAP_PEB:
        raise ValueError(f"supply {supply_peb} exceeds hard cap {CAP_PEB}")
    if isinstance(policy, ScheduleGPolicy):
        ceiling = genesis_supply_peb + policy.cumulative(height)
        if supply_peb > ceiling:
            raise ValueError(f"supply {supply_peb} exceeds scheduled ceiling {ceiling} at height {height}")
