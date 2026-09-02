"""Proof of Stewardship (PoSt) — Cairn's consensus mechanism.

The core idea, in one line: *the right to build the next block, and the rewards
that flow from it, are earned by stewardship — a blend of committed stake and
sustained contribution — with deliberately diminishing returns on raw wealth so
that no single whale can dominate the commons.*

  1. STEWARDSHIP SCORE   score = personhood · √(stake) · (1 + contribution_bonus)
     - √(stake) makes stake *concave* (anti-whale).
     - contribution_bonus rewards sustained honest participation.
     - personhood (from the identity layer) gates Sybil clones to zero weight.

  2. LEADER ELECTION     a verifiable weighted lottery seeded by the randomness
     beacon (and a round number, for liveness — see below).

  3. REWARDS             a declining subsidy to the builder plus a fee dividend
     shared across all active stewards by (capped) weight — the commons dividend.

DETERMINISM: all consensus arithmetic here is **integer** (fixed-point in
per-mille units). Floating point is never used to decide election or rewards,
because two honest nodes on different CPUs could otherwise round differently and
split the chain. `math.isqrt` is exact. This is a hard requirement for a real L1.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from . import PEBBLES_PER_CRN, crypto

# ---- monetary policy ------------------------------------------------------
MAX_SUPPLY = 100_000_000 * PEBBLES_PER_CRN         # 100M CRN hard cap
INITIAL_SUBSIDY = 50 * PEBBLES_PER_CRN             # block subsidy at genesis-era
SUBSIDY_HALVING_INTERVAL = 500                     # blocks between halvings (short, for demo)

# Split of a block's transaction fees, in per-mille (integer).
BUILDER_FEE_PERMILLE = 100   # 10% to the block's producer; the rest is the commons dividend

# ---- resource limits (DoS resistance) -------------------------------------
# Bounds that keep a single block and a single node's memory from being blown up
# by a flood of transactions. A block that exceeds MAX_TXS_PER_BLOCK is invalid;
# a node stops accepting mempool transactions past MAX_MEMPOOL.
MAX_TXS_PER_BLOCK = 5_000
MAX_MEMPOOL = 20_000

# ---- stewardship scoring (all per-mille integers) -------------------------
PERMILLE = 1000
CONTRIBUTION_BONUS_PER_BLOCK_MILLI = 20   # each honest block adds +2% (20/1000)...
MAX_CONTRIBUTION_BONUS_MILLI = 1000       # ...capped at +100%
MIN_STAKE = 100 * PEBBLES_PER_CRN         # minimum stake to be an active steward

# ---- slashing -------------------------------------------------------------
# Equivocation (signing two different blocks at one height) is the cardinal sin of
# a PoS validator; Cairn burns half the offender's bonded stake (integer-exact).
SLASH_NUM, SLASH_DEN = 1, 2               # burn 1/2 of stake
# Unstaked funds are locked for this many blocks before becoming spendable, and
# stay slashable during that window — so a validator can't equivocate and then
# instantly unstake to dodge the penalty.
UNBONDING_PERIOD = 10


def slash_amount(stake: int) -> int:
    return stake * SLASH_NUM // SLASH_DEN


# ---- BFT finality ---------------------------------------------------------
# A block is finalized once stewards representing strictly MORE than two-thirds of
# total stewardship weight have voted for it. The classic BFT threshold: it
# guarantees safety as long as less than one-third of weight is Byzantine, and two
# conflicting blocks can never both finalize (their >2/3 vote sets must overlap in
# >1/3, which would be provable equivocation).
FINALITY_NUM, FINALITY_DEN = 2, 3


def is_supermajority(voted_weight: int, total_weight: int) -> bool:
    return voted_weight * FINALITY_DEN > FINALITY_NUM * total_weight


# Finality operates on EPOCH boundaries (checkpoints), Casper-FFG style: stewards
# vote on checkpoint blocks rather than every block (far fewer votes), a checkpoint
# is JUSTIFIED at >2/3 weight, and it is FINALIZED only once it AND its direct child
# checkpoint are both justified — the two-phase rule that gives accountable safety.
EPOCH_LENGTH = 5

# Round-timing: a block claiming election round r must carry a timestamp at least
# r * ROUND_DURATION seconds after its parent — so grinding a higher round (to
# self-elect) costs real time. Combined with the fork-choice fewest-rounds rule and
# the networked node's future-timestamp bound, this closes the round-grinding vector.
ROUND_DURATION = 2.0


# ---- per-network parameters ----------------------------------------------
# These define a chain's economics and timing. The defaults are the fast values
# the demos and tests run at; a real launch sets production values in the genesis
# so they are published and verifiable. (Block time is separate — it is the node's
# slot interval. The influence cap lives in governance because it is votable.)
@dataclass
class ChainParams:
    initial_subsidy: int = INITIAL_SUBSIDY
    halving_interval: int = SUBSIDY_HALVING_INTERVAL
    epoch_length: int = EPOCH_LENGTH
    unbonding_period: int = UNBONDING_PERIOD
    min_stake: int = MIN_STAKE
    round_duration: float = ROUND_DURATION

    def to_dict(self) -> dict:
        return {"initial_subsidy": self.initial_subsidy, "halving_interval": self.halving_interval,
                "epoch_length": self.epoch_length, "unbonding_period": self.unbonding_period,
                "min_stake": self.min_stake, "round_duration": self.round_duration}

    @classmethod
    def from_dict(cls, d: dict) -> "ChainParams":
        base = cls()
        if not d:
            return base
        return cls(
            initial_subsidy=int(d.get("initial_subsidy", base.initial_subsidy)),
            halving_interval=int(d.get("halving_interval", base.halving_interval)),
            epoch_length=int(d.get("epoch_length", base.epoch_length)),
            unbonding_period=int(d.get("unbonding_period", base.unbonding_period)),
            min_stake=int(d.get("min_stake", base.min_stake)),
            round_duration=float(d.get("round_duration", base.round_duration)),
        )


DEFAULT_PARAMS = ChainParams()


def is_checkpoint(height: int, epoch: int = EPOCH_LENGTH) -> bool:
    return height > 0 and height % epoch == 0


def last_checkpoint(height: int, epoch: int = EPOCH_LENGTH) -> int:
    """Highest checkpoint height at or below `height` (0 if none)."""
    return (height // epoch) * epoch


@dataclass
class StewardView:
    """A read-only snapshot of a steward used by the consensus math.

    `personhood_milli` in [0, 1000] is the Sybil-resistance factor from the
    identity layer (1000 = a fully-attested unique steward, 0 = an unattested
    clone that carries no weight).
    """
    address: str
    stake: int            # bonded pebbles
    blocks_produced: int
    personhood_milli: int = PERMILLE


def contribution_bonus_milli(blocks_produced: int) -> int:
    return min(MAX_CONTRIBUTION_BONUS_MILLI, blocks_produced * CONTRIBUTION_BONUS_PER_BLOCK_MILLI)


def contribution_bonus(blocks_produced: int) -> float:
    """Human-readable bonus (for display only, never for consensus)."""
    return contribution_bonus_milli(blocks_produced) / PERMILLE


def stewardship_score(stake: int, blocks_produced: int,
                      personhood_milli: int = PERMILLE, min_stake: int = MIN_STAKE) -> int:
    """Integer, deterministic stewardship score (0 if sub-minimum or unattested).

    Only *ratios* of scores are ever used (for election and reward shares), so the
    absolute magnitude is irrelevant — which lets us keep everything as exact
    integers: isqrt(stake) · (1000 + bonus) · personhood.
    """
    if stake < min_stake or personhood_milli <= 0:
        return 0
    base = math.isqrt(stake)  # exact integer square root of the pebble stake
    return base * (PERMILLE + contribution_bonus_milli(blocks_produced)) * personhood_milli


def active_stewards(stewards: list[StewardView], min_stake: int = MIN_STAKE) -> list[StewardView]:
    return [s for s in stewards if s.stake >= min_stake and s.personhood_milli > 0]


# ---- influence cap --------------------------------------------------------
# The sqrt rule bends the curve against whales but cannot alone stop an entity that
# buys a supermajority of supply. So no single steward may wield more than
# MAX_WEIGHT_SHARE_MILLI/1000 of block-building weight; excess is REDISTRIBUTED to
# the others (which also keeps magnitudes stable when the cap is infeasible).
#
# HONEST CAVEAT: a per-identity cap only bites under Sybil resistance — see
# identity.py and LESSONS.md §5.
MAX_WEIGHT_SHARE_MILLI = 300   # 30%
MAX_WEIGHT_SHARE = MAX_WEIGHT_SHARE_MILLI / PERMILLE  # float, for display only


def effective_weights(stewards: list[StewardView],
                      max_weight_share_milli: int = MAX_WEIGHT_SHARE_MILLI,
                      min_stake: int = MIN_STAKE) -> list[int]:
    """Integer stewardship scores, capped at `max_weight_share_milli` each with the
    excess redistributed proportionally. Aligned with `active_stewards(stewards)`."""
    pool = active_stewards(stewards, min_stake)
    w = [stewardship_score(s.stake, s.blocks_produced, s.personhood_milli, min_stake) for s in pool]
    n = len(w)
    if n <= 1:
        return w
    capped = [False] * n
    for _ in range(4 * n + 10):  # converges in at most ~n passes
        total = sum(w)
        if total <= 0:
            break
        ceiling = max_weight_share_milli * total // PERMILLE
        over = [i for i in range(n) if not capped[i] and w[i] > ceiling]
        if not over:
            break
        excess = 0
        for i in over:
            excess += w[i] - ceiling
            w[i] = ceiling
            capped[i] = True
        uncapped = [i for i in range(n) if not capped[i]]
        if not uncapped:
            break  # cap infeasible (too few stewards) -> everyone equal at ceiling
        pool_sum = sum(w[i] for i in uncapped)
        if pool_sum <= 0:
            share = excess // len(uncapped)
            for i in uncapped:
                w[i] += share
            break
        distributed = 0
        for i in uncapped:
            add = excess * w[i] // pool_sum
            w[i] += add
            distributed += add
        w[uncapped[0]] += excess - distributed  # hand dust to one uncapped steward
    return w


def block_subsidy(height: int, already_issued: int, emission_cap: int = MAX_SUPPLY,
                  initial_subsidy: int = INITIAL_SUBSIDY,
                  halving_interval: int = SUBSIDY_HALVING_INTERVAL) -> int:
    """Declining, cap-aware block subsidy (new issuance) at a given height.

    `emission_cap` is the amount that may EVER be issued via subsidy — for a real
    launch this is MAX_SUPPLY minus what was pre-allocated at genesis, so that
    genesis + all emission together never exceed the 100M hard cap.
    """
    halvings = height // halving_interval
    subsidy = initial_subsidy >> halvings if halvings < 64 else 0
    remaining = emission_cap - already_issued
    return max(0, min(subsidy, remaining))


def election_seed(beacon: str, round_no: int) -> str:
    """Seed for leader election. Round 0 uses the beacon directly (stable across
    the pre-liveness history); higher rounds mix the round in so a different,
    still-verifiable leader is chosen when earlier leaders time out."""
    if round_no == 0:
        return beacon
    return crypto.sha256(f"{beacon}:{round_no}".encode())


def elect_leader(stewards: list[StewardView], beacon: str,
                 max_weight_share_milli: int = MAX_WEIGHT_SHARE_MILLI,
                 round_no: int = 0, min_stake: int = MIN_STAKE) -> str | None:
    """Verifiable, deterministic weighted lottery. Integer arithmetic throughout."""
    pool = active_stewards(stewards, min_stake)
    if not pool:
        return None
    weights = effective_weights(stewards, max_weight_share_milli, min_stake)
    total = sum(weights)
    if total <= 0:
        return None
    seed = election_seed(beacon, round_no)
    # Map a 64-bit slice of the seed hash into [0, total), integer-exact.
    draw = (int(seed[:16], 16) * total) >> 64
    acc = 0
    for s, w in zip(pool, weights):
        acc += w
        if draw < acc:
            return s.address
    return pool[-1].address  # unreachable in practice


@dataclass
class RewardPayout:
    producer: str
    subsidy: int                       # new issuance to producer
    builder_fee: int                   # producer's cut of fees
    commons: dict[str, int]            # address -> pebbles (fee dividend)

    @property
    def total_to_producer(self) -> int:
        return self.subsidy + self.builder_fee + self.commons.get(self.producer, 0)


def distribute_rewards(
    producer: str,
    height: int,
    already_issued: int,
    total_fees: int,
    stewards: list[StewardView],
    max_weight_share_milli: int = MAX_WEIGHT_SHARE_MILLI,
    emission_cap: int = MAX_SUPPLY,
    params: ChainParams = DEFAULT_PARAMS,
) -> RewardPayout:
    """Compute the full payout for a block. Integer-exact (no pebbles lost)."""
    subsidy = block_subsidy(height, already_issued, emission_cap,
                            params.initial_subsidy, params.halving_interval)

    builder_fee = total_fees * BUILDER_FEE_PERMILLE // PERMILLE
    commons_pool = total_fees - builder_fee

    pool = active_stewards(stewards, params.min_stake)
    weights = effective_weights(stewards, max_weight_share_milli, params.min_stake)
    total_w = sum(weights)

    commons: dict[str, int] = {}
    distributed = 0
    if total_w > 0 and commons_pool > 0:
        for s, w in zip(pool, weights):
            share = commons_pool * w // total_w
            commons[s.address] = share
            distributed += share
        dust = commons_pool - distributed  # hand rounding dust to the producer
        if dust:
            commons[producer] = commons.get(producer, 0) + dust
    else:
        commons[producer] = commons_pool

    return RewardPayout(producer=producer, subsidy=subsidy,
                        builder_fee=builder_fee, commons=commons)
