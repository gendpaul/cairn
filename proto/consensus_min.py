"""
proto.consensus_min — linear-stake BFT finality + deterministic execution (M4, pure logic).

ISOLATED PROTOTYPE. Linear stake is the CONSERVATIVE BASELINE (Proof-of-Stewardship
remains research). No randomness beacon is assumed secure here (see report).

  - deterministic round-robin proposer by height (documented weak-subjectivity: a new
    node must trust a recent finalized checkpoint)
  - deterministic block execution: issuance reward -> proposer, then transfers (fees->proposer)
  - stake-weighted finality: a block is FINAL when >= 2/3 of total stake precommits
  - slashing evidence: two distinct precommits by one validator at one height = double-sign
  - explicit safety/liveness assumptions documented in INTEGRATED_CONSENSUS_REPORT.md
"""
from __future__ import annotations
from dataclasses import dataclass, field
from . import codec
from .crypto_core import SuiteRegistry, address
from .txmodel import State


@dataclass
class Tx:
    frm: str; to: str; amount: int; nonce: int; fee: int
    suite_id: int; pubkey: bytes; sig: bytes = b""
    def signing_bytes(self):
        return codec.encode({"frm": self.frm, "to": self.to, "amount": self.amount,
                             "nonce": self.nonce, "fee": self.fee})

def sign_tx(reg: SuiteRegistry, tx: Tx, sk: bytes) -> Tx:
    tx.sig = reg.sign(tx.suite_id, "tx", sk, tx.signing_bytes()); return tx

def verify_tx(reg: SuiteRegistry, tx: Tx) -> bool:
    if address(tx.suite_id, tx.pubkey) != tx.frm:      # address must bind the pubkey
        return False
    return reg.verify(tx.suite_id, "tx", tx.pubkey, tx.signing_bytes(), tx.sig)


@dataclass
class Block:
    height: int; parent_root: bytes; proposer: str; reward: int
    txs: list = field(default_factory=list)
    new_root: bytes = b""


def proposer_for(height: int, validators: list[str]) -> str:
    return sorted(validators)[height % len(validators)]


def execute_block(reg: SuiteRegistry, state: State, blk: Block, validators: set[str],
                  policy=None) -> None:
    """Deterministically apply a block to `state`. Raises on any invalid tx/mint.

    V-010: issuance is NOT trusted from the block. The node computes the permitted reward
    from `policy` (consensus params) + height; a block whose `reward` field disagrees is
    REJECTED. The hard 100M cap is enforced independently inside State.mint_issuance.
    """
    if blk.proposer not in validators:
        raise ValueError("proposer not a validator")
    # 1) issuance: compute permitted reward from consensus rules; reject mismatch
    if policy is not None:
        expected = policy.permitted_reward(blk.height)
        if blk.reward != expected:
            raise ValueError(f"illegal block reward {blk.reward} != permitted {expected}")
        if expected:
            state.mint_issuance(blk.proposer, expected)     # mint the COMPUTED amount
    elif blk.reward:
        # legacy path (no policy) retained only for isolated unit micro-tests
        state.mint_issuance(blk.proposer, blk.reward)
    # 2) transfers, fees to proposer
    seen = set()
    for tx in blk.txs:
        if (tx.frm, tx.nonce) in seen:
            raise ValueError("duplicate tx in block")
        seen.add((tx.frm, tx.nonce))
        if not verify_tx(reg, tx):
            raise ValueError("invalid signature / address mismatch")
        state.apply_transfer(tx.frm, tx.to, tx.amount, tx.nonce, tx.fee, blk.proposer)


class FinalityTracker:
    """Stake-weighted precommits; finalize at >= 2/3 total stake. Detects double-signs."""
    def __init__(self, stakes: dict[str, int]):
        self.stakes = dict(stakes)
        self.total = sum(stakes.values())
        self.precommits: dict[int, dict[str, bytes]] = {}   # height -> {validator: block_root}
        self.slashable: list[tuple] = []                     # (validator, height, root_a, root_b)

    def precommit(self, height: int, validator: str, block_root: bytes):
        d = self.precommits.setdefault(height, {})
        if validator in d and d[validator] != block_root:
            self.slashable.append((validator, height, d[validator], block_root))  # double-sign
        d[validator] = block_root

    def finalized(self, height: int, block_root: bytes) -> bool:
        d = self.precommits.get(height, {})
        stake_for = sum(self.stakes.get(v, 0) for v, r in d.items() if r == block_root)
        return stake_for * 3 > self.total * 2         # STRICTLY > 2/3 (BFT safety; V-011 review)

    def finalizing_stake_fraction(self, height, block_root):
        d = self.precommits.get(height, {})
        return sum(self.stakes.get(v, 0) for v, r in d.items() if r == block_root) / self.total
