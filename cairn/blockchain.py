"""The Cairn blockchain: genesis, mempool, block production, validation, slashing.

Block production is driven by Proof of Stewardship leader election (consensus.py),
seeded by the tip's randomness beacon. Every block is signed by its producer, and
the whole chain can be independently re-derived from genesis and audited — the
check an honest node runs before trusting anyone else's blocks.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import consensus, crypto
from .block import Block, GENESIS_BEACON
from .state import State
from .transaction import Transaction
from . import transaction as txmod

GENESIS_PREV_HASH = "0" * 64
GENESIS_PRODUCER = "crn1genesis" + "0" * 30


def chain_work(blocks: list[Block]) -> tuple[int, int]:
    """Fork-choice score: prefer the longer chain, then the one that skipped the
    fewest election rounds (fewest offline-leader timeouts). Higher tuple wins."""
    return (len(blocks), -sum(b.round_no for b in blocks))


@dataclass
class GenesisAllocation:
    address: str
    balance: int = 0     # CRN (pebbles); if vest_blocks > 0 this is a vesting grant
    stake: int = 0       # bonded stewardship stake (pebbles)
    pub: str = ""        # public key hex (required if seeding a steward)
    vest_blocks: int = 0  # if > 0, `balance` unlocks linearly over this many blocks


class Blockchain:
    def __init__(self, allocations: list[GenesisAllocation],
                 trusted_attesters: list[str] | None = None,
                 require_chain_id: bool = False,
                 params: consensus.ChainParams | None = None):
        self.allocations = list(allocations)
        self.trusted_attesters = list(trusted_attesters or [])  # attester public keys
        self.require_chain_id = require_chain_id
        self.params = params or consensus.ChainParams()   # per-network economics/timing
        self.state = self._build_genesis_state()
        self.blocks: list[Block] = [self._genesis_block(self.state)]
        self.state.record_block_hash(0, self.blocks[0].hash)
        # The network id is the genesis hash; bind it now that genesis exists.
        self.network_id = self.blocks[0].hash
        self.state.network_id = self.network_id
        # Optional weak-subjectivity anchor (height, hash): a fresh node will refuse
        # any chain that disagrees with it, protecting against long-range forks.
        self.weak_subjectivity: tuple[int, str] | None = None
        self.mempool: list[Transaction] = []

    # ---- genesis ----------------------------------------------------------
    def _build_genesis_state(self) -> State:
        state = State()
        state.require_chain_id = self.require_chain_id
        state.params = self.params
        for pub in self.trusted_attesters:
            state.registry.add_trusted_attester(pub)
        self._apply_genesis_allocations(state, self.allocations)
        # Record what genesis pre-allocated, so emission is capped to keep
        # genesis + all future subsidy within the 100M hard cap.
        state.genesis_supply = state.total_supply()
        return state

    @staticmethod
    def _apply_genesis_allocations(state: State, allocations: list[GenesisAllocation]) -> None:
        for a in allocations:
            if a.balance:
                state.credit_genesis(a.address, a.balance, a.pub)
                if a.vest_blocks:
                    # The whole grant starts locked and vests linearly from genesis.
                    state.set_vesting(a.address, a.balance, 0, a.vest_blocks)
            if a.stake:
                if not a.pub:
                    raise ValueError("genesis steward needs a public key")
                state.bond_genesis(a.address, a.stake, a.pub)
                # Founding validators are personhood-verified at genesis. Later
                # stewards must earn personhood through trusted attestations.
                state.registry.verify_genesis(a.address)

    @staticmethod
    def _genesis_block(state: State) -> Block:
        g = Block(
            height=0, prev_hash=GENESIS_PREV_HASH, producer=GENESIS_PRODUCER,
            transactions=[], timestamp=0.0, prev_beacon=GENESIS_BEACON, randao_reveal="",
        )
        g.state_root = state.root()
        g.reward_summary = {"note": "genesis — the first stone"}
        return g

    # ---- accessors --------------------------------------------------------
    @property
    def tip(self) -> Block:
        return self.blocks[-1]

    @property
    def height(self) -> int:
        return self.tip.height

    @property
    def finalized_height(self) -> int:
        return self.state.finalized_height

    @property
    def finalized_hash(self) -> str:
        return self.state.finalized_hash

    @property
    def justified_height(self) -> int:
        return self.state.justified_height

    def next_leader(self, round_no: int = 0) -> str | None:
        """The steward elected to build the next block at `round_no`.

        Round 0 is the primary leader; higher rounds elect backup leaders used when
        earlier ones time out (liveness — see p2p.py).
        """
        return consensus.elect_leader(self.state.steward_views(), self.tip.beacon,
                                      self.state.gov.params.max_weight_share_milli, round_no,
                                      self.state.params.min_stake)

    # ---- mempool ----------------------------------------------------------
    def submit(self, tx: Transaction) -> tuple[bool, str]:
        if not tx.is_structurally_valid():
            return False, "structurally invalid transaction"
        if len(self.mempool) >= consensus.MAX_MEMPOOL:
            return False, "mempool full"           # DoS guard: bound memory use
        self.mempool.append(tx)
        return True, tx.txid

    # ---- block production -------------------------------------------------
    def produce_block(self, producer_private_key: str, round_no: int = 0) -> Block:
        """Build, execute, and sign the next block as the elected steward.

        `round_no` > 0 means earlier-round leaders timed out and this is a backup
        leader stepping in — the mechanism that keeps the chain live.
        """
        producer_pub = crypto.public_key_hex(producer_private_key)
        producer = crypto.address_from_public_key(producer_pub)

        elected = self.next_leader(round_no)
        if elected is None:
            raise RuntimeError("no active stewards — cannot produce a block")
        if elected != producer:
            raise PermissionError(
                f"not this steward's turn: protocol elected {elected} at round {round_no}"
            )

        self.state.current_height = self.height + 1
        self.state.mature_unbonding(self.state.current_height)  # release matured unstakes
        steward_snapshot = self.state.steward_views()  # weights at block start

        included, total_fees = self._select_and_apply(self.state)

        payout = consensus.distribute_rewards(
            producer=producer, height=self.height + 1,
            already_issued=self.state.issued, total_fees=total_fees,
            stewards=steward_snapshot,
            max_weight_share_milli=self.state.gov.params.max_weight_share_milli,
            emission_cap=consensus.MAX_SUPPLY - self.state.genesis_supply,
            params=self.state.params,
        )
        self.state.apply_rewards(payout)
        self.state.record_block_produced(producer)
        # Governance: tally and enact any proposal whose window closed this block.
        self.state.gov.finalize_due(self.state.current_height,
                                    self.state.registry, self.state.gov.params)
        # BFT finality: advance the finalized point from votes seen so far.
        self.state.check_finality()

        # Timestamp respects the round-time binding (and never goes backwards).
        ts = round(max(time.time(), self.tip.timestamp + round_no * self.state.params.round_duration), 3)
        block = Block(
            height=self.height + 1, prev_hash=self.tip.hash,
            producer=producer, producer_pub=producer_pub, transactions=included,
            timestamp=ts, prev_beacon=self.tip.beacon,
            round_no=round_no,
        )
        block.make_reveal(producer_private_key)  # advance the randomness beacon
        block.state_root = self.state.root()
        block.reward_summary = {
            "subsidy": payout.subsidy, "builder_fee": payout.builder_fee,
            "commons_distributed": sum(payout.commons.values()),
            "commons_recipients": len(payout.commons), "total_fees": total_fees,
        }
        block.sign(producer_private_key)         # authorship + equivocation evidence

        self.state.record_block_hash(block.height, block.hash)
        self.blocks.append(block)
        included_ids = {tx.txid for tx in included}
        self.mempool = [t for t in self.mempool if t.txid not in included_ids]
        return block

    def _select_and_apply(self, state: State) -> tuple[list[Transaction], int]:
        included: list[Transaction] = []
        total_fees = 0
        remaining = sorted(self.mempool, key=lambda t: (t.sender, t.nonce))
        progressed = True
        while progressed and len(included) < consensus.MAX_TXS_PER_BLOCK:
            progressed = False
            for tx in list(remaining):
                if len(included) >= consensus.MAX_TXS_PER_BLOCK:
                    break                          # cap block size (DoS guard)
                ok, _ = state.can_apply(tx)
                if ok:
                    total_fees += state.apply_transaction(tx)
                    included.append(tx)
                    remaining.remove(tx)
                    progressed = True
        return included, total_fees

    # ---- slashing (on-chain, via an EVIDENCE transaction) -----------------
    def report_equivocation(self, block_a: Block, block_b: Block,
                            reporter_private_key: str, nonce: int) -> tuple[bool, str]:
        """Build, sign, and submit an on-chain EVIDENCE transaction reporting that a
        steward signed two conflicting blocks. The slash is applied deterministically
        when the transaction is included in a block (so every node agrees), not by a
        local side effect. Anyone may report; the reporter pays only the fee.
        """
        reporter_pub = crypto.public_key_hex(reporter_private_key)
        tx = txmod.new_evidence(reporter_pub, block_a.to_dict(), block_b.to_dict(), 0, nonce)
        tx.sign(reporter_private_key)
        return self.submit(tx)

    # ---- executing a block built elsewhere --------------------------------
    def _execute_block(self, state: State, block: Block, parent: Block) -> tuple[bool, str]:
        """Validate `block` against `state`/`parent` and apply it to `state`.

        This is the shared core used by both the audit (replaying our own chain)
        and `accept_block` (ingesting a peer's block). It checks the hash link,
        the producer signature and beacon reveal, that the producer was the elected
        leader, then re-executes the transactions and rewards and confirms the
        resulting state root matches what the block committed to.
        """
        if block.prev_hash != parent.hash:
            return False, "prev_hash does not match parent"
        if block.height != parent.height + 1:
            return False, "non-sequential height"
        if len(block.transactions) > consensus.MAX_TXS_PER_BLOCK:
            return False, "block exceeds max transactions"
        # Round-time binding: a higher election round must be backed by a later
        # timestamp, so a steward cannot grind `round_no` to self-elect for free.
        if block.timestamp < parent.timestamp + block.round_no * state.params.round_duration:
            return False, "timestamp too early for its election round"
        if block.prev_beacon != parent.beacon:
            return False, "beacon discontinuity"
        if not block.is_reveal_valid():
            return False, "invalid beacon reveal"
        if not block.is_signature_valid():
            return False, "invalid producer signature"

        elected = consensus.elect_leader(state.steward_views(), parent.beacon,
                                         state.gov.params.max_weight_share_milli, block.round_no,
                                         state.params.min_stake)
        if elected != block.producer:
            return False, f"wrong producer: protocol elected {elected} at round {block.round_no}"

        state.current_height = block.height
        state.mature_unbonding(block.height)      # release matured unstakes
        snapshot = state.steward_views()
        total_fees = 0
        for tx in block.transactions:
            ok, why = state.can_apply(tx)
            if not ok:
                return False, f"invalid tx: {why}"
            total_fees += state.apply_transaction(tx)
        payout = consensus.distribute_rewards(
            producer=block.producer, height=block.height, already_issued=state.issued,
            total_fees=total_fees, stewards=snapshot,
            max_weight_share_milli=state.gov.params.max_weight_share_milli,
            emission_cap=consensus.MAX_SUPPLY - state.genesis_supply,
            params=state.params,
        )
        state.apply_rewards(payout)
        state.record_block_produced(block.producer)
        state.gov.finalize_due(block.height, state.registry, state.gov.params)
        state.check_finality()

        if state.root() != block.state_root:
            return False, "state root mismatch"
        state.record_block_hash(block.height, block.hash)
        return True, "ok"

    def accept_block(self, block: Block) -> tuple[bool, str]:
        """Ingest a block from a peer: trial-apply on a state clone, adopt if valid.

        Returns (accepted, reason). A block we already have or that isn't the next
        one is politely declined (the caller may then trigger a sync).
        """
        if block.height <= self.height:
            return False, "already have this height"
        if block.height > self.height + 1:
            return False, "ahead of us — sync needed"
        trial = self.state.clone()
        ok, msg = self._execute_block(trial, block, self.tip)
        if not ok:
            return False, msg
        self.state = trial
        self.blocks.append(block)
        included = {tx.txid for tx in block.transactions}
        self.mempool = [t for t in self.mempool if t.txid not in included]
        return True, "accepted"

    def blocks_from(self, height: int) -> list[Block]:
        """Return our blocks at `height` and above (for serving a peer's sync).

        Blocks are contiguous from genesis (index == height), so we slice by index in
        O(k) rather than scanning the whole chain O(n) on every sync request.
        """
        if height <= 0:
            return list(self.blocks)
        return self.blocks[height:] if height < len(self.blocks) else []

    def try_adopt(self, blocks: list[Block]) -> tuple[bool, str]:
        """Fork choice: adopt a peer's chain if it is longer and fully valid.

        Rebuilds a fresh state from genesis and replays the candidate chain; only
        if every block validates and it is strictly longer than ours do we switch.
        """
        if not blocks or blocks[0].hash != self.blocks[0].hash:
            return False, "different genesis"
        # WEAK SUBJECTIVITY: refuse any chain that disagrees with the trusted anchor,
        # so a freshly-synced node can't be fooled by a long-range fork.
        ws = self.weak_subjectivity
        if ws is not None and ws[0] < len(blocks) and blocks[ws[0]].hash != ws[1]:
            return False, "candidate conflicts with weak-subjectivity checkpoint"
        # BFT SAFETY: never revert a finalized block. A candidate chain must contain
        # our finalized block at the finalized height, or we refuse it outright.
        fh = self.state.finalized_height
        if fh > 0:
            if fh >= len(blocks) or blocks[fh].hash != self.state.finalized_hash:
                return False, "candidate would revert a finalized block — rejected"
        if chain_work(blocks) <= chain_work(self.blocks):
            return False, "not better than current chain"
        state = self._build_genesis_state()
        state.network_id = blocks[0].hash
        for i in range(1, len(blocks)):
            ok, msg = self._execute_block(state, blocks[i], blocks[i - 1])
            if not ok:
                return False, f"candidate invalid at height {i}: {msg}"
        self.blocks = list(blocks)
        self.state = state
        seen = {tx.txid for b in blocks for tx in b.transactions}
        self.mempool = [t for t in self.mempool if t.txid not in seen]
        return True, f"adopted better chain (height {len(blocks) - 1})"

    # ---- independent audit ------------------------------------------------
    def audit(self) -> tuple[bool, str]:
        """Re-derive the entire chain from genesis and verify every guarantee.

        Rebuilds a fresh world state from the genesis allocations and replays each
        block, checking at every step:
          - the hash link to the parent,
          - the producer's signature and randomness-beacon reveal,
          - that the producer really was the steward the protocol elected,
          - beacon continuity, and
          - that re-executing the block reproduces its committed state root.
        This is the check that makes the chain trustless: anyone can run it.
        """
        state = self._build_genesis_state()
        expected_genesis = self._genesis_block(state)
        if self.blocks[0].hash != expected_genesis.hash:
            return False, "genesis mismatch"
        state.record_block_hash(0, expected_genesis.hash)
        state.network_id = expected_genesis.hash   # needed for chain-id enforcement on replay

        for i in range(1, len(self.blocks)):
            ok, msg = self._execute_block(state, self.blocks[i], self.blocks[i - 1])
            if not ok:
                return False, f"block {i}: {msg}"

        return True, f"audited {len(self.blocks)} blocks from genesis — all valid"

    # backwards-compatible name
    def validate_chain(self) -> tuple[bool, str]:
        return self.audit()
