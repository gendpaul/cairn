"""World state for Cairn: account balances, nonces, and the steward registry.

Account model:
  - `balance`  : liquid, spendable pebbles.
  - `nonce`    : next expected transaction nonce (replay protection).
  - `stake`    : bonded pebbles committed as stewardship stake (not spendable
                 until unstaked). Counts toward the Stewardship Score.
  - `blocks_produced` : lifetime honest blocks built (drives contribution bonus).

The state also tracks `issued`, the cumulative new issuance, so the MAX_SUPPLY
cap can be enforced exactly.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field

from . import consensus, crypto
from .identity import ValidatorRegistry
from .governance import Governance, PROPOSAL_KINDS, validate_payload as gov_validate_payload
from .transaction import (Transaction, TRANSFER, STAKE, UNSTAKE, ATTEST, PROPOSE, VOTE,
                          FINALIZE, EVIDENCE)


@dataclass
class Account:
    balance: int = 0
    nonce: int = 0
    stake: int = 0
    blocks_produced: int = 0
    pub: str = ""  # last-seen public key (recorded for steward election / display)
    # ---- vesting ----
    # A vesting grant is counted in `balance` but is not spendable until it unlocks
    # linearly from `vest_start` over `vest_duration` blocks. Used for founder /
    # team allocations that vest over time rather than all at once.
    vest_total: int = 0
    vest_start: int = 0
    vest_duration: int = 0
    # ---- unbonding ----
    # Stake being withdrawn: list of [amount, unlock_height]. Locked (not spendable)
    # and still slashable until it matures into balance at unlock_height.
    unbonding: list = field(default_factory=list)


class State:
    def __init__(self) -> None:
        self.accounts: dict[str, Account] = {}
        self.issued: int = 0  # cumulative new issuance (subsidies), for the cap
        self.genesis_supply: int = 0  # total pre-allocated at genesis (caps emission)
        self.params = consensus.ChainParams()  # per-network economics/timing (from genesis)
        self.burned: int = 0  # cumulative stake burned by slashing
        self.jailed: set[str] = set()  # stewards removed for provable misbehaviour
        self.registry = ValidatorRegistry()  # Sybil-resistance / personhood layer
        self.gov = Governance()        # on-chain governance (params + proposals)
        self.current_height: int = 0   # height of the block currently being applied
        self.network_id: str = ""      # this chain's id (genesis hash) for replay protection
        self.require_chain_id: bool = False  # if set, txs must carry the matching chain_id
        # ---- BFT finality (epoch-checkpoint, two-phase Casper-FFG style) ----
        self.finalized_height: int = 0     # highest checkpoint proven final (0 = genesis)
        self.finalized_hash: str = ""      # hash of that finalized checkpoint
        self.justified_height: int = 0     # highest justified checkpoint (>2/3 votes)
        self.justified_hash: str = ""
        self.justified_checkpoints: dict[int, str] = {}  # checkpoint height -> hash (monotonic)
        self.block_hashes: dict[int, str] = {}          # height -> canonical block hash
        self.finality_votes: dict[int, dict[str, set[str]]] = {}  # ckpt height -> hash -> voters
        self.finality_voted: dict[int, set[str]] = {}   # ckpt height -> voters (one vote each)

    def clone(self) -> "State":
        """A deep, independent copy — used to trial-apply a peer's block so an
        invalid block can never corrupt our live state."""
        return copy.deepcopy(self)

    # ---- helpers ----------------------------------------------------------
    def account(self, address: str) -> Account:
        acct = self.accounts.get(address)
        if acct is None:
            acct = Account()
            self.accounts[address] = acct
        return acct

    def balance_of(self, address: str) -> int:
        return self.account(address).balance

    def locked_of(self, address: str, height: int) -> int:
        """Pebbles still locked under a vesting schedule at the given height."""
        a = self.account(address)
        if a.vest_total <= 0 or a.vest_duration <= 0:
            return 0
        elapsed = height - a.vest_start
        if elapsed <= 0:
            return a.vest_total
        if elapsed >= a.vest_duration:
            return 0
        # Linear vesting: locked shrinks proportionally as blocks pass.
        return a.vest_total * (a.vest_duration - elapsed) // a.vest_duration

    def spendable_of(self, address: str, height: int) -> int:
        """Balance that may actually be moved right now (balance minus locked)."""
        return self.account(address).balance - self.locked_of(address, height)

    def set_vesting(self, address: str, total: int, start: int, duration: int) -> None:
        a = self.account(address)
        a.vest_total, a.vest_start, a.vest_duration = total, start, duration

    def nonce_of(self, address: str) -> int:
        return self.account(address).nonce

    def stake_of(self, address: str) -> int:
        return self.account(address).stake

    def total_supply(self) -> int:
        # Count balance, bonded stake, AND funds in the unbonding queue — unbonding
        # pebbles still exist (they return to the owner unless slashed), so leaving
        # them out would break the supply-conservation invariant while unstaking.
        return sum(a.balance + a.stake + sum(x for x, _ in a.unbonding)
                   for a in self.accounts.values())

    def weight_snapshot(self) -> dict[str, int]:
        """Current capped, personhood-gated voting weight of each active steward."""
        views = self.steward_views()
        pool = consensus.active_stewards(views, self.params.min_stake)
        weights = consensus.effective_weights(views, self.gov.params.max_weight_share_milli,
                                              self.params.min_stake)
        return {s.address: w for s, w in zip(pool, weights)}

    def evidence_offender(self, data: dict) -> tuple[str | None, str]:
        """Validate an equivocation-evidence payload; return (offender_addr, msg).

        Valid evidence is two blocks at the same height, by the same producer, with
        different hashes and both signatures verifying — self-certifying proof that
        the producer signed conflicting histories.
        """
        from .block import Block
        try:
            a = Block.from_dict(data["block_a"])
            b = Block.from_dict(data["block_b"])
        except Exception:
            return None, "malformed evidence"
        if a.height != b.height:
            return None, "different height"
        if a.producer != b.producer:
            return None, "different producer"
        if a.hash == b.hash:
            return None, "identical block — no equivocation"
        if not (a.is_signature_valid() and b.is_signature_valid()):
            return None, "a signature does not verify"
        return a.producer, "ok"

    def is_active_steward(self, address: str) -> bool:
        acct = self.account(address)
        return (acct.stake >= self.params.min_stake and address not in self.jailed
                and self.registry.personhood_milli(address) > 0)

    def steward_views(self) -> list[consensus.StewardView]:
        return [
            consensus.StewardView(addr, a.stake, a.blocks_produced,
                                  self.registry.personhood_milli(addr))
            for addr, a in self.accounts.items()
            if a.stake >= self.params.min_stake and addr not in self.jailed
        ]

    # ---- genesis ----------------------------------------------------------
    def credit_genesis(self, address: str, amount: int, pub: str = "") -> None:
        acct = self.account(address)
        acct.balance += amount
        if pub:
            acct.pub = pub

    def bond_genesis(self, address: str, amount: int, pub: str) -> None:
        """Seed an initial steward with bonded stake at genesis."""
        acct = self.account(address)
        acct.stake += amount
        acct.pub = pub

    # ---- transaction application -----------------------------------------
    def can_apply(self, tx: Transaction) -> tuple[bool, str]:
        if not tx.is_structurally_valid():
            return False, "structurally invalid (bad signature or fields)"
        if self.require_chain_id and tx.chain_id != self.network_id:
            return False, "wrong chain_id (cross-network replay blocked)"
        acct = self.account(tx.sender)
        if tx.nonce != acct.nonce:
            return False, f"bad nonce: expected {acct.nonce}, got {tx.nonce}"
        # Vesting: only *spendable* balance (excluding still-locked grants) can move.
        spendable = self.spendable_of(tx.sender, self.current_height)
        if tx.kind in (TRANSFER, STAKE):
            if spendable < tx.amount + tx.fee:
                return False, "insufficient spendable balance (vesting-locked?)"
        elif tx.kind == UNSTAKE:
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
            if acct.stake - tx.amount < 0:
                return False, "cannot unstake more than bonded"
        elif tx.kind == ATTEST:
            if tx.sender_pub not in self.registry.trusted_attesters:
                return False, "sender is not a trusted attester"
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
        elif tx.kind == PROPOSE:
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
            if not self.is_active_steward(tx.sender):
                return False, "only active stewards may propose"
            if tx.data.get("kind") not in PROPOSAL_KINDS:
                return False, "unknown proposal kind"
            if not gov_validate_payload(tx.data["kind"], tx.data.get("payload", {})):
                return False, "invalid or out-of-range proposal payload"
        elif tx.kind == VOTE:
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
            if not self.is_active_steward(tx.sender):
                return False, "only active stewards may vote"
            if not self.gov.is_open(tx.data.get("proposal_id", ""), self.current_height):
                return False, "proposal not open for voting"
        elif tx.kind == EVIDENCE:
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
            offender, why = self.evidence_offender(tx.data)
            if offender is None:
                return False, f"invalid evidence: {why}"
            if self.is_jailed(offender):
                return False, "offender already slashed"
        elif tx.kind == FINALIZE:
            if spendable < tx.fee:
                return False, "insufficient balance for fee"
            if not self.is_active_steward(tx.sender):
                return False, "only active stewards may cast finality votes"
            h = tx.data.get("height", -1)
            # Finality votes target a PAST *checkpoint* block that exists on this
            # chain and isn't already finalized. One vote per steward per checkpoint.
            if not isinstance(h, int) or not consensus.is_checkpoint(h, self.params.epoch_length) or h >= self.current_height:
                return False, "finality vote must target a past checkpoint"
            if h <= self.finalized_height:
                return False, "checkpoint already finalized"
            if h not in self.block_hashes:
                return False, "unknown block height"
            if tx.sender in self.finality_voted.get(h, set()):
                return False, "already voted at this checkpoint"
        return True, "ok"

    def apply_transaction(self, tx: Transaction) -> int:
        """Apply a transaction, mutating state. Returns the fee collected.

        Assumes can_apply() already passed. The fee is *removed* from the sender
        here and returned so the caller can fold it into the block's reward pool.
        """
        acct = self.account(tx.sender)
        acct.pub = tx.sender_pub  # record pubkey so we can display/elect

        if tx.kind == TRANSFER:
            acct.balance -= (tx.amount + tx.fee)
            self.account(tx.to).balance += tx.amount
        elif tx.kind == STAKE:
            acct.balance -= (tx.amount + tx.fee)
            acct.stake += tx.amount
        elif tx.kind == UNSTAKE:
            acct.balance -= tx.fee
            acct.stake -= tx.amount
            # Enter the unbonding queue instead of returning to balance immediately;
            # it matures (becomes spendable) after UNBONDING_PERIOD and stays
            # slashable until then.
            acct.unbonding.append([tx.amount, self.current_height + self.params.unbonding_period])
        elif tx.kind == ATTEST:
            acct.balance -= tx.fee
            self.registry.record_attestation(tx.sender_pub, tx.to)
        elif tx.kind == PROPOSE:
            acct.balance -= tx.fee
            self.gov.create_proposal(
                pid=tx.txid, proposer=tx.sender, kind=tx.data["kind"],
                payload=tx.data.get("payload", {}), height=self.current_height,
                snapshot=self.weight_snapshot(),
            )
        elif tx.kind == VOTE:
            acct.balance -= tx.fee
            self.gov.cast_vote(tx.data["proposal_id"], tx.sender,
                               tx.data.get("approve", False), self.current_height)
        elif tx.kind == FINALIZE:
            acct.balance -= tx.fee
            h, bh = tx.data["height"], tx.data["block_hash"]
            self.finality_votes.setdefault(h, {}).setdefault(bh, set()).add(tx.sender)
            self.finality_voted.setdefault(h, set()).add(tx.sender)
        elif tx.kind == EVIDENCE:
            acct.balance -= tx.fee
            offender, _ = self.evidence_offender(tx.data)
            if offender is not None and not self.is_jailed(offender):
                self.slash(offender)               # deterministic, on-chain slash

        acct.nonce += 1
        return tx.fee

    # ---- rewards ----------------------------------------------------------
    def apply_rewards(self, payout: consensus.RewardPayout) -> None:
        producer = self.account(payout.producer)
        # New issuance (subsidy) — enforce the cap and track cumulative issuance.
        producer.balance += payout.subsidy
        self.issued += payout.subsidy
        # Builder's fee share.
        producer.balance += payout.builder_fee
        # Commons dividend to every active steward.
        for addr, amount in payout.commons.items():
            self.account(addr).balance += amount

    def record_block_produced(self, producer: str) -> None:
        self.account(producer).blocks_produced += 1

    # ---- BFT finality -----------------------------------------------------
    def record_block_hash(self, height: int, block_hash: str) -> None:
        self.block_hashes[height] = block_hash

    def check_finality(self) -> None:
        """Two-phase epoch finality (Casper-FFG style).

        Phase 1 — JUSTIFY: a checkpoint with a >2/3-weight supermajority of votes for
        its canonical hash becomes justified (monotonic; once justified, stays so).
        Phase 2 — FINALIZE: a checkpoint C is finalized once C AND its direct child
        checkpoint C+EPOCH are both justified — two consecutive justified checkpoints.

        Votes count for exactly the (capped, personhood-gated) weight their caster
        wields in consensus.
        """
        views = self.steward_views()
        pool = consensus.active_stewards(views, self.params.min_stake)
        weights = consensus.effective_weights(views, self.gov.params.max_weight_share_milli,
                                              self.params.min_stake)
        wmap = {s.address: w for s, w in zip(pool, weights)}
        total = sum(weights)
        if total <= 0:
            return

        ep = self.params.epoch_length
        # Phase 1: justify any checkpoint below the tip that has the supermajority.
        for h in range(ep, self.current_height, ep):
            if h in self.justified_checkpoints:
                continue
            canonical = self.block_hashes.get(h)
            if canonical is None:
                continue
            voters = self.finality_votes.get(h, {}).get(canonical, set())
            voted = sum(wmap.get(a, 0) for a in voters)
            if consensus.is_supermajority(voted, total):
                self.justified_checkpoints[h] = canonical
                if h > self.justified_height:
                    self.justified_height, self.justified_hash = h, canonical

        # Phase 2: finalize the highest checkpoint whose child is also justified.
        for c in sorted(self.justified_checkpoints):
            if c > self.finalized_height and (c + ep) in self.justified_checkpoints:
                self.finalized_height, self.finalized_hash = c, self.justified_checkpoints[c]

    # ---- slashing ---------------------------------------------------------
    def mature_unbonding(self, height: int) -> None:
        """Move any unbonding entries that have reached their unlock height into
        spendable balance. Called once at the start of each block."""
        for acct in self.accounts.values():
            if not acct.unbonding:
                continue
            still = []
            for amount, unlock in acct.unbonding:
                if height >= unlock:
                    acct.balance += amount
                else:
                    still.append([amount, unlock])
            acct.unbonding = still

    def slash(self, address: str) -> int:
        """Burn the slashing fraction of a steward's at-risk funds and jail them.

        At-risk = bonded stake PLUS anything still unbonding, so unstaking right
        before getting caught does not reduce the penalty. Burned funds leave
        circulation entirely (tracked in `burned`) — nobody profits from a slash.
        """
        acct = self.account(address)
        unbonding_total = sum(a for a, _ in acct.unbonding)
        at_risk = acct.stake + unbonding_total
        amount = consensus.slash_amount(at_risk)
        # Take the burn from bonded stake first, then from unbonding entries.
        remaining = amount
        take = min(remaining, acct.stake)
        acct.stake -= take
        remaining -= take
        for entry in acct.unbonding:
            if remaining <= 0:
                break
            t = min(remaining, entry[0])
            entry[0] -= t
            remaining -= t
        acct.unbonding = [e for e in acct.unbonding if e[0] > 0]
        self.burned += amount
        self.jailed.add(address)
        return amount

    def is_jailed(self, address: str) -> bool:
        return address in self.jailed

    # ---- state root -------------------------------------------------------
    def root(self) -> str:
        """A hash commitment to the full state (a simple ordered digest).

        Production chains use a Merkle-Patricia trie; for this reference client a
        deterministic ordered hash is enough to detect any divergence.
        """
        snapshot = {
            "accounts": {
                addr: [a.balance, a.nonce, a.stake, a.blocks_produced,
                       a.vest_total, a.vest_start, a.vest_duration,
                       sorted(a.unbonding)]
                for addr, a in sorted(self.accounts.items())
            },
            "jailed": sorted(self.jailed),
            "burned": self.burned,
            # The identity registry is consensus-critical (it drives personhood and
            # therefore election), so it is committed to in the state root too.
            "attesters": sorted(self.registry.trusted_attesters),
            "verified": sorted(self.registry.genesis_verified),
            "attestations": {
                addr: sorted(atts)
                for addr, atts in sorted(self.registry.attestations.items())
            },
            "params": self.params.to_dict(),   # commit chain params so a mismatch = a different network
            "governance": self.gov.snapshot_for_root(),
            "finalized": [self.finalized_height, self.finalized_hash],
            "justified": [self.justified_height, self.justified_hash],
            "justified_checkpoints": {str(h): v for h, v in sorted(self.justified_checkpoints.items())},
        }
        blob = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
        return hashlib.sha256(blob).hexdigest()
