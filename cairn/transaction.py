"""Transactions for Cairn.

Cairn uses an account-based model (like Ethereum/Cosmos) with per-account nonces
to prevent replay. Amounts and fees are denominated in *pebbles* (integer),
the smallest unit of CRN.

Two transaction kinds:
  - "transfer": move CRN from sender to recipient.
  - "stake":    commit CRN as stewardship stake (registers/tops up a steward).
                The staked amount is moved into the sender's bonded balance and
                counts toward their Stewardship Score.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict

from . import crypto


TRANSFER = "transfer"
STAKE = "stake"
UNSTAKE = "unstake"
ATTEST = "attest"      # a trusted attester vouches that `to` is a distinct steward
PROPOSE = "propose"    # a steward opens a governance proposal (details in `data`)
VOTE = "vote"          # a steward votes yes/no on a proposal (details in `data`)
FINALIZE = "finalize"  # a steward casts a BFT finality vote for a past block
EVIDENCE = "evidence"  # anyone reports two conflicting signed blocks -> slash
VALID_KINDS = {TRANSFER, STAKE, UNSTAKE, ATTEST, PROPOSE, VOTE, FINALIZE, EVIDENCE}


@dataclass
class Transaction:
    sender_pub: str          # sender public key (hex); address is derived from it
    to: str                  # recipient address (ignored for stake/unstake)
    amount: int              # pebbles
    fee: int                 # pebbles, paid to the steward commons
    nonce: int               # sender's next nonce
    kind: str = TRANSFER
    data: dict = field(default_factory=dict)  # governance payload (propose/vote)
    chain_id: str = ""       # network this tx is valid on (cross-network replay guard)
    timestamp: float = field(default_factory=lambda: round(time.time(), 3))
    signature: str = ""      # filled in by sign()

    # ---- identity helpers -------------------------------------------------
    @property
    def sender(self) -> str:
        return crypto.address_from_public_key(self.sender_pub)

    def signing_bytes(self) -> bytes:
        """Canonical byte representation used for signing / txid.

        Excludes the signature itself. Keys are sorted so the encoding is
        deterministic across machines.
        """
        payload = {
            "sender_pub": self.sender_pub,
            "to": self.to,
            "amount": self.amount,
            "fee": self.fee,
            "nonce": self.nonce,
            "kind": self.kind,
            "data": self.data,
            "chain_id": self.chain_id,
            "timestamp": self.timestamp,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

    @property
    def txid(self) -> str:
        return crypto.sha256(self.signing_bytes())

    def on_chain(self, chain_id: str) -> "Transaction":
        """Bind this transaction to a specific network before signing, so it can't
        be replayed on another Cairn network. Returns self for chaining."""
        self.chain_id = chain_id
        return self

    # ---- signing / verification ------------------------------------------
    def sign(self, private_key_hex: str) -> "Transaction":
        # Guard: the private key must correspond to sender_pub.
        if crypto.public_key_hex(private_key_hex) != self.sender_pub:
            raise ValueError("private key does not match sender_pub")
        self.signature = crypto.sign(private_key_hex, self.signing_bytes())
        return self

    def is_signature_valid(self) -> bool:
        if not self.signature:
            return False
        return crypto.verify(self.sender_pub, self.signature, self.signing_bytes())

    # ---- structural validity (independent of chain state) ----------------
    def is_structurally_valid(self) -> bool:
        if self.kind not in VALID_KINDS:
            return False
        if self.amount < 0 or self.fee < 0:
            return False
        if self.nonce < 0:
            return False
        if self.kind in (TRANSFER, ATTEST) and not crypto.is_valid_address(self.to):
            return False
        if self.kind in (ATTEST, EVIDENCE) and self.amount != 0:
            return False  # these move no funds, only a fee
        if not self.is_signature_valid():
            return False
        return True

    # ---- serialization ----------------------------------------------------
    def to_dict(self) -> dict:
        d = asdict(self)
        d["txid"] = self.txid
        d["sender"] = self.sender
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(
            sender_pub=d["sender_pub"],
            to=d["to"],
            amount=int(d["amount"]),
            fee=int(d["fee"]),
            nonce=int(d["nonce"]),
            kind=d.get("kind", TRANSFER),
            data=d.get("data", {}),
            chain_id=d.get("chain_id", ""),
            timestamp=float(d["timestamp"]),
            signature=d.get("signature", ""),
        )


def new_transfer(sender_pub: str, to: str, amount: int, fee: int, nonce: int) -> Transaction:
    return Transaction(sender_pub=sender_pub, to=to, amount=amount, fee=fee, nonce=nonce, kind=TRANSFER)


def new_stake(sender_pub: str, amount: int, fee: int, nonce: int) -> Transaction:
    # `to` is unused for staking; point it at the sender for clarity.
    sender_addr = crypto.address_from_public_key(sender_pub)
    return Transaction(sender_pub=sender_pub, to=sender_addr, amount=amount, fee=fee, nonce=nonce, kind=STAKE)


def new_unstake(sender_pub: str, amount: int, fee: int, nonce: int) -> Transaction:
    sender_addr = crypto.address_from_public_key(sender_pub)
    return Transaction(sender_pub=sender_pub, to=sender_addr, amount=amount, fee=fee, nonce=nonce, kind=UNSTAKE)


def new_attest(attester_pub: str, steward_address: str, fee: int, nonce: int) -> Transaction:
    """A trusted attester vouches on-chain that `steward_address` is a distinct steward."""
    return Transaction(sender_pub=attester_pub, to=steward_address, amount=0, fee=fee, nonce=nonce, kind=ATTEST)


def new_proposal(sender_pub: str, kind: str, payload: dict, fee: int, nonce: int) -> Transaction:
    """A steward opens a governance proposal. `payload` holds the kind-specific fields."""
    sender_addr = crypto.address_from_public_key(sender_pub)
    return Transaction(sender_pub=sender_pub, to=sender_addr, amount=0, fee=fee, nonce=nonce,
                       kind=PROPOSE, data={"kind": kind, "payload": payload})


def new_vote(sender_pub: str, proposal_id: str, approve: bool, fee: int, nonce: int) -> Transaction:
    """A steward votes yes/no on an open proposal."""
    sender_addr = crypto.address_from_public_key(sender_pub)
    return Transaction(sender_pub=sender_pub, to=sender_addr, amount=0, fee=fee, nonce=nonce,
                       kind=VOTE, data={"proposal_id": proposal_id, "approve": bool(approve)})


def new_finality_vote(voter_pub: str, height: int, block_hash: str, fee: int, nonce: int) -> Transaction:
    """A steward attests that the block at `height`/`block_hash` should be final."""
    voter_addr = crypto.address_from_public_key(voter_pub)
    return Transaction(sender_pub=voter_pub, to=voter_addr, amount=0, fee=fee, nonce=nonce,
                       kind=FINALIZE, data={"height": int(height), "block_hash": block_hash})


def new_evidence(reporter_pub: str, block_a: dict, block_b: dict, fee: int, nonce: int) -> Transaction:
    """Report two conflicting signed blocks (equivocation) so the producer is slashed.

    Anyone may submit this; the reporter pays only the fee. `block_a`/`block_b` are
    the two blocks' serialized forms (from Block.to_dict)."""
    reporter_addr = crypto.address_from_public_key(reporter_pub)
    return Transaction(sender_pub=reporter_pub, to=reporter_addr, amount=0, fee=fee, nonce=nonce,
                       kind=EVIDENCE, data={"block_a": block_a, "block_b": block_b})
