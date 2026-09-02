"""Blocks for Cairn.

Every block is *signed by its producer* and carries a contribution to an
unbiasable randomness beacon (the "randao"). Both are lessons taken directly from
how real Proof-of-Stake systems were attacked:

  - SIGNED BLOCKS make authorship provable. If a steward ever signs two different
    blocks at the same height, that pair of signatures is cryptographic evidence
    of equivocation and can be used to *slash* them (see consensus.slash / state).

  - THE RANDAO BEACON removes "stake grinding". Leader election for the next block
    is seeded by the current tip's beacon value. Each producer advances the beacon
    with `randao_reveal = Sign(producer, "randao:height:prev_beacon")`. Because
    Ed25519 signatures are deterministic, a producer has exactly ONE possible
    reveal for a given message — they cannot try thousands of variations to steer
    who gets elected next. (A production chain would use a dedicated VRF such as
    ECVRF; a deterministic signature is a faithful, if simpler, stand-in. The one
    residual bias — a producer choosing to skip their slot — is documented in
    LESSONS.md.)
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field

from . import crypto, vrf
from .transaction import Transaction

GENESIS_BEACON = crypto.sha256(b"cairn-genesis-beacon")


def merkle_root(txids: list[str]) -> str:
    """A standard binary Merkle root over transaction ids."""
    if not txids:
        return crypto.sha256(b"")  # empty-block sentinel
    layer = list(txids)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])  # duplicate last if odd
        nxt = []
        for i in range(0, len(layer), 2):
            nxt.append(hashlib.sha256((layer[i] + layer[i + 1]).encode()).hexdigest())
        layer = nxt
    return layer[0]


def randao_message(height: int, prev_beacon: str, round_no: int = 0) -> bytes:
    """The exact bytes a producer signs to advance the randomness beacon."""
    return f"randao:{height}:{round_no}:{prev_beacon}".encode()


@dataclass
class Block:
    height: int
    prev_hash: str
    producer: str                        # address of the elected steward
    producer_pub: str = ""               # producer public key (for signature checks)
    transactions: list[Transaction] = field(default_factory=list)
    timestamp: float = field(default_factory=lambda: round(time.time(), 3))
    state_root: str = ""                 # filled in after execution
    prev_beacon: str = GENESIS_BEACON    # beacon value this block builds on
    randao_reveal: str = ""              # producer's deterministic beacon contribution
    signature: str = ""                  # producer's signature over the block hash
    round_no: int = 0                    # leader-election round (0 = primary leader)
    reward_summary: dict = field(default_factory=dict)

    # ---- derived values ---------------------------------------------------
    @property
    def tx_root(self) -> str:
        return merkle_root([tx.txid for tx in self.transactions])

    @property
    def beacon(self) -> str:
        """The new randomness beacon after this block: H(prev_beacon || VRF output).

        The randomness comes from the producer's ECVRF output (beta) — a value fixed
        by their key and the input, which they cannot bias. See vrf.py.
        """
        if not self.randao_reveal:
            return crypto.sha256((self.prev_beacon + "").encode())   # genesis
        beta = vrf.beta_from_proof(self.randao_reveal) or ""
        return crypto.sha256((self.prev_beacon + beta).encode())

    def header_bytes(self) -> bytes:
        header = {
            "height": self.height,
            "prev_hash": self.prev_hash,
            "producer": self.producer,
            "producer_pub": self.producer_pub,
            "timestamp": self.timestamp,
            "tx_root": self.tx_root,
            "state_root": self.state_root,
            "prev_beacon": self.prev_beacon,
            "randao_reveal": self.randao_reveal,
            "round_no": self.round_no,
        }
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()

    @property
    def hash(self) -> str:
        return crypto.sha256(self.header_bytes())

    # ---- signing / authentication ----------------------------------------
    def make_reveal(self, producer_private_key: str) -> None:
        """Advance the beacon with an ECVRF proof over this block's slot."""
        _, proof = vrf.prove(
            producer_private_key, randao_message(self.height, self.prev_beacon, self.round_no)
        )
        self.randao_reveal = proof

    def sign(self, producer_private_key: str) -> None:
        self.signature = crypto.sign(producer_private_key, self.hash.encode())

    def is_reveal_valid(self) -> bool:
        """Verify the producer's ECVRF proof (their Ed25519 pubkey is the VRF key)."""
        if not self.producer_pub or not self.randao_reveal:
            return False
        return vrf.verify(
            self.producer_pub,
            randao_message(self.height, self.prev_beacon, self.round_no),
            self.randao_reveal,
        ) is not None

    def is_signature_valid(self) -> bool:
        if not self.producer_pub or not self.signature:
            return False
        # The producer address must be the one derived from the signing key.
        if crypto.address_from_public_key(self.producer_pub) != self.producer:
            return False
        return crypto.verify(self.producer_pub, self.signature, self.hash.encode())

    # ---- serialization ----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "height": self.height, "hash": self.hash, "prev_hash": self.prev_hash,
            "producer": self.producer, "producer_pub": self.producer_pub,
            "timestamp": self.timestamp, "tx_root": self.tx_root,
            "state_root": self.state_root, "prev_beacon": self.prev_beacon,
            "randao_reveal": self.randao_reveal, "beacon": self.beacon,
            "signature": self.signature, "round_no": self.round_no,
            "reward_summary": self.reward_summary,
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        return cls(
            height=d["height"], prev_hash=d["prev_hash"], producer=d["producer"],
            producer_pub=d.get("producer_pub", ""),
            transactions=[Transaction.from_dict(t) for t in d.get("transactions", [])],
            timestamp=d["timestamp"], state_root=d.get("state_root", ""),
            prev_beacon=d.get("prev_beacon", GENESIS_BEACON),
            randao_reveal=d.get("randao_reveal", ""),
            signature=d.get("signature", ""),
            round_no=d.get("round_no", 0),
            reward_summary=d.get("reward_summary", {}),
        )
