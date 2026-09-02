"""Cairn's identity layer — Sybil resistance for Proof of Stewardship.

WHY THIS EXISTS
---------------
Cairn's anti-whale property comes from weighting block-building power by
`√(stake)` — a concave curve, so big holders get less than proportional power.
But concavity has a dark side proven in scripts/evidence.py: a whale can *split*
one large stake across many wallets and gain MORE total weight, because
`k · √(S/k) = √k · √(S)`. Any purely stake-based rule has this flaw. Anti-whale
weighting is therefore only meaningful if the protocol can tell distinct real
stewards apart from one entity wearing many masks.

That is a Sybil-resistance problem, and it cannot be solved with stake alone. It
requires an *identity* signal from outside the token graph. This module models
that signal as **attestations**: recognised attesters (in a real deployment these
would be proof-of-personhood networks like Worldcoin/BrightID, or a governed
web-of-trust) sign a statement that an address is a distinct steward. A steward's
**personhood score** is derived from how many independent trusted attesters vouch
for it, and that score multiplies their stewardship weight.

THE EFFECT
----------
An entity that cannot obtain more independent attestations cannot profitably
split: the extra wallets have personhood ≈ 0, so they carry ≈ 0 weight, and
splitting a fixed stake across them strictly *lowers* the entity's total power.
Sybil resistance thus reduces to the cost of obtaining independent attestations —
which is exactly where it belongs, and which this module makes explicit and
tunable rather than hiding. (This is the honest state of the art; it does not
claim to have solved proof-of-personhood.)
"""

from __future__ import annotations

from dataclasses import dataclass

from . import crypto

# How many independent trusted attesters are needed for full personhood (= 1.0).
REQUIRED_ATTESTERS = 2


def attestation_message(steward_address: str) -> bytes:
    """The bytes an attester signs to vouch for a steward being a unique entity."""
    return f"cairn-personhood-attestation:{steward_address}".encode()


def sign_attestation(attester_private_key: str, steward_address: str) -> str:
    return crypto.sign(attester_private_key, attestation_message(steward_address))


@dataclass
class Attester:
    """A recognised issuer of personhood attestations (prototype helper)."""
    priv: str
    pub: str

    @classmethod
    def create(cls) -> "Attester":
        priv, pub = crypto.generate_keypair()
        return cls(priv=priv, pub=pub)

    def attest(self, steward_address: str) -> str:
        return sign_attestation(self.priv, steward_address)


class ValidatorRegistry:
    """Tracks which stewards are attested, and computes personhood scores.

    Only attestations from *trusted* attesters count, and only one attestation per
    attester per steward — so a whale cannot fabricate personhood by spinning up
    its own attesters (those attesters are not in the trusted set) or by having one
    attester sign the same wallet many times.
    """

    def __init__(self) -> None:
        self.trusted_attesters: set[str] = set()       # attester public keys
        self.attestations: dict[str, set[str]] = {}     # steward addr -> {attester pubs}
        self.genesis_verified: set[str] = set()         # founding stewards, verified at genesis

    # ---- attester management ---------------------------------------------
    def add_trusted_attester(self, attester_pub: str) -> None:
        self.trusted_attesters.add(attester_pub)

    def verify_genesis(self, steward_address: str) -> None:
        """Mark a founding validator as verified at genesis (personhood = 1.0)."""
        self.genesis_verified.add(steward_address)

    # ---- attestation intake ----------------------------------------------
    def attest(self, attester_pub: str, steward_address: str, signature: str) -> tuple[bool, str]:
        if attester_pub not in self.trusted_attesters:
            return False, "attester is not trusted"
        if not crypto.verify(attester_pub, signature, attestation_message(steward_address)):
            return False, "invalid attestation signature"
        self.attestations.setdefault(steward_address, set()).add(attester_pub)
        return True, "attestation recorded"

    def record_attestation(self, attester_pub: str, steward_address: str) -> tuple[bool, str]:
        """Record an on-chain attestation (used when an ATTEST transaction lands).

        The transaction carrying this was already signed by `attester_pub` and
        validated by the mempool, so no separate signature check is needed here —
        we only enforce that the attester is trusted.
        """
        if attester_pub not in self.trusted_attesters:
            return False, "attester is not trusted"
        self.attestations.setdefault(steward_address, set()).add(attester_pub)
        return True, "attestation recorded"

    # ---- personhood ------------------------------------------------------
    def distinct_attesters(self, steward_address: str) -> int:
        return len(self.attestations.get(steward_address, ()))

    def personhood_milli(self, steward_address: str) -> int:
        """Personhood in [0, 1000] (integer per-mille): 1000 if genesis-verified or
        fully attested, 0 if unattested. Integer so it feeds consensus math exactly.

        A steward with no trusted attestations scores 0 — so Sybil clones carry no
        weight, and splitting a stake across unattested wallets destroys power
        rather than multiplying it.
        """
        if steward_address in self.genesis_verified:
            return 1000
        distinct = self.distinct_attesters(steward_address)
        return min(1000, distinct * 1000 // REQUIRED_ATTESTERS)

    def personhood(self, steward_address: str) -> float:
        """Human-readable personhood in [0, 1] (display only, never consensus)."""
        return self.personhood_milli(steward_address) / 1000
