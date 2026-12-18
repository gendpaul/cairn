"""
proto.crypto_core — compiled PQ signature core + versioned suite registry.

ISOLATED PROTOTYPE (Phase III). Does NOT import or modify the cairn/ package.
Architecture-neutral: knows nothing about accounts vs UTXO.

Backend: `pqcrypto` (compiled PQClean C). ML-DSA-44/65 (FIPS 204) + SLH-DSA-128s
(FIPS 205) as a conservative fallback/break-glass suite. A liboqs backend can be
slotted behind the same SuiteSpec interface for AVX2-optimized speed on target HW.

Design goals demonstrated here:
  - every key/signature is tagged with a u16 suite_id (crypto-agility)
  - the registry is an ALLOWLIST: an unknown or non-ACTIVE suite is rejected
  - domain separation: a signature is bound to a context tag; cross-context replay fails
  - verify() is normalized to return bool (pqcrypto raises on failure)
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional
import hashlib

from pqcrypto.sign import ml_dsa_44, ml_dsa_65, slh_dsa_sha2_128s


class Status(Enum):
    PROPOSED = 0      # registered, not yet valid for new signatures
    ACTIVE = 1        # valid for signing + verifying
    DEPRECATED = 2    # verify-only (migration window)
    RETIRED = 3       # invalid (rejected)


@dataclass(frozen=True)
class SuiteSpec:
    suite_id: int
    name: str
    pk_len: int
    sig_len: int
    _keygen: Callable
    _sign: Callable
    _verify: Callable
    status: Status = Status.ACTIVE

    def keygen(self):
        return self._keygen()

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return self._sign(sk, msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        # pqcrypto raises on invalid; normalize to bool.
        try:
            self._verify(pk, msg, sig)
            return True
        except Exception:
            return False


def _mldsa44():
    return SuiteSpec(0x0001, "ML-DSA-44", ml_dsa_44.PUBLIC_KEY_SIZE, ml_dsa_44.SIGNATURE_SIZE,
                     ml_dsa_44.keygen, ml_dsa_44.sign, ml_dsa_44.verify, Status.ACTIVE)

def _mldsa65():
    return SuiteSpec(0x0002, "ML-DSA-65", ml_dsa_65.PUBLIC_KEY_SIZE, ml_dsa_65.SIGNATURE_SIZE,
                     ml_dsa_65.keygen, ml_dsa_65.sign, ml_dsa_65.verify, Status.ACTIVE)

def _slhdsa128s():
    return SuiteSpec(0x0010, "SLH-DSA-SHA2-128s", slh_dsa_sha2_128s.PUBLIC_KEY_SIZE,
                     slh_dsa_sha2_128s.SIGNATURE_SIZE, slh_dsa_sha2_128s.keygen,
                     slh_dsa_sha2_128s.sign, slh_dsa_sha2_128s.verify, Status.ACTIVE)


# Domain-separation tags: a signature is only valid under its declared context.
DOMAIN = {
    "tx":       b"crn-tx-v1",
    "vote":     b"crn-vote-v1",
    "gov":      b"crn-gov-v1",
    "receipt":  b"crn-receipt-v1",
    "release":  b"crn-release-v1",
    "p2p":      b"crn-p2p-auth-v1",     # peer-identity handshake (proto.transport, open admission)
    "peer":     b"crn-peer-record-v1",  # signed peer address record (proto.peerbook, V-014)
    "keycheck": b"crn-wallet-keycheck-v1",  # local self-test that a decrypted key matches its address
                                            # (proto.wallet_core.unlock); never sent anywhere
}

# Correction (PHASE_III_CORRECTIONS #10): the signed preimage must bind the
# network id, protocol version, suite id, and tx-type context — not just a tag —
# so a signature cannot be replayed across networks, versions, suites, or tx types.
# (The body itself must already be canonical-encoded; see proto/codec.py.)
NETWORK_ID = b"cairn-proto-devnet"   # placeholder; a real genesis sets this
PROTOCOL_VERSION = 1


class SuiteRegistry:
    """Consensus-governed allowlist. Unknown/non-usable suites are rejected."""
    def __init__(self):
        self._suites: dict[int, SuiteSpec] = {}
        for spec in (_mldsa44(), _mldsa65(), _slhdsa128s()):
            self._suites[spec.suite_id] = spec

    def get(self, suite_id: int) -> SuiteSpec:
        spec = self._suites.get(suite_id)
        if spec is None:
            raise ValueError(f"unknown suite_id 0x{suite_id:04x} (not in allowlist)")
        return spec

    def set_status(self, suite_id: int, status: Status):
        s = self.get(suite_id)
        self._suites[suite_id] = SuiteSpec(s.suite_id, s.name, s.pk_len, s.sig_len,
                                           s._keygen, s._sign, s._verify, status)

    def can_sign(self, suite_id: int) -> bool:
        return self.get(suite_id).status == Status.ACTIVE

    def can_verify(self, suite_id: int) -> bool:
        return self.get(suite_id).status in (Status.ACTIVE, Status.DEPRECATED)

    def _domain_msg(self, context: str, suite_id: int, msg: bytes) -> bytes:
        # Correction #10: bind network id, protocol version, suite id, and tx-type
        # context into the signed preimage, length-prefixed to avoid ambiguity.
        tag = DOMAIN.get(context)
        if tag is None:
            raise ValueError(f"unknown domain context {context!r}")
        def lp(b: bytes) -> bytes:
            return len(b).to_bytes(2, "big") + b
        return (lp(NETWORK_ID) + PROTOCOL_VERSION.to_bytes(2, "big")
                + suite_id.to_bytes(2, "big") + lp(tag) + msg)

    def sign(self, suite_id: int, context: str, sk: bytes, msg: bytes) -> bytes:
        if not self.can_sign(suite_id):
            raise ValueError(f"suite 0x{suite_id:04x} not ACTIVE for signing")
        return self.get(suite_id).sign(sk, self._domain_msg(context, suite_id, msg))

    def verify(self, suite_id: int, context: str, pk: bytes, msg: bytes, sig: bytes) -> bool:
        # Acceptance verify for NEW data: enforces suite status (ACTIVE/DEPRECATED).
        if not self.can_verify(suite_id):
            return False
        return self.get(suite_id).verify(pk, self._domain_msg(context, suite_id, msg), sig)

    def verify_historical(self, suite_id: int, context: str, pk: bytes, msg: bytes, sig: bytes) -> bool:
        # Correction #11: re-validating OLD blocks must stay possible even after a
        # suite is DEPRECATED or RETIRED. Status gates ACCEPTANCE of new data
        # (verify/can_sign), NOT the cryptographic verifiability of history. A
        # RETIRED suite's past signatures remain verifiable here so old blocks are
        # never orphaned by a suite retirement. (A RETIRED suite still cannot sign
        # or be accepted in new blocks.)
        return self.get(suite_id).verify(pk, self._domain_msg(context, suite_id, msg), sig)


# Versioned address: suite_id(2B) || SHA-384(pk)[:32]. pubkey hidden until spend.
# Correction (PHASE_III_CORRECTIONS #2): 32-byte truncation = 256-bit address ->
# ~128-bit classical collision resistance. The former 20-byte (160-bit -> 80-bit
# collision) truncation was too weak for a century-scale / post-quantum target.
ADDR_TRUNC = 32
def address(suite_id: int, pk: bytes) -> str:
    h = hashlib.sha384(pk).digest()[:ADDR_TRUNC]
    return "crn1" + suite_id.to_bytes(2, "big").hex() + h.hex()
