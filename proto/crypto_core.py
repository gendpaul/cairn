"""
proto.crypto_core — compiled PQ signature core + versioned suite registry.

ISOLATED PROTOTYPE (Phase III). Does NOT import or modify the cairn/ package.
Architecture-neutral: knows nothing about accounts vs UTXO.

Backend: `pqcrypto` 1.0.0, Python bindings to Rust code. Its ML-DSA is the `backbone-ml-dsa` crate
(0.2.0); keys and signing randomness come from `getrandom` (the OS source). It is NOT PQClean (an
earlier note said so; corrected 2026-12-19, V-095) and it has no independent audit: Cairn checks it
against NIST ACVP vectors and the pure-Python dilithium-py (audit/pq_bench). ML-DSA-44/65 (FIPS 204) + SLH-DSA-128s
(FIPS 205) as a conservative fallback/break-glass suite. Only ML-DSA-44 is valid on the chain
(CONSENSUS_SUITES, V-099); the other two are library code, inactive in consensus. A liboqs backend can be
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
        # V-084: exact sizes before the library sees them (a short key must never reach native code)
        if len(pk) != self.pk_len or len(sig) != self.sig_len:
            return False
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


# V-099: ONE signature scheme is valid on the chain. Like Bitcoin, which for its first twelve years
# accepted exactly one (ECDSA over secp256k1) and added Schnorr only through a coordinated upgrade with
# a defined activation (BIP 340/341), Cairn accepts exactly ML-DSA-44 in consensus: transactions (and
# so every account that can spend), votes, proposals, evidence and peer identities. The registry below
# still knows ML-DSA-65 and SLH-DSA-SHA2-128s; they are library code for research, tests and a possible
# future upgrade, and nothing signed with them is accepted by a node.
#
# Adding a suite later is a chain-rule change that every validator makes together (docs/NODE.md,
# "Upgrading: one signature scheme"): it needs its own conformance evidence first (SLH-DSA has no ACVP
# check yet, V-028), then a release that accepts it from an agreed block height, for example by making
# the check below `suite_id == CONSENSUS_SUITE or (suite_id == NEW and height >= ACTIVATION)`.
CONSENSUS_SUITE = 0x0001                       # ML-DSA-44 (FIPS 204)
CONSENSUS_SUITES = frozenset({CONSENSUS_SUITE})


def is_consensus_suite(suite_id) -> bool:
    """True iff `suite_id` is a signature scheme the chain accepts (V-099)."""
    return type(suite_id) is int and suite_id in CONSENSUS_SUITES


class SuiteRegistry:
    """Library allowlist of the schemes this code can sign and verify with. Unknown/non-usable suites
    are rejected. Which of them the CHAIN accepts is CONSENSUS_SUITES above (V-099), not this registry."""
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
#
# Text form: Bech32m (BIP-350, the encoding of Bitcoin's newest addresses) with human-readable
# part "crn": "crn1" + 55 data characters + 6 check characters = 65 characters. The check
# characters are a BCH code: any change to up to 4 characters is always detected, and other
# corruptions pass with probability about 1 in 10^9. The chain refuses transfers to strings that
# are not well-formed addresses (consensus_min.apply_tx), so a typo cannot burn coins.
ADDR_HRP = "crn"
ADDR_LEN = 65
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_B32_INDEX = {c: i for i, c in enumerate(_B32)}
_B32M_CONST = 0x2BC830A3


class AddressError(ValueError):
    """Not a Cairn address; the message says why, in words meant for the person who typed it."""


def _b32_polymod(values) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1: chk ^= gen[i]
    return chk


def _b32_hrp(hrp: str) -> list:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convert_bits(data, frm: int, to: int, pad: bool) -> list:
    acc = bits = 0; out = []; maxv = (1 << to) - 1
    for v in data:
        acc = (acc << frm) | v; bits += frm
        while bits >= to:
            bits -= to; out.append((acc >> bits) & maxv)
    if pad:
        if bits: out.append((acc << (to - bits)) & maxv)
    elif bits >= frm or ((acc << (to - bits)) & maxv):
        raise AddressError("This address has extra or missing characters at the end.")
    return out


def address_from_hash(suite_id: int, h: bytes) -> str:
    data = _convert_bits(suite_id.to_bytes(2, "big") + h, 8, 5, True)
    pm = _b32_polymod(_b32_hrp(ADDR_HRP) + data + [0] * 6) ^ _B32M_CONST
    check = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return ADDR_HRP + "1" + "".join(_B32[d] for d in data + check)


_ADDR_MEMO: dict = {}          # (suite, public key) -> address; the same few validators sign every block
_ADDR_MEMO_CAP = 4096

def address(suite_id: int, pk: bytes) -> str:
    key = (suite_id, bytes(pk))
    a = _ADDR_MEMO.get(key)
    if a is None:
        a = address_from_hash(suite_id, hashlib.sha384(pk).digest()[:ADDR_TRUNC])
        if len(_ADDR_MEMO) >= _ADDR_MEMO_CAP:
            _ADDR_MEMO.clear()                     # bounded: a flood of new keys costs only recomputing
        _ADDR_MEMO[key] = a
    return a


def parse_address(s) -> tuple[int, bytes]:
    """(suite_id, hash) of a well-formed address, or AddressError. Strict: exactly the form
    address() produces (all upper case is accepted and means the same address)."""
    if not isinstance(s, str):
        raise AddressError("An address is text.")
    if s.upper() == s and s.lower() != s:
        s = s.lower()
    if s.lower() != s:
        raise AddressError("This address mixes capital and small letters; addresses use small letters.")
    if not s.startswith(ADDR_HRP + "1"):
        raise AddressError("A Cairn address starts with crn1.")
    if len(s) != ADDR_LEN:
        raise AddressError(f"A Cairn address has {ADDR_LEN} characters; this one has {len(s)}.")
    bad = sorted({c for c in s[4:] if c not in _B32_INDEX})
    if bad:
        raise AddressError("This address contains characters addresses never use (" + " ".join(bad) +
                           "). Addresses use small letters and digits except 1, b, i and o after crn1.")
    data = [_B32_INDEX[c] for c in s[4:]]
    if _b32_polymod(_b32_hrp(ADDR_HRP) + data) != _B32M_CONST:
        raise AddressError("This address has a typo: its check characters do not match. Copy it again "
                           "from where you got it.")
    raw = bytes(_convert_bits(data[:-6], 5, 8, False))
    if len(raw) != 2 + ADDR_TRUNC:
        raise AddressError("This address has the wrong length inside.")
    return int.from_bytes(raw[:2], "big"), raw[2:]


def is_address(s) -> bool:
    """True only for an address in its canonical form (small letters), as address() writes it. The
    chain keys accounts by this exact text, so it accepts nothing else: 'CRN1…' would otherwise name
    a separate account that nobody could spend from."""
    try:
        parse_address(s)
    except AddressError:
        return False
    return s == s.lower()


def legacy_address(suite_id: int, pk: bytes) -> str:
    """The pre-checksum text form ("crn1" + suite hex + hash hex, 72 characters). Only for reading
    wallet and key files written before 2026-12-18; never valid on a chain any more."""
    return "crn1" + suite_id.to_bytes(2, "big").hex() + hashlib.sha384(pk).digest()[:ADDR_TRUNC].hex()


def address_of_record(suite_id: int, pk: bytes, stored: str) -> str:
    """The address of `pk`, after checking that a file's stored address belongs to that key (in the
    current or the pre-checksum form). Raises AddressError otherwise."""
    cur = address(suite_id, pk)
    if stored not in (cur, legacy_address(suite_id, pk)):
        raise AddressError("the stored address does not belong to the stored key")
    return cur
