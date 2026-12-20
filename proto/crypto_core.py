"""
proto.crypto_core — compiled PQ signature core + versioned suite registry.

ISOLATED PROTOTYPE (Phase III). Does NOT import or modify the cairn/ package.
Architecture-neutral: knows nothing about accounts vs UTXO.

Backend (V-018): liboqs (Open Quantum Safe) 0.17.0, C, through the small ctypes binding in
proto/pq_backend.py. Its ML-DSA is mldsa-native; liboqs documents its portable and x86-64 code as
"no branching on secrets", checked with valgrind. Until 2026-12-20 Cairn used `pqcrypto` 1.0.0
(Rust backbone-ml-dsa 0.2.0: unaudited, no constant-time evidence, V-095). Both produce standard
FIPS 204 keys and signatures and verify each other's (proto/test_crypto_backend.py), so the switch
changes no key, address or signature format. pqcrypto is now a test-only cross-check; this module
never imports it. Checked against NIST ACVP vectors (proto/test_crypto_backend.py). ML-DSA-44/65
(FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205) as a conservative fallback/break-glass suite, plus
ML-KEM-768 (FIPS 203) key encapsulation (kem_* below). Only ML-DSA-44 is valid on the chain
(CONSENSUS_SUITES, V-099); the other two signature suites are library code, inactive in consensus.

Design goals demonstrated here:
  - every key/signature is tagged with a u16 suite_id (crypto-agility)
  - the registry is an ALLOWLIST: an unknown or non-ACTIVE suite is rejected
  - domain separation: a signature is bound to a context tag; cross-context replay fails
  - verify() returns bool; it never raises on a bad signature
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional
import hashlib

from . import pq_backend

# The release backend. Loading fails loudly (pq_backend.BackendUnavailable, an ImportError) if
# liboqs is missing, older than pq_backend.LIBOQS_MIN_VERSION, or lacks ML-DSA-44: a node never
# falls back to another signing library on its own.
_BACKEND = pq_backend.liboqs()
_BACKEND._sig_obj(pq_backend.ML_DSA_44)        # the consensus suite must be present at import
BACKEND_NAME = f"liboqs {_BACKEND.version}"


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
    backend: str = "liboqs"

    def keygen(self):
        return self._keygen()

    def sign(self, sk: bytes, msg: bytes) -> bytes:
        return self._sign(sk, msg)

    def verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        # V-084: exact sizes before the library sees them (a short key must never reach native code)
        if len(pk) != self.pk_len or len(sig) != self.sig_len:
            return False
        # The backend returns bool; a library error also counts as "invalid".
        try:
            return bool(self._verify(pk, msg, sig))
        except Exception:
            return False


def _liboqs_suite(suite_id: int, name: str, alg: str) -> SuiteSpec:
    pk_len, _, sig_len = pq_backend.SIG_SIZES[alg]
    b = _BACKEND
    return SuiteSpec(suite_id, name, pk_len, sig_len,
                     lambda: b.keygen(alg),
                     lambda sk, msg: b.sign(alg, sk, msg),
                     lambda pk, msg, sig: b.verify(alg, pk, msg, sig),
                     Status.ACTIVE, "liboqs")

def _mldsa44():
    return _liboqs_suite(0x0001, "ML-DSA-44", pq_backend.ML_DSA_44)

def _mldsa65():
    return _liboqs_suite(0x0002, "ML-DSA-65", pq_backend.ML_DSA_65)

def _slhdsa128s():
    return _liboqs_suite(0x0010, "SLH-DSA-SHA2-128s", pq_backend.SLH_DSA_SHA2_128S)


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
                                           s._keygen, s._sign, s._verify, status, s.backend)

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


# ML-KEM-768 key encapsulation (FIPS 203), through liboqs. Not used by consensus; offered for a
# post-quantum transport key exchange. Sizes in bytes:
KEM_ALG = "ML-KEM-768"
KEM_PK_LEN = 1184          # encapsulation (public) key
KEM_SK_LEN = 2400          # decapsulation (secret) key
KEM_CT_LEN = 1088          # ciphertext
KEM_SS_LEN = 32            # shared secret


def kem_keygen() -> tuple[bytes, bytes]:
    """New ML-KEM-768 key pair: (public key 1184 B, secret key 2400 B)."""
    return _BACKEND.kem_keygen(pq_backend.ML_KEM_768)


def kem_encaps(pk: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to `pk`: (ciphertext 1088 B, shared secret 32 B). ValueError on a malformed
    public key."""
    return _BACKEND.kem_encaps(pq_backend.ML_KEM_768, pk)


def kem_decaps(sk: bytes, ct: bytes) -> bytes:
    """Shared secret (32 B) for ciphertext `ct`. A tampered ciphertext does NOT raise: ML-KEM
    returns an unrelated pseudo-random secret (implicit rejection), so the two sides' keys simply
    differ and the first authenticated message fails."""
    return _BACKEND.kem_decaps(pq_backend.ML_KEM_768, sk, ct)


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
