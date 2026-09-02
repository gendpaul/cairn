"""Cryptographic primitives for Cairn.

Real public-key cryptography (Ed25519) via the `cryptography` library, so wallets
and signatures are genuine, not toy hashes. Addresses are derived from public keys
and carry a human-readable `crn1` prefix.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

ADDRESS_PREFIX = "crn1"


def sha256(data: bytes) -> str:
    """Hex-encoded SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def sha256d(data: bytes) -> str:
    """Double SHA-256 (as Bitcoin uses), hex-encoded."""
    return hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()


def generate_keypair() -> tuple[str, str]:
    """Return (private_key_hex, public_key_hex) for a fresh Ed25519 key."""
    priv = Ed25519PrivateKey.generate()
    priv_hex = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()
    pub_hex = _pub_hex_from_priv(priv)
    return priv_hex, pub_hex


def public_key_hex(private_key_hex: str) -> str:
    """Recover the public key (hex) from a private key (hex)."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return _pub_hex_from_priv(priv)


def _pub_hex_from_priv(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def address_from_public_key(public_key_hex: str) -> str:
    """Derive a Cairn address from a public key.

    address = crn1 + first 20 bytes of sha256(pubkey), hex-encoded.
    """
    digest = hashlib.sha256(bytes.fromhex(public_key_hex)).digest()
    return ADDRESS_PREFIX + digest[:20].hex()


def sign(private_key_hex: str, message: bytes) -> str:
    """Sign `message` with the private key; return signature hex."""
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_key_hex))
    return priv.sign(message).hex()


def verify(public_key_hex: str, signature_hex: str, message: bytes) -> bool:
    """Verify an Ed25519 signature. Returns True/False, never raises."""
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def is_valid_address(address: str) -> bool:
    if not address.startswith(ADDRESS_PREFIX):
        return False
    body = address[len(ADDRESS_PREFIX):]
    if len(body) != 40:
        return False
    try:
        bytes.fromhex(body)
    except ValueError:
        return False
    return True
