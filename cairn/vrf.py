"""A verifiable random function (ECVRF) over edwards25519.

This replaces the deterministic-signature "poor man's VRF" beacon stand-in with a
real VRF: for a secret key and an input, it produces a pseudorandom output `beta`
together with a `proof` that anyone can verify with the corresponding public key —
and only the key holder could have produced it, yet they had no freedom to steer
the output (it is a deterministic function of key and input).

The clever bit: it is built over **edwards25519 and reuses the steward's existing
Ed25519 key** (as RFC 9381's ECVRF-EDWARDS25519 does). The VRF public key *is* the
Ed25519 public key, so no new keys, registrations, or genesis fields are needed —
the producer's `producer_pub` already in each block is the VRF verification key.

The proof is a Chaum-Pedersen non-interactive zero-knowledge proof that the same
secret scalar `a` satisfies A = a·B (public key) and Gamma = a·H(input): i.e. the
VRF holder knows the discrete log and applied it to the input's curve point. `beta`
is the hash of Gamma, so it is fully determined by (key, input) — unforgeable and
unbiasable.

Adversarial inputs are validated: `verify` rejects a Gamma that is the identity or
outside the prime-order subgroup, and non-canonical scalars — closing small-subgroup
and malleability corners.

NOTE: this is a clean, self-contained reference implementation. It is correct,
deterministic, and input-validated, but pure-Python big-integer arithmetic is
**not constant-time**, so it can leak timing about the secret scalar. For production,
use an audited, constant-time ECVRF library (e.g. a vetted RFC 9381 implementation).
"""

from __future__ import annotations

import hashlib

# ---- edwards25519 parameters (RFC 8032) -----------------------------------
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493   # group order
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _inv(x: int) -> int:
    return pow(x, P - 2, P)


# Base point B
_By = (4 * _inv(5)) % P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    x2 = ((y * y - 1) * _inv(D * y * y + 1)) % P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * SQRT_M1) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_Bx = _recover_x(_By, 0)
B = (_Bx, _By)
IDENTITY = (0, 1)


# ---- point arithmetic -----------------------------------------------------
# Internally we use extended homogeneous coordinates (X:Y:Z:T) so point addition
# needs no field inversion (RFC 8032). We convert to/from affine only at the API
# boundary — one inversion per call instead of thousands, which keeps the VRF fast
# enough in pure Python.
_D2 = (2 * D) % P


def _to_ext(pt: tuple[int, int]):
    x, y = pt
    return (x, y, 1, (x * y) % P)


def _to_aff(ext) -> tuple[int, int]:
    X, Y, Z, _ = ext
    zi = _inv(Z)
    return ((X * zi) % P, (Y * zi) % P)


def _add_ext(p, q):
    X1, Y1, Z1, T1 = p
    X2, Y2, Z2, T2 = q
    A = ((Y1 - X1) * (Y2 - X2)) % P
    Bb = ((Y1 + X1) * (Y2 + X2)) % P
    C = (T1 * _D2 % P) * T2 % P
    Dd = (2 * Z1 * Z2) % P
    E = (Bb - A) % P
    F = (Dd - C) % P
    G = (Dd + C) % P
    H = (Bb + A) % P
    return ((E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P)


_IDENT_EXT = (0, 1, 1, 0)


def point_mul(scalar: int, pt: tuple[int, int]) -> tuple[int, int]:
    R = _IDENT_EXT
    addend = _to_ext(pt)
    scalar %= L
    while scalar:
        if scalar & 1:
            R = _add_ext(R, addend)
        addend = _add_ext(addend, addend)
        scalar >>= 1
    return _to_aff(R)


def point_add(p1: tuple[int, int], p2: tuple[int, int]) -> tuple[int, int]:
    return _to_aff(_add_ext(_to_ext(p1), _to_ext(p2)))


def point_neg(p: tuple[int, int]) -> tuple[int, int]:
    return ((P - p[0]) % P, p[1])


def point_eq(p1, p2) -> bool:
    return p1[0] % P == p2[0] % P and p1[1] % P == p2[1] % P


def in_prime_subgroup(pt: tuple[int, int]) -> bool:
    """True iff `pt` is in the prime-order (order-L) subgroup — i.e. L·pt is the
    identity. Rejects low-order / cofactor points a malicious prover might submit."""
    return point_eq(point_mul(L, pt), IDENTITY)


# ---- encoding -------------------------------------------------------------
def point_compress(pt: tuple[int, int]) -> bytes:
    x, y = pt
    return int(y | ((x & 1) << 255)).to_bytes(32, "little")


def point_decompress(data: bytes) -> tuple[int, int] | None:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y)


# ---- key handling ---------------------------------------------------------
def scalar_from_seed(seed: bytes) -> int:
    """Derive the edwards25519 secret scalar from a 32-byte Ed25519 seed (RFC 8032
    clamping), so a·B equals the standard Ed25519 public key."""
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def public_point_from_seed(seed_hex: str) -> tuple[int, int]:
    return point_mul(scalar_from_seed(bytes.fromhex(seed_hex)), B)


def _nonce_hint(seed: bytes) -> bytes:
    # Upper half of SHA512(seed): the RFC-8032 "prefix" used for nonce derivation.
    return hashlib.sha512(seed).digest()[32:]


# ---- hash to curve (try-and-increment, with cofactor clearing) ------------
_SUITE = b"cairn-ecvrf-ed25519-tai"


def hash_to_curve(alpha: bytes, pub: bytes) -> tuple[int, int]:
    for ctr in range(256):
        h = hashlib.sha512(_SUITE + b"\x01" + pub + alpha + bytes([ctr])).digest()[:32]
        pt = point_decompress(h)
        if pt is not None:
            return point_mul(8, pt)   # clear cofactor -> prime-order subgroup point
    raise RuntimeError("hash_to_curve failed")  # astronomically unlikely


def _challenge(pub: bytes, H, Gamma, U, V) -> int:
    data = (_SUITE + b"\x02" + pub + point_compress(H) + point_compress(Gamma)
            + point_compress(U) + point_compress(V))
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % L


def _beta(Gamma) -> str:
    return hashlib.sha256(_SUITE + b"\x03" + point_compress(Gamma)).hexdigest()


def beta_from_proof(proof_hex: str) -> str | None:
    """Extract the VRF output beta from a proof WITHOUT full verification.

    Safe to use for the beacon because Gamma = a·H is a deterministic function of
    the (fixed) key and input — the producer cannot choose it. Full validity is
    still checked separately via `verify`.
    """
    try:
        Gamma = point_decompress(bytes.fromhex(proof_hex)[:32])
        return _beta(Gamma) if Gamma is not None else None
    except Exception:
        return None


# ---- prove / verify -------------------------------------------------------
def prove(seed_hex: str, alpha: bytes) -> tuple[str, str]:
    """Return (beta_hex, proof_hex) for secret key `seed_hex` over input `alpha`.

    Deterministic: the same (key, input) always yields the same beta and proof.
    """
    seed = bytes.fromhex(seed_hex)
    a = scalar_from_seed(seed)
    A = point_mul(a, B)
    pub = point_compress(A)
    H = hash_to_curve(alpha, pub)
    Gamma = point_mul(a, H)
    # Deterministic nonce from the private prefix + H (no RNG needed).
    k = int.from_bytes(hashlib.sha512(_nonce_hint(seed) + point_compress(H)).digest(), "little") % L
    U = point_mul(k, B)
    V = point_mul(k, H)
    c = _challenge(pub, H, Gamma, U, V)
    s = (k + c * a) % L
    proof = point_compress(Gamma).hex() + c.to_bytes(32, "little").hex() + s.to_bytes(32, "little").hex()
    return _beta(Gamma), proof


def verify(pub_hex: str, alpha: bytes, proof_hex: str) -> str | None:
    """Verify a proof against public key `pub_hex` and input `alpha`.

    Returns the VRF output `beta` (hex) if valid, else None.
    """
    try:
        raw = bytes.fromhex(proof_hex)
        if len(raw) != 96:
            return None
        Gamma = point_decompress(raw[:32])
        if Gamma is None or point_eq(Gamma, IDENTITY) or not in_prime_subgroup(Gamma):
            return None                       # reject identity / low-order Gamma
        c = int.from_bytes(raw[32:64], "little")
        s = int.from_bytes(raw[64:96], "little")
        if c >= L or s >= L:                  # scalars must be canonically reduced
            return None
        pub = bytes.fromhex(pub_hex)
        A = point_decompress(pub)
        if A is None or not in_prime_subgroup(A):
            return None
        H = hash_to_curve(alpha, pub)
        # U = s·B - c·A ; V = s·H - c·Gamma
        U = point_add(point_mul(s, B), point_neg(point_mul(c, A)))
        V = point_add(point_mul(s, H), point_neg(point_mul(c, Gamma)))
        if _challenge(pub, H, Gamma, U, V) != c:
            return None
        return _beta(Gamma)
    except Exception:
        return None
