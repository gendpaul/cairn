"""
proto.pq_backend -- the native post-quantum library behind proto.crypto_core (V-018).

Release backend: liboqs (Open Quantum Safe), C library, loaded here with ctypes. Its ML-DSA is
mldsa-native (pq-code-package), the code that liboqs ships as "Primary Source" for ML-DSA. The
liboqs documentation lists the portable and the x86-64 (AVX2) ML-DSA code as "no branching on
secrets: claimed, and checked by valgrind" (docs/algorithms/sig/ml_dsa.md in liboqs 0.17.0).
That is the reason Cairn moved from pqcrypto (V-018): pqcrypto's Rust ML-DSA (backbone-ml-dsa
0.2.0) has no audit and no constant-time evidence (V-095). It is NOT a proof that signing leaks
nothing through timing; see docs/NODE.md "Upgrading: signing library".

This is a small direct binding, not the liboqs-python package, on purpose:
  - liboqs-python downloads and builds liboqs from GitHub at import time when it cannot find the
    library. A node must never fetch and compile code by itself, so Cairn refuses to start instead.
  - liboqs-python prints a log line to stdout on import; wallet commands print JSON on stdout.
The binding uses only liboqs's stable public functions (OQS_SIG_new / keypair / sign / verify,
OQS_KEM_*), and checks the library version and every key/signature length against the FIPS 204 /
FIPS 203 / FIPS 205 sizes before use.

Where the library is looked for, in order (the first that loads wins):
  1. $CAIRN_LIBOQS          -- full path to liboqs.so / liboqs.dylib (then ONLY this path is tried)
  2. <python prefix>/lib, lib64 -- the virtual environment (the documented install puts it here)
  3. $OQS_INSTALL_PATH/lib, lib64
  4. the system library path (ctypes.util.find_library("oqs"); e.g. Homebrew's liboqs)

pqcrypto is kept only as an optional second implementation for tests (PqcryptoBackend): the
release code never signs or verifies with it.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading

LIBOQS_MIN_VERSION = (0, 17, 0)     # the version Cairn's tests and vectors ran against

# Algorithm names in liboqs, and the standard sizes (FIPS 204 / 205 / 203). A library that reports
# other sizes is refused.
ML_DSA_44 = "ML-DSA-44"
ML_DSA_65 = "ML-DSA-65"
SLH_DSA_SHA2_128S = "SLH_DSA_PURE_SHA2_128S"
ML_KEM_768 = "ML-KEM-768"

SIG_SIZES = {                     # (public key, secret key, signature)
    ML_DSA_44: (1312, 2560, 2420),
    ML_DSA_65: (1952, 4032, 3309),
    SLH_DSA_SHA2_128S: (32, 64, 7856),
}
KEM_SIZES = {                     # (public key, secret key, ciphertext, shared secret)
    ML_KEM_768: (1184, 2400, 1088, 32),
}


class BackendUnavailable(ImportError):
    """liboqs could not be loaded, is too old, or lacks a needed algorithm."""


class _OQS_SIG(ctypes.Structure):
    # Leading fields of liboqs's `struct OQS_SIG` (src/sig/sig.h, liboqs >= 0.12). Only these are
    # read; the function pointers that follow are reached through OQS_SIG_sign/verify.
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("euf_cma", ctypes.c_bool),
        ("suf_cma", ctypes.c_bool),
        ("sig_with_ctx_support", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_signature", ctypes.c_size_t),
    ]


class _OQS_KEM(ctypes.Structure):
    # Leading fields of liboqs's `struct OQS_KEM` (src/kem/kem.h).
    _fields_ = [
        ("method_name", ctypes.c_char_p),
        ("alg_version", ctypes.c_char_p),
        ("claimed_nist_level", ctypes.c_uint8),
        ("ind_cca", ctypes.c_bool),
        ("length_public_key", ctypes.c_size_t),
        ("length_secret_key", ctypes.c_size_t),
        ("length_ciphertext", ctypes.c_size_t),
        ("length_shared_secret", ctypes.c_size_t),
    ]


def _lib_names() -> list[str]:
    if sys.platform == "darwin":
        return ["liboqs.dylib"]
    if sys.platform.startswith("win"):
        return ["oqs.dll", "liboqs.dll"]
    return ["liboqs.so"]


def _candidates() -> list[str]:
    explicit = os.environ.get("CAIRN_LIBOQS")
    if explicit:
        return [explicit]
    out = []
    roots = [sys.prefix]
    if os.environ.get("OQS_INSTALL_PATH"):
        roots.append(os.environ["OQS_INSTALL_PATH"])
    for root in roots:
        for sub in ("lib", "lib64", "bin"):
            for name in _lib_names():
                p = os.path.join(root, sub, name)
                if os.path.exists(p):
                    out.append(p)
    found = ctypes.util.find_library("oqs")
    if found:
        out.append(found)
    return out


def _parse_version(s: str) -> tuple:
    nums = []
    for part in s.split("-")[0].split("."):
        if not part.isdigit():
            break
        nums.append(int(part))
    return tuple(nums)


def _load():
    tried = []
    for path in _candidates():
        try:
            lib = ctypes.CDLL(path)
        except OSError as e:
            tried.append(f"{path}: {e}")
            continue
        return lib, path
    raise BackendUnavailable(
        "liboqs (the post-quantum signature library) was not found. Build and install it into "
        "this Python environment as described in docs/INSTALL.md, or set CAIRN_LIBOQS to the "
        "full path of liboqs.so / liboqs.dylib."
        + (" Tried: " + "; ".join(tried) if tried else ""))


class LiboqsBackend:
    """ctypes binding to liboqs. One instance per process (see `liboqs()`); thread-safe: the
    OQS_SIG/OQS_KEM descriptors are read-only after creation, and liboqs's sign/verify/encaps
    functions keep no shared state. ctypes releases the GIL during each call."""

    name = "liboqs"

    def __init__(self):
        lib, path = _load()
        self.path = path
        lib.OQS_version.restype = ctypes.c_char_p
        lib.OQS_version.argtypes = []
        self.version = lib.OQS_version().decode("ascii", "replace")
        if _parse_version(self.version) < LIBOQS_MIN_VERSION:
            raise BackendUnavailable(
                f"liboqs {self.version} at {path} is older than the required "
                f"{'.'.join(map(str, LIBOQS_MIN_VERSION))}")
        lib.OQS_init.restype = None
        lib.OQS_init.argtypes = []
        lib.OQS_init()

        P, S, I = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int
        lib.OQS_SIG_alg_is_enabled.restype = I
        lib.OQS_SIG_alg_is_enabled.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_new.restype = ctypes.POINTER(_OQS_SIG)
        lib.OQS_SIG_new.argtypes = [ctypes.c_char_p]
        lib.OQS_SIG_keypair.restype = I
        lib.OQS_SIG_keypair.argtypes = [P, P, P]
        lib.OQS_SIG_sign.restype = I
        lib.OQS_SIG_sign.argtypes = [P, P, ctypes.POINTER(S), ctypes.c_char_p, S, ctypes.c_char_p]
        lib.OQS_SIG_verify.restype = I
        lib.OQS_SIG_verify.argtypes = [P, ctypes.c_char_p, S, ctypes.c_char_p, S, ctypes.c_char_p]
        lib.OQS_SIG_sign_with_ctx_str.restype = I
        lib.OQS_SIG_sign_with_ctx_str.argtypes = [P, P, ctypes.POINTER(S), ctypes.c_char_p, S,
                                                  ctypes.c_char_p, S, ctypes.c_char_p]
        lib.OQS_SIG_verify_with_ctx_str.restype = I
        lib.OQS_SIG_verify_with_ctx_str.argtypes = [P, ctypes.c_char_p, S, ctypes.c_char_p, S,
                                                    ctypes.c_char_p, S, ctypes.c_char_p]
        lib.OQS_KEM_alg_is_enabled.restype = I
        lib.OQS_KEM_alg_is_enabled.argtypes = [ctypes.c_char_p]
        lib.OQS_KEM_new.restype = ctypes.POINTER(_OQS_KEM)
        lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
        lib.OQS_KEM_keypair.restype = I
        lib.OQS_KEM_keypair.argtypes = [P, P, P]
        lib.OQS_KEM_encaps.restype = I
        lib.OQS_KEM_encaps.argtypes = [P, P, P, ctypes.c_char_p]
        lib.OQS_KEM_decaps.restype = I
        lib.OQS_KEM_decaps.argtypes = [P, P, ctypes.c_char_p, ctypes.c_char_p]
        lib.OQS_MEM_cleanse.restype = None
        lib.OQS_MEM_cleanse.argtypes = [P, S]
        self.lib = lib
        self._sig = {}
        self._kem = {}
        self._lock = threading.Lock()

    # ---- descriptors (created once, never freed: a handful per process) ----
    def _sig_obj(self, alg: str):
        o = self._sig.get(alg)
        if o is not None:
            return o
        with self._lock:
            o = self._sig.get(alg)
            if o is not None:
                return o
            if alg not in SIG_SIZES or not self.lib.OQS_SIG_alg_is_enabled(alg.encode()):
                raise BackendUnavailable(f"liboqs at {self.path} was built without {alg}")
            o = self.lib.OQS_SIG_new(alg.encode())
            if not o:
                raise BackendUnavailable(f"liboqs could not create {alg}")
            c = o.contents
            got = (c.length_public_key, c.length_secret_key, c.length_signature)
            if got != SIG_SIZES[alg]:
                raise BackendUnavailable(f"liboqs {alg} sizes {got} != standard {SIG_SIZES[alg]}")
            self._sig[alg] = o
            return o

    def _kem_obj(self, alg: str):
        o = self._kem.get(alg)
        if o is not None:
            return o
        with self._lock:
            o = self._kem.get(alg)
            if o is not None:
                return o
            if alg not in KEM_SIZES or not self.lib.OQS_KEM_alg_is_enabled(alg.encode()):
                raise BackendUnavailable(f"liboqs at {self.path} was built without {alg}")
            o = self.lib.OQS_KEM_new(alg.encode())
            if not o:
                raise BackendUnavailable(f"liboqs could not create {alg}")
            c = o.contents
            got = (c.length_public_key, c.length_secret_key, c.length_ciphertext,
                   c.length_shared_secret)
            if got != KEM_SIZES[alg]:
                raise BackendUnavailable(f"liboqs {alg} sizes {got} != standard {KEM_SIZES[alg]}")
            self._kem[alg] = o
            return o

    def supports(self, alg: str) -> bool:
        try:
            self._sig_obj(alg) if alg in SIG_SIZES else self._kem_obj(alg)
            return True
        except BackendUnavailable:
            return False

    # ---- signatures (FIPS 204 / 205 "pure" signing, empty context string) ----
    def keygen(self, alg: str) -> tuple[bytes, bytes]:
        o = self._sig_obj(alg)
        pk_len, sk_len, _ = SIG_SIZES[alg]
        pk = ctypes.create_string_buffer(pk_len)
        sk = ctypes.create_string_buffer(sk_len)
        try:
            if self.lib.OQS_SIG_keypair(o, pk, sk) != 0:
                raise RuntimeError(f"liboqs {alg} keypair failed")
            return pk.raw, sk.raw
        finally:
            self.lib.OQS_MEM_cleanse(sk, sk_len)

    def sign(self, alg: str, sk: bytes, msg: bytes) -> bytes:
        o = self._sig_obj(alg)
        _, sk_len, sig_len = SIG_SIZES[alg]
        if not isinstance(sk, (bytes, bytearray)) or len(sk) != sk_len:
            raise ValueError(f"{alg} secret key must be {sk_len} bytes")
        msg = bytes(msg)
        out = ctypes.create_string_buffer(sig_len)
        n = ctypes.c_size_t(0)
        if self.lib.OQS_SIG_sign(o, out, ctypes.byref(n), msg, len(msg), bytes(sk)) != 0:
            raise RuntimeError(f"liboqs {alg} sign failed")
        if n.value != sig_len:
            raise RuntimeError(f"liboqs {alg} returned a {n.value}-byte signature")
        return out.raw

    def verify(self, alg: str, pk: bytes, msg: bytes, sig: bytes) -> bool:
        o = self._sig_obj(alg)
        pk_len, _, sig_len = SIG_SIZES[alg]
        if len(pk) != pk_len or len(sig) != sig_len:
            return False                      # never hand a short buffer to native code
        msg = bytes(msg)
        return self.lib.OQS_SIG_verify(o, msg, len(msg), bytes(sig), len(sig), bytes(pk)) == 0

    def sign_ctx(self, alg: str, sk: bytes, msg: bytes, ctx: bytes) -> bytes:
        """FIPS 204 signing with a context string (tests and vectors only; Cairn's own domain
        separation is the prefix built in crypto_core.SuiteRegistry._domain_msg)."""
        o = self._sig_obj(alg)
        _, sk_len, sig_len = SIG_SIZES[alg]
        if len(sk) != sk_len or len(ctx) > 255:
            raise ValueError("bad secret key or context length")
        msg, ctx = bytes(msg), bytes(ctx)
        out = ctypes.create_string_buffer(sig_len)
        n = ctypes.c_size_t(0)
        if self.lib.OQS_SIG_sign_with_ctx_str(o, out, ctypes.byref(n), msg, len(msg),
                                              ctx, len(ctx), bytes(sk)) != 0:
            raise RuntimeError(f"liboqs {alg} sign_with_ctx failed")
        return out.raw[:n.value]

    def verify_ctx(self, alg: str, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
        o = self._sig_obj(alg)
        pk_len, _, sig_len = SIG_SIZES[alg]
        if len(pk) != pk_len or len(sig) != sig_len or len(ctx) > 255:
            return False
        msg, ctx = bytes(msg), bytes(ctx)
        return self.lib.OQS_SIG_verify_with_ctx_str(o, msg, len(msg), bytes(sig), len(sig),
                                                    ctx, len(ctx), bytes(pk)) == 0

    # ---- key encapsulation (FIPS 203) ----
    def kem_keygen(self, alg: str) -> tuple[bytes, bytes]:
        o = self._kem_obj(alg)
        pk_len, sk_len, _, _ = KEM_SIZES[alg]
        pk = ctypes.create_string_buffer(pk_len)
        sk = ctypes.create_string_buffer(sk_len)
        try:
            if self.lib.OQS_KEM_keypair(o, pk, sk) != 0:
                raise RuntimeError(f"liboqs {alg} keypair failed")
            return pk.raw, sk.raw
        finally:
            self.lib.OQS_MEM_cleanse(sk, sk_len)

    def kem_encaps(self, alg: str, pk: bytes) -> tuple[bytes, bytes]:
        o = self._kem_obj(alg)
        pk_len, _, ct_len, ss_len = KEM_SIZES[alg]
        if len(pk) != pk_len:
            raise ValueError(f"{alg} public key must be {pk_len} bytes")
        ct = ctypes.create_string_buffer(ct_len)
        ss = ctypes.create_string_buffer(ss_len)
        try:
            # FIPS 203 encapsulation key check (modulus check) is done inside liboqs and fails here
            if self.lib.OQS_KEM_encaps(o, ct, ss, bytes(pk)) != 0:
                raise ValueError(f"{alg} encapsulation failed (invalid public key)")
            return ct.raw, ss.raw
        finally:
            self.lib.OQS_MEM_cleanse(ss, ss_len)

    def kem_decaps(self, alg: str, sk: bytes, ct: bytes) -> bytes:
        o = self._kem_obj(alg)
        _, sk_len, ct_len, ss_len = KEM_SIZES[alg]
        if len(sk) != sk_len or len(ct) != ct_len:
            raise ValueError(f"{alg} needs a {sk_len}-byte secret key and {ct_len}-byte ciphertext")
        ss = ctypes.create_string_buffer(ss_len)
        try:
            # ML-KEM decapsulation never reports a bad ciphertext: it returns a pseudo-random key
            # (implicit rejection), so a tampered ciphertext only shows up as a key mismatch.
            if self.lib.OQS_KEM_decaps(o, ss, bytes(ct), bytes(sk)) != 0:
                raise ValueError(f"{alg} decapsulation failed")
            return ss.raw
        finally:
            self.lib.OQS_MEM_cleanse(ss, ss_len)


class PqcryptoBackend:
    """The previous backend (pqcrypto 1.0.0, Rust backbone-ml-dsa). TESTS ONLY: used to prove the
    liboqs switch is interoperable with keys and signatures made before it. Never used by the
    release code path."""

    name = "pqcrypto"

    def __init__(self):
        from pqcrypto.sign import ml_dsa_44, ml_dsa_65, slh_dsa_sha2_128s
        self._m = {ML_DSA_44: ml_dsa_44, ML_DSA_65: ml_dsa_65,
                   SLH_DSA_SHA2_128S: slh_dsa_sha2_128s}
        import importlib.metadata
        self.version = importlib.metadata.version("pqcrypto")

    def keygen(self, alg):
        return self._m[alg].keygen()

    def sign(self, alg, sk, msg):
        return self._m[alg].sign(sk, msg)

    def verify(self, alg, pk, msg, sig):
        # pqcrypto returns None on success and raises on failure
        try:
            self._m[alg].verify(pk, msg, sig)
            return True
        except Exception:
            return False


_LIBOQS = None
_LIBOQS_LOCK = threading.Lock()


def liboqs() -> LiboqsBackend:
    """The process-wide liboqs backend (loaded on first use)."""
    global _LIBOQS
    if _LIBOQS is None:
        with _LIBOQS_LOCK:
            if _LIBOQS is None:
                _LIBOQS = LiboqsBackend()
    return _LIBOQS


def pqcrypto_or_none():
    """The pqcrypto cross-check backend, or None when pqcrypto is not installed."""
    try:
        return PqcryptoBackend()
    except ImportError:
        return None
