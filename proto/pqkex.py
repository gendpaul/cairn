"""
proto.pqkex — post-quantum key exchange and frame sealing for the open-mode peer transport (V-027).

Why: open-mode connections run TLS 1.3, whose key exchange in this environment is classical ECDHE
(the hybrid TLS groups need OpenSSL 3.5+ in Python's `ssl`). Someone who records traffic today could
decrypt it once a large quantum computer exists ("harvest now, decrypt later"). Node identities are
already proven with ML-DSA-44 (proto.transport, auth_transcript), so only confidentiality was classical.

What: inside the TLS connection, the greeting also runs an ML-KEM-768 (FIPS 203) key exchange. Its
public key and ciphertext are covered by both sides' ML-DSA signatures. Keys derived from the ML-KEM
shared secret and the whole greeting then seal every later frame with ChaCha20-Poly1305 (the AEAD that
Bitcoin's BIP324 transport uses), one key per direction, with an implicit frame counter as the nonce.
TLS stays underneath: an eavesdropper must break both the TLS key exchange and ML-KEM-768.

V-105 (greeting version 3): the signed transcripts also bind the chain id and a hash of each side's
whole greeting, and the handshake ends with explicit key confirmation. Each side sends one sealed
"finished" frame (the first frame of its direction) carrying HMAC-SHA256 under a confirmation key
derived with its own HKDF label from the same secret and transcript hash. Neither side treats the
peer as connected, nor reads or sends any other message, before the peer's finished frame verifies
(hmac.compare_digest). A wrong or missing one closes the connection.

TLS channel binding (V-105, investigated): Python 3.12's `ssl` has no API to export TLS 1.3 keying
material (no RFC 5705 / RFC 8446 exporter, so no RFC 9266 "tls-exporter"). Its only channel binding
is "tls-unique", which RFC 8446 (appendix C.5) and RFC 9266 do not define for TLS 1.3; the value
Python returns there is a Finished MAC, not a secret from the TLS key schedule, and its behaviour is
not specified. It is therefore NOT mixed into the keys (and OpenSSL is not reached through ctypes).
The keys come from the ML-KEM secret alone; what ties this layer to the TLS connection is the server
certificate fingerprint signed by both sides (proto.transport). The two layers are stacked, not
cryptographically combined: reading a frame needs both TLS and ML-KEM-768 broken because each frame
is encrypted by both, one inside the other.

This module holds only the pieces with no network logic: the KEM wrappers (with size and FIPS 203
input checks), the key schedule (traffic and confirmation keys), and the frame Channel. The message
flow is in ConsensusValidator._handshake (proto.bft_net) and submit_open (proto.wallet); see
docs/NODE.md ("Upgrading: post-quantum transport", "Upgrading: transport version 3").

Primitives come from libraries; nothing here implements ML-KEM or an AEAD:
  * ML-KEM-768: OpenSSL through `cryptography` (its wheels bundle an OpenSSL with ML-KEM); if that
    build of `cryptography` has no ML-KEM, `pqcrypto.kem.ml_kem_768` (PQClean-derived, unaudited) is
    used. Both implement FIPS 203 and interoperate (proto.test_pq_transport checks this both ways).
  * HKDF-SHA256 and ChaCha20-Poly1305: `cryptography` (OpenSSL).
The protocol around them is Cairn's own code and has not had an external review.
"""
from __future__ import annotations
import hashlib, hmac
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEX = "ML-KEM-768"                 # named in the hello and in the signed transcript
AEAD = "ChaCha20-Poly1305"
EK_SIZE = 1184                     # FIPS 203, ML-KEM-768 encapsulation key
CT_SIZE = 1088                     # ciphertext
SS_SIZE = 32                       # shared secret
KEY_SIZE = 32
TAG = 16                           # Poly1305 tag added to every sealed frame
HDR = 4                            # big-endian length of the sealed body (ciphertext + tag)
_Q = 3329

# Per direction and per connection. ChaCha20-Poly1305 has no practical confidentiality limit at these
# volumes and the connection is closed at the first failed tag (so at most one forgery attempt per
# key); the limits keep the 64-bit frame counter far from wrapping and bound what one key protects.
# A connection that reaches either limit is closed; nodes redial and get fresh keys.
MAX_FRAMES = 2 ** 32
MAX_BYTES = 2 ** 40


class ChannelError(Exception):
    """A sealed frame failed: bad tag, wrong length, replayed / reordered (wrong counter), or the
    channel already failed. The connection must be closed."""


class LimitReached(ChannelError):
    """The per-direction frame or byte limit was reached: close the connection (a new one rekeys)."""


# ------------------------------------------------------------------------------- ML-KEM-768
def ek_valid(ek) -> bool:
    """FIPS 203 §7.2 encapsulation key check: right length, and the 768 12-bit coefficients of the
    encoded vector are all below q = 3329 (ByteEncode12(ByteDecode12(ek)) == ek)."""
    if not isinstance(ek, (bytes, bytearray)) or len(ek) != EK_SIZE:
        return False
    b = bytes(ek)
    for i in range(0, 1152, 3):
        x = int.from_bytes(b[i:i + 3], "little")
        if (x & 0xFFF) >= _Q or (x >> 12) >= _Q:
            return False
    return True


class _OpenSSL:
    name = "openssl"
    def __init__(self):
        from cryptography.hazmat.backends.openssl.backend import backend
        if not backend.mlkem_supported():
            raise ImportError("this build of cryptography has no ML-KEM")
        from cryptography.hazmat.primitives.asymmetric import mlkem
        self.m = mlkem
    def keygen(self):
        dk = self.m.MLKEM768PrivateKey.generate()
        return dk.public_key().public_bytes_raw(), dk
    def encaps(self, ek):
        ss, ct = self.m.MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
        return ct, ss
    def decaps(self, dk, ct):
        return dk.decapsulate(ct)


class _PQClean:
    name = "pqcrypto"
    def __init__(self):
        from pqcrypto.kem import ml_kem_768
        self.m = ml_kem_768
    def keygen(self):
        ek, dk = self.m.keygen()
        return bytes(ek), bytes(dk)
    def encaps(self, ek):
        ct, ss = self.m.encaps(bytes(ek))
        return bytes(ct), bytes(ss)
    def decaps(self, dk, ct):
        return bytes(self.m.decaps(dk, bytes(ct)))


def _load_backend():
    for cls in (_OpenSSL, _PQClean):
        try:
            return cls()
        except Exception:
            continue
    return None


_KEM = _load_backend()


def backend_name() -> str:
    return _KEM.name if _KEM is not None else "none"


def _kem(impl):
    k = impl or _KEM
    if k is None:
        raise RuntimeError("no ML-KEM-768 implementation: install cryptography>=46 built with ML-KEM, or pqcrypto")
    return k


def kem_keygen(impl=None):
    """A fresh ephemeral key pair: (encapsulation key bytes, opaque decapsulation key)."""
    ek, dk = _kem(impl).keygen()
    if len(ek) != EK_SIZE:
        raise ValueError("ML-KEM keygen returned a wrong-size key")
    return ek, dk


def kem_encaps(ek, impl=None):
    """(ciphertext, shared secret) for the peer's encapsulation key. Refuses a malformed key."""
    if not ek_valid(ek):
        raise ValueError("malformed ML-KEM-768 encapsulation key")
    ct, ss = _kem(impl).encaps(bytes(ek))
    if len(ct) != CT_SIZE or len(ss) != SS_SIZE:
        raise ValueError("ML-KEM encaps returned wrong sizes")
    return ct, ss


def kem_decaps(dk, ct, impl=None) -> bytes:
    """Shared secret for a ciphertext. A wrong-size ciphertext is refused; a same-size but altered
    one yields an unrelated secret (ML-KEM's implicit rejection), so the first sealed frame fails."""
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != CT_SIZE:
        raise ValueError("malformed ML-KEM-768 ciphertext")
    ss = _kem(impl).decaps(dk, bytes(ct))
    if len(ss) != SS_SIZE:
        raise ValueError("ML-KEM decaps returned a wrong-size secret")
    return ss


# ------------------------------------------------------------------------------- key schedule
LABEL = b"cairn pq-transport v3 "     # V-105: v3 (chain id, whole greetings, key confirmation)
FIN_SIZE = 32                         # HMAC-SHA256 output carried by a finished frame
FIN_PREFIX = b"cairn-finished-v3:"    # a finished frame's plaintext is exactly FIN_PREFIX || mac


def _hkdf(ss: bytes, transcript_hash: bytes, label: bytes) -> bytes:
    if len(ss) != SS_SIZE or len(transcript_hash) != 32:
        raise ValueError("bad key schedule input")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=transcript_hash,
                info=LABEL + label).derive(ss)


def session_keys(ss: bytes, transcript_hash: bytes) -> tuple[bytes, bytes]:
    """(client-to-server key, server-to-client key) = HKDF-SHA256(ikm = ML-KEM shared secret,
    salt = SHA-256 of the full greeting transcript, info = direction label)."""
    c2s, s2c = _hkdf(ss, transcript_hash, b"client to server"), _hkdf(ss, transcript_hash, b"server to client")
    if c2s == s2c:                                     # cannot happen with distinct labels; never reuse
        raise ValueError("direction keys collide")
    return c2s, s2c


def confirm_keys(ss: bytes, transcript_hash: bytes) -> tuple[bytes, bytes]:
    """V-105: (client confirmation key, server confirmation key): same secret and transcript hash as
    the traffic keys, but their own HKDF labels, so a confirmation key is never a traffic key."""
    return _hkdf(ss, transcript_hash, b"client finished"), _hkdf(ss, transcript_hash, b"server finished")


def finished_mac(key: bytes, transcript_hash: bytes) -> bytes:
    """The confirmation value one side sends: HMAC-SHA256(its confirmation key, transcript hash)."""
    if len(key) != KEY_SIZE or len(transcript_hash) != 32: raise ValueError("bad finished input")
    return hmac.new(key, b"finished" + transcript_hash, hashlib.sha256).digest()


class Session:
    """V-105: what one side holds after the key exchange: the frame Channel, its own finished frame
    and the check of the peer's. `dialer`: True for the side that sent the encapsulation key."""
    __slots__ = ("channel", "_mine", "_theirs")

    def __init__(self, ss: bytes, transcript_hash: bytes, dialer: bool, **limits):
        c2s, s2c = session_keys(ss, transcript_hash)
        kc, ks = confirm_keys(ss, transcript_hash)
        if kc == ks or {kc, ks} & {c2s, s2c}: raise ValueError("key schedule collision")
        self.channel = Channel(c2s, s2c, **limits) if dialer else Channel(s2c, c2s, **limits)
        fc, fs = finished_mac(kc, transcript_hash), finished_mac(ks, transcript_hash)
        self._mine, self._theirs = (fc, fs) if dialer else (fs, fc)

    def finished_frame(self) -> bytes:
        """This side's sealed finished frame: always the first frame it sends (counter 0)."""
        return self.channel.seal(FIN_PREFIX + self._mine)

    def check_finished(self, hdr: bytes, body: bytes) -> bool:
        """Open the peer's first frame and check that it is the peer's finished frame with the right
        value (constant-time compare). False on any failure; the channel is then dead for good."""
        try:
            p = self.channel.open(hdr, body)
        except ChannelError:
            return False
        shape = len(p) == len(FIN_PREFIX) + FIN_SIZE and p.startswith(FIN_PREFIX)
        got = p[len(FIN_PREFIX):] if shape else bytes(FIN_SIZE)
        if not (hmac.compare_digest(got, self._theirs) and shape):
            self.channel.dead = True
            return False
        return True


def channel_for(ss: bytes, transcript_hash: bytes, dialer: bool, **limits) -> "Channel":
    """The frame Channel alone (tests and benchmarks; the handshake uses Session)."""
    c2s, s2c = session_keys(ss, transcript_hash)
    return Channel(c2s, s2c, **limits) if dialer else Channel(s2c, c2s, **limits)


def transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha256(transcript).digest()


# ------------------------------------------------------------------------------- frames
def _nonce(i: int) -> bytes:
    return b"\x00\x00\x00\x00" + i.to_bytes(8, "big")


class Channel:
    """Seals outgoing and opens incoming frames of one connection. Wire frame:
        len (4 bytes, big-endian) || ChaCha20-Poly1305(key_dir, nonce = 0^32 || counter_64, aad = len, payload)
    `len` is the size of ciphertext + tag. Each direction has its own key and counter, starting at 0;
    the receiver uses the counter it expects, so a replayed, dropped, reordered or reflected frame
    fails the tag. Any failure kills the channel for good: the caller closes the connection."""
    __slots__ = ("_tx", "_rx", "_ntx", "_nrx", "_btx", "_brx", "dead", "max_frames", "max_bytes")

    def __init__(self, send_key: bytes, recv_key: bytes, max_frames: int = MAX_FRAMES, max_bytes: int = MAX_BYTES):
        if len(send_key) != KEY_SIZE or len(recv_key) != KEY_SIZE or send_key == recv_key:
            raise ValueError("bad channel keys")
        self._tx = ChaCha20Poly1305(send_key); self._rx = ChaCha20Poly1305(recv_key)
        self._ntx = self._nrx = self._btx = self._brx = 0
        self.dead = False
        self.max_frames = min(int(max_frames), MAX_FRAMES); self.max_bytes = min(int(max_bytes), MAX_BYTES)

    def _fail(self, exc):
        self.dead = True
        raise exc

    def seal(self, payload: bytes) -> bytes:
        if self.dead: raise ChannelError("channel closed")
        n = len(payload)
        if n == 0: raise ValueError("empty frame")
        if self._ntx >= self.max_frames or self._btx + n > self.max_bytes:
            self._fail(LimitReached("send limit reached"))
        hdr = (n + TAG).to_bytes(HDR, "big")
        body = self._tx.encrypt(_nonce(self._ntx), payload, hdr)
        self._ntx += 1; self._btx += n
        return hdr + body

    def open(self, hdr: bytes, body: bytes) -> bytes:
        if self.dead: raise ChannelError("channel closed")
        if len(hdr) != HDR or int.from_bytes(hdr, "big") != len(body) or len(body) <= TAG:
            self._fail(ChannelError("bad frame length"))
        n = len(body) - TAG
        if self._nrx >= self.max_frames or self._brx + n > self.max_bytes:
            self._fail(LimitReached("receive limit reached"))
        try:
            out = self._rx.decrypt(_nonce(self._nrx), bytes(body), bytes(hdr))
        except InvalidTag:
            self._fail(ChannelError("frame failed authentication"))
        self._nrx += 1; self._brx += n
        return out

    @property
    def counters(self):
        return {"sent": self._ntx, "received": self._nrx, "sent_bytes": self._btx, "received_bytes": self._brx}
