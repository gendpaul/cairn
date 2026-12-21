"""
proto.transport — authenticated, encrypted peer transport (Phase VIII §4, V-014).

TLS 1.3 via the Python stdlib `ssl` module (OpenSSL) with MUTUAL authentication and
certificate PINNING: each node has a self-signed certificate; peers are authenticated by
pinning the exact expected certificate (used as the only trusted anchor), so only known
node identities connect. ALPN carries the network id for network-domain separation.

HONEST CRYPTOGRAPHIC DISCLOSURE
  TLS 1.3's key exchange here is CLASSICAL (ECDHE, e.g. X25519/secp256r1) — it is NOT
  post-quantum. Post-quantum / hybrid TLS groups (e.g. X25519MLKEM768) need OpenSSL 3.5+ in
  Python's `ssl`; this environment's OpenSSL 3.0 does not offer them.
  OPEN mode (below; the mode every `cairn_node` uses) therefore adds its own layer inside TLS
  (V-027): an ML-KEM-768 key exchange covered by both sides' ML-DSA signatures, and every later
  frame sealed with ChaCha20-Poly1305 under keys derived from it (proto.pqkex). Confidentiality
  is then hybrid: classical TLS plus ML-KEM-768. PINNED mode (fixed certificate lists; used by
  test and soak harnesses only) has no such layer and remains classical-only.
  V-105 (AUTH_VERSION 3): the signed transcripts bind the chain id (hash of genesis) as well as the
  network name, and a hash of each side's whole greeting (so no greeting field, such as the software
  version or the minimum fee, can be altered unseen); greetings are parsed strictly (unknown fields
  and out-of-range values refused); and each side must verify the other's sealed "finished" frame
  (explicit key confirmation, proto.pqkex.Session) before the connection counts as established.
  TLS CHANNEL BINDING: Python 3.12's `ssl` cannot export TLS 1.3 keying material (no RFC 5705/8446
  exporter, no RFC 9266 "tls-exporter"); its only binding, "tls-unique", is not defined for TLS 1.3
  (RFC 8446 appendix C.5, RFC 9266). No TLS secret is mixed into the inner keys, and OpenSSL is not
  reached around the `ssl` module. The binding between the layers remains the server certificate
  fingerprint signed by both sides (below). The layers are stacked, not combined in one key schedule.

No primitive is implemented here; all come from OpenSSL / `cryptography` (and, for ML-KEM if
needed, `pqcrypto`). The open-mode greeting and frame layer are Cairn's own protocol code and have
not been externally reviewed.
"""
from __future__ import annotations
import ssl, hashlib, datetime, ipaddress, re
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HANDSHAKE_TIMEOUT = 10.0            # seconds; bound handshake resource use
ALPN_PREFIX = "cairn-net/"         # + network id -> domain separation at the TLS layer


def generate_self_signed(node_id: str):
    """Return (cert_pem, key_pem, sha256_fingerprint_hex) for a node's transport identity."""
    key = ec.generate_private_key(ec.SECP256R1())
    cn = node_id[:64]                                  # CN max 64 chars; identity is pinned by fingerprint
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    fp = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    return cert_pem, key_pem, fp


def _write_tmp(data: bytes, suffix: str) -> str:
    import tempfile, os
    fd, path = tempfile.mkstemp(suffix=suffix); os.write(fd, data); os.close(fd)
    return path


def _load_chain(ctx, cert_pem: bytes, key_pem: bytes):
    """V-092: ssl loads a key only from a file; the temporary copies are removed at once (they were
    left in the temp folder, one per dial in pinned mode)."""
    import os
    c = _write_tmp(cert_pem, ".crt"); k = _write_tmp(key_pem, ".key")
    try:
        ctx.load_cert_chain(c, k)
    finally:
        for p in (c, k):
            try: os.unlink(p)
            except OSError: pass


def server_context(cert_pem: bytes, key_pem: bytes, peer_cert_pems: list[bytes], network_id: str) -> ssl.SSLContext:
    """TLS 1.3 server context requiring a client cert pinned to one of peer_cert_pems."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3            # TLS 1.3 only
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    _load_chain(ctx, cert_pem, key_pem)
    ctx.verify_mode = ssl.CERT_REQUIRED                     # mutual auth: client MUST present a cert
    ctx.check_hostname = False                              # we pin by cert, not hostname
    if peer_cert_pems:
        ctx.load_verify_locations(cadata="".join(p.decode() for p in peer_cert_pems))
    ctx.set_alpn_protocols([ALPN_PREFIX + network_id])      # network-domain separation
    return ctx


def client_context(cert_pem: bytes, key_pem: bytes, server_cert_pem: bytes, network_id: str) -> ssl.SSLContext:
    """TLS 1.3 client context that trusts ONLY the pinned server cert (identity pinning)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    _load_chain(ctx, cert_pem, key_pem)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=server_cert_pem.decode())   # pin: only this cert is trusted
    ctx.set_alpn_protocols([ALPN_PREFIX + network_id])
    return ctx


def peer_fingerprint(ssl_object) -> str | None:
    """SHA-256 fingerprint of the authenticated peer's certificate (post-handshake)."""
    der = ssl_object.getpeercert(binary_form=True)
    return hashlib.sha256(der).hexdigest() if der else None


# ================================================================ OPEN (permissionless) admission
# Phase IX completion §3. The pinned mode above requires every peer's certificate to be installed
# in advance — fine between a fixed validator set, impossible for permissionless full nodes (the
# 21.6 h soak had to reuse another node's certificate to add one). In OPEN mode:
#   * every node generates its OWN transport certificate (generate_self_signed) and its own node
#     identity key (ML-DSA, post-quantum); no private credential is ever shared;
#   * TLS 1.3 still encrypts every connection, but certificates are not checked against a list;
#   * peers authenticate at the application layer: each side signs a transcript binding the network
#     id, BOTH fresh nonces and the SERVER'S TLS certificate fingerprint with its node identity key.
#     Binding the server certificate is what defeats a relaying man-in-the-middle: a MITM must
#     present its own certificate to the client, so the client's signature names the MITM's
#     fingerprint and the real server rejects it (and vice versa for the server's signature).
#   * an identity is just a key — free to create — so it NEVER confers consensus weight. Validator
#     eligibility comes only from stake in the validator set; peer identity only drives connection
#     admission (reserved validator slots, per-IP limits, bans).
# V-027 (AUTH_VERSION 2): the greeting also carries an ML-KEM-768 key exchange. The dialer's hello
# holds an ephemeral encapsulation key; the listener's auth holds the ciphertext. Both are inside the
# signed transcripts below, so neither can be swapped. Every later frame is sealed (proto.pqkex), so
# confidentiality is hybrid: TLS's classical key exchange AND ML-KEM-768. The layer is mandatory: a
# version-1 peer is refused, and the version and KEM name are signed, so it cannot be stripped.
# Pinned mode (test harnesses) is unchanged and classical-only.
# V-105 (AUTH_VERSION 3): the transcripts also bind the CHAIN ID ("cid": a peer of another chain with
# the same network name fails), and the hash of each side's whole greeting ("hc", "hs"), so every
# greeting field is signed, the software version "sw" and minimum fee "mf" included. Greetings and
# auth messages are checked field by field (check_hello, check_auth). After the key exchange each
# side sends a sealed finished frame (proto.pqkex.Session); the peer is admitted only once its
# finished frame verifies. Version 2 peers are refused; there is no fallback.

AUTH_VERSION = 3                    # the greeting version this release sends
# U-6 (RC8): the greeting versions this release accepts from a peer. A transport change ships in steps:
# a release that accepts {N, N+1} but still sends N; then one that sends N+1 (and still accepts N);
# then one that accepts only N+1. A link runs the lower of the two versions sent (link_version), and
# both signed transcripts bind it, so a version cannot be changed on the way (every greeting field is
# signed too). RC8 accepts version 3 only. See docs/UPGRADES.md, "How a transport version changes".
ACCEPTED_VERSIONS = frozenset({3})
KEX = "ML-KEM-768"
AEAD = "ChaCha20-Poly1305"
HELLO_MAX = 16384                   # bytes: largest greeting or auth message read
NET_MAX = 128                       # characters in a network name
PK_HEX_MAX = 2 * 2592               # hex characters of an identity key (ML-DSA-87's is the largest)
SIG_HEX_MAX = 2 * 4627              # hex characters of a signature (ML-DSA-87's is the largest)
SW_MAX = 32                         # characters of the announced software version
MF_MAX = 2 ** 53                    # largest announced minimum fee per byte
_HEX = re.compile(r"[0-9a-f]*")
_CID = re.compile(r"[0-9a-f]{16,128}")
_NONCE = re.compile(r"[0-9a-f]{32}")


def chain_tag(chain_id) -> str:
    """V-105: a chain id as the greeting names it: lowercase hex, or "" for a chain without one (test
    chains without on-chain admission). Node.chain_id is a hex string; bytes are accepted too."""
    if chain_id is None or chain_id == "" or chain_id == b"": return ""
    c = chain_id.hex() if isinstance(chain_id, (bytes, bytearray)) else chain_id
    if not isinstance(c, str) or not _CID.fullmatch(c): raise ValueError("malformed chain id")
    return c


def _hexfield(v, n_min, n_max):
    return isinstance(v, str) and n_min <= len(v) <= n_max and len(v) % 2 == 0 and bool(_HEX.fullmatch(v))


def link_version(mine: int, theirs: int) -> int:
    """U-6: the version a link runs: the lower of the two greeting versions (each side accepts the
    other's, or the greeting was refused)."""
    return min(int(mine), int(theirs))


def check_hello(h, dialer: bool, accepted=None) -> dict:
    """V-105: strict check of a peer's greeting. `dialer`: the greeting comes from the dialing side
    (it must carry "ek"; the accepting side's must not). Every field is required to have its type and
    range; any field not listed here is refused. `accepted`: the greeting versions accepted (default
    ACCEPTED_VERSIONS, U-6). Returns the greeting (to hash with hello_hash).
    Raises ValueError, naming the first problem."""
    if not isinstance(h, dict) or h.get("t") != "hello": raise ValueError("not a greeting")
    allowed = {"t", "v", "net", "cid", "pk", "n", "kex", "sw", "mf"} | ({"ek"} if dialer else set())
    extra = set(h) - allowed
    if extra: raise ValueError(f"unknown greeting field {sorted(extra)[0]!r}")
    v = h.get("v")
    acc = ACCEPTED_VERSIONS if accepted is None else accepted
    if type(v) is not int or v not in acc:
        raise ValueError(f"greeting version {v!r}, not {' or '.join(str(x) for x in sorted(acc))}")
    if not isinstance(h.get("net"), str) or not 0 < len(h["net"]) <= NET_MAX: raise ValueError("bad network")
    if not isinstance(h.get("cid"), str) or (h["cid"] and not _CID.fullmatch(h["cid"])): raise ValueError("bad chain id")
    if not _hexfield(h.get("pk"), 2, PK_HEX_MAX): raise ValueError("bad identity key")
    if not isinstance(h.get("n"), str) or not _NONCE.fullmatch(h["n"]): raise ValueError("bad nonce")
    if h.get("kex") != KEX: raise ValueError("bad key exchange")
    if dialer and not _hexfield(h.get("ek"), 2 * 1184, 2 * 1184): raise ValueError("missing or malformed ML-KEM key")
    if "sw" in h and not (isinstance(h["sw"], str) and 0 < len(h["sw"]) <= SW_MAX
                          and all(" " < c <= "~" for c in h["sw"])):
        raise ValueError("bad software version")
    if "mf" in h and not (type(h["mf"]) is int and 0 <= h["mf"] <= MF_MAX): raise ValueError("bad minimum fee")
    return h


def hello_hash(h: dict) -> bytes:
    """SHA-256 of a greeting's canonical encoding (proto.codec: sorted keys, typed values). Both sides
    compute it from the same checked fields, whatever the JSON spacing or key order on the wire."""
    from . import codec
    return hashlib.sha256(codec.encode(h)).digest()


def check_auth(a, listener: bool):
    """V-105: strict check of an auth message: {"t": "auth", "sig": hex} from the dialer, plus
    "ct" (the ML-KEM ciphertext) from the listener. Returns (signature, ciphertext or b"")."""
    if not isinstance(a, dict) or a.get("t") != "auth": raise ValueError("not an auth message")
    want = {"t", "sig", "ct"} if listener else {"t", "sig"}
    if set(a) != want: raise ValueError("auth message fields")
    if not _hexfield(a["sig"], 2, SIG_HEX_MAX): raise ValueError("bad signature field")
    if listener and not _hexfield(a["ct"], 2 * 1088, 2 * 1088): raise ValueError("bad ciphertext field")
    return bytes.fromhex(a["sig"]), (bytes.fromhex(a["ct"]) if listener else b"")


def open_server_context(cert_pem: bytes, key_pem: bytes, network_id: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3; ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    _load_chain(ctx, cert_pem, key_pem)
    ctx.verify_mode = ssl.CERT_NONE                 # identity is proven in the auth handshake instead
    ctx.set_alpn_protocols([ALPN_PREFIX + network_id])
    return ctx


def open_client_context(network_id: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3; ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                 # server cert is bound by the auth transcript
    ctx.set_alpn_protocols([ALPN_PREFIX + network_id])
    return ctx


def cert_fingerprint(cert_pem: bytes) -> str:
    c = x509.load_pem_x509_certificate(cert_pem)
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def _kex_fields(network_id, chain_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek,
               kem_ct, hello_c, hello_s, version=AUTH_VERSION):
    for x in (pk_client, pk_server, kem_ek, kem_ct, hello_c, hello_s):
        if not isinstance(x, (bytes, bytearray)): raise TypeError("transcript keys must be bytes")
    if len(hello_c) != 32 or len(hello_s) != 32: raise ValueError("greeting hashes must be 32 bytes")
    if not isinstance(chain_id, str): raise TypeError("chain id must be a string (chain_tag)")
    if type(version) is not int: raise TypeError("version must be an int")
    return {"v": version, "kex": KEX, "aead": AEAD, "net": network_id, "cid": chain_id, "fp": server_fp,
            "nc": nonce_client, "ns": nonce_server, "pkc": bytes(pk_client), "pks": bytes(pk_server),
            "ek": bytes(kem_ek), "ct": bytes(kem_ct), "hc": bytes(hello_c), "hs": bytes(hello_s)}


def auth_transcript(network_id: str, server_fp: str, nonce_client: str, nonce_server: str, role: str, *,
                    chain_id: str, pk_client: bytes, pk_server: bytes, kem_ek: bytes, kem_ct: bytes = b"",
                    hello_c: bytes, hello_s: bytes, version: int = AUTH_VERSION) -> bytes:
    """Bytes a peer signs. `version`: the link's version (link_version; U-6). role = 'c' (the dialing side) or 's' (the accepting side).
    Binds the protocol version and KEM, the network and chain id (V-105), the server's TLS certificate,
    both nonces, both identity keys, the dialer's ML-KEM encapsulation key and the hash of each side's
    whole greeting (hello_c: the dialer's, hello_s: the listener's; V-105). The dialer signs before the
    ciphertext exists (kem_ct empty); the listener's signature also covers the ciphertext."""
    from . import codec
    if role not in ("c", "s"): raise ValueError("role")
    if (role == "c") != (len(kem_ct) == 0): raise ValueError("only the listener's transcript has the ciphertext")
    f = _kex_fields(network_id, chain_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek,
                    kem_ct, hello_c, hello_s, version)
    f["role"] = role
    return codec.encode(f)


def session_transcript_hash(network_id: str, server_fp: str, nonce_client: str, nonce_server: str, *,
                            chain_id: str, pk_client: bytes, pk_server: bytes, kem_ek: bytes, kem_ct: bytes,
                            hello_c: bytes, hello_s: bytes, version: int = AUTH_VERSION) -> bytes:
    """SHA-256 of everything both sides agreed on (the HKDF salt of proto.pqkex: traffic and
    confirmation keys)."""
    from . import codec
    if not kem_ct: raise ValueError("ciphertext required")
    f = _kex_fields(network_id, chain_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek,
                    kem_ct, hello_c, hello_s, version)
    f["role"] = "session"
    return hashlib.sha256(codec.encode(f)).digest()
