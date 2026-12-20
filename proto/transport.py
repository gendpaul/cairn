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

No primitive is implemented here; all come from OpenSSL / `cryptography` (and, for ML-KEM if
needed, `pqcrypto`). The open-mode greeting and frame layer are Cairn's own protocol code and have
not been externally reviewed.
"""
from __future__ import annotations
import ssl, hashlib, datetime, ipaddress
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

AUTH_VERSION = 2
KEX = "ML-KEM-768"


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


def _kex_fields(network_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek, kem_ct):
    for x in (pk_client, pk_server, kem_ek, kem_ct):
        if not isinstance(x, (bytes, bytearray)): raise TypeError("transcript keys must be bytes")
    return {"v": AUTH_VERSION, "kex": KEX, "aead": "ChaCha20-Poly1305", "net": network_id, "fp": server_fp,
            "nc": nonce_client, "ns": nonce_server, "pkc": bytes(pk_client), "pks": bytes(pk_server),
            "ek": bytes(kem_ek), "ct": bytes(kem_ct)}


def auth_transcript(network_id: str, server_fp: str, nonce_client: str, nonce_server: str, role: str, *,
                    pk_client: bytes, pk_server: bytes, kem_ek: bytes, kem_ct: bytes = b"") -> bytes:
    """Bytes a peer signs. role = 'c' (the dialing side) or 's' (the accepting side).
    Binds the protocol version and KEM, the network, the server's TLS certificate, both nonces, both
    identity keys and the dialer's ML-KEM encapsulation key. The dialer signs before the ciphertext
    exists (kem_ct empty); the listener's signature also covers the ciphertext."""
    from . import codec
    if role not in ("c", "s"): raise ValueError("role")
    if (role == "c") != (len(kem_ct) == 0): raise ValueError("only the listener's transcript has the ciphertext")
    f = _kex_fields(network_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek, kem_ct)
    f["role"] = role
    return codec.encode(f)


def session_transcript_hash(network_id: str, server_fp: str, nonce_client: str, nonce_server: str, *,
                            pk_client: bytes, pk_server: bytes, kem_ek: bytes, kem_ct: bytes) -> bytes:
    """SHA-256 of everything both sides agreed on (the HKDF salt of proto.pqkex.session_keys)."""
    import hashlib
    from . import codec
    if not kem_ct: raise ValueError("ciphertext required")
    f = _kex_fields(network_id, server_fp, nonce_client, nonce_server, pk_client, pk_server, kem_ek, kem_ct)
    f["role"] = "session"
    return hashlib.sha256(codec.encode(f)).digest()
