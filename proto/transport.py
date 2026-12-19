"""
proto.transport — authenticated, encrypted peer transport (Phase VIII §4, V-014).

TLS 1.3 via the Python stdlib `ssl` module (OpenSSL) with MUTUAL authentication and
certificate PINNING: each node has a self-signed certificate; peers are authenticated by
pinning the exact expected certificate (used as the only trusted anchor), so only known
node identities connect. ALPN carries the network id for network-domain separation.

HONEST CRYPTOGRAPHIC DISCLOSURE
  TLS 1.3's key exchange here is CLASSICAL (ECDHE, e.g. X25519/secp256r1) — it is NOT
  post-quantum. This protects transport confidentiality/authentication against CLASSICAL
  adversaries only. It is independent of, and must not be confused with, Cairn's
  TRANSACTION and CONSENSUS signatures, which are post-quantum (ML-DSA/SLH-DSA).
  Post-quantum / hybrid TLS groups (e.g. X25519MLKEM768) require a newer OpenSSL (3.5+);
  this environment's OpenSSL does not enable them. Adopting a hybrid group is future work
  and must use a standardized, reviewed implementation — never a custom primitive.

No custom cryptography is implemented here; all primitives come from OpenSSL / `cryptography`.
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
# Disclosure: confidentiality still rests on TLS's classical key exchange; the identity binding is
# post-quantum (ML-DSA). Pinned mode remains available for validator-to-validator links.

AUTH_VERSION = 1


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


def auth_transcript(network_id: str, server_fp: str, nonce_client: str, nonce_server: str, role: str) -> bytes:
    """Bytes a peer signs. role = 'c' (the dialing side) or 's' (the accepting side)."""
    from . import codec
    return codec.encode({"v": AUTH_VERSION, "net": network_id, "fp": server_fp,
                         "nc": nonce_client, "ns": nonce_server, "role": role})
