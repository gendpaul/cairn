"""
proto.wallet — minimal functional testnet wallet (Phase VI §9).

*** TESTNET ONLY — tokens have NO value. Transactions are TRANSPARENT (not private). ***

Encrypted keystore uses reviewed primitives (stdlib scrypt KDF + cryptography AES-GCM),
NOT custom crypto. Post-quantum signing via the project's ML-DSA suite.

Commands:
  python -m proto.wallet new <keystore.json>
  python -m proto.wallet address <keystore.json>
  python -m proto.wallet balance <keystore.json> <node.db>
  python -m proto.wallet send <keystore.json> <node.db> <to_addr> <amount> <fee> [host port]
  python -m proto.wallet stake   <keystore.json> <node.db>
  python -m proto.wallet bond    <keystore.json> <node.db> <amount> <fee> [host port]
  python -m proto.wallet unbond  <keystore.json> <node.db> <amount> <fee> [host port]
  python -m proto.wallet unjail  <keystore.json> <node.db> <fee> [host port]
  python -m proto.wallet setkey  <keystore.json> <node.db> <consensus key> <fee> [host port]
  python -m proto.wallet receipt <keystore.json> <node.db> [out.json]

<node.db> may also be a node directory (python -m proto.cairn_node): the wallet then reads that node's
chain and, unless [host port] is given, submits to that node on this machine.

Submitting (send/bond/unbond/unjail/setkey) goes to a node at [host port] (default 127.0.0.1 7200) over the
node's encrypted, authenticated connection (TLS 1.3 + the ML-DSA greeting that open-mode nodes require):
  --net NAME       network name the node must be on (default: accept the node's and print it)
  --node-id crn1…  identity the node must prove (default with a node directory: that node's identity
                   from its status.json; otherwise none, and the wallet says that it was not checked)
  --plain          unencrypted test connection, for test nodes run without TLS only: no encryption, no
                   identity or chain check. Refused for a node on another machine when the chain has a
                   chain id (every chain with on-chain admission)
  --expires N      the transaction is valid for the next N blocks only (default: about an hour of
                   blocks; 0 = never expires, not recommended: an unincluded copy stays valid)
The wallet greets the node with a throwaway key made for that one connection, never the account key.
It reports a submission only after the node has proved its identity and admitted the connection; the
node then relays the transaction. Inclusion in a block is NOT confirmed: check with `balance`.

Amounts and fees are in pebbles (1 CRN = 100,000,000 pebbles). <fee> may be `min`: the default minimum
that nodes relay, 25 peb per byte, which is 96,500 peb (about 0.001 CRN) for a standard transaction.
A node may set its own minimum; the wallet learns it in the greeting and sends nothing that pays less.
bond/unbond/unjail need a chain with
on-chain validator admission. Bonding makes you a CANDIDATE; the chain decides at each epoch
boundary whether you join the set, and your node must be running to validate. Bonded stake can be
burned for double-signing; unbonded stake stays slashable until it is released.
setkey registers the key your validator node signs votes with (V-094), so the node never holds this
wallet's key. <consensus key> is the node's directory, its node.pub.json, or the key's address that
`cairn_node init` printed. It takes effect at the next validator-set change (the next epoch boundary
plus the activation delay); until then the key in force before keeps signing. Your own address as
<consensus key> goes back to signing with the account key.

Before anything is signed, the wallet runs the transaction against the node's current state with the
chain's own rules, so a mistake is reported without spending a fee or a nonce.
  python -m proto.wallet backup <keystore.json> <backup.json>
  python -m proto.wallet recover <keystore.json>     # verify password decrypts the key
"""
from __future__ import annotations
import asyncio, getpass, hashlib, json, os, ssl, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .crypto_core import SuiteRegistry, address, address_of_record, AddressError, NETWORK_ID, CONSENSUS_SUITE
from .consensus_min import Tx, sign_tx

reg = SuiteRegistry()
SUITE = CONSENSUS_SUITE      # V-099: the one signature scheme the chain accepts (ML-DSA-44)
BANNER = "*** CAIRN TESTNET WALLET — tokens have NO monetary value; transactions are PUBLIC ***"

# Key-derivation settings a keystore may name. Only these are accepted, so a crafted file cannot make the
# wallet (or a node reading its keystore) spend unbounded memory or time. scrypt memory = 128*r*n bytes.
KDFS = {"scrypt-n16384-r8-p1": 2**14,      # 16 MiB: the command-line wallet's keystores
        "scrypt-n32768-r8-p1": 2**14,      # mislabelled: keystores written before 2026-12-17 carry this
                                           # label but were derived with n=2^14 (the label was wrong)
        "scrypt-n131072-r8-p1": 2**17}     # 128 MiB: the desktop wallet's keystores (proto.wallet_core)
KDF_DEFAULT = "scrypt-n16384-r8-p1"     # what a keystore WITHOUT a "kdf" field was written with
KDF_NEW = "scrypt-n131072-r8-p1"        # V-086: new command-line keystores, as strong as the desktop wallet's

def _kdf(pw: bytes, salt: bytes, n: int = 2**14) -> bytes:
    # r=8, p=1; explicit maxmem so OpenSSL doesn't reject it
    return hashlib.scrypt(pw, salt=salt, n=n, r=8, p=1, dklen=32, maxmem=2 * 128 * 8 * n + (1 << 20))

def _encrypt(sk: bytes, pw: str, kdf: str = KDF_DEFAULT) -> dict:
    salt = os.urandom(16); key = _kdf(pw.encode(), salt, KDFS[kdf]); nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, sk, None)
    return {"kdf": kdf, "salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}

def _decrypt(enc: dict, pw: str) -> bytes:
    kdf = enc.get("kdf", KDF_DEFAULT)
    if kdf not in KDFS: raise ValueError(f"unsupported key-derivation setting {kdf!r}")
    key = _kdf(pw.encode(), bytes.fromhex(enc["salt"]), KDFS[kdf])
    return AESGCM(key).decrypt(bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), None)

def key_matches(pk: bytes, sk: bytes) -> bool:
    """V-093: the decrypted key really belongs to the public key (and so the address) in the file. The
    file's other fields are not encrypted; without this check an edited file could pair this key with
    another address."""
    probe = os.urandom(32)
    try: return reg.verify(SUITE, "keycheck", pk, probe, reg.sign(SUITE, "keycheck", sk, probe))
    except Exception: return False

def unlock_sk(d: dict, pw: str) -> bytes:
    sk = _decrypt(d["enc_sk"], pw)
    if not key_matches(bytes.fromhex(d["pubkey"]), sk):
        raise ValueError("the keystore's key does not belong to its public key: the file was altered")
    return sk

def _getpw(confirm=False):
    if os.environ.get("CAIRN_WALLET_PW"):          # for scripted/test use
        pw = os.environ["CAIRN_WALLET_PW"]
        if confirm and len(pw) < 12:
            print("warning: CAIRN_WALLET_PW is shorter than 12 characters; fine for tests, not for real keys",
                  file=sys.stderr)
        return pw
    pw = getpass.getpass("keystore password: ")
    if confirm:
        from .wallet_core import check_new_password, WalletError
        try: check_new_password(pw, getpass.getpass("confirm password: "))   # V-086
        except WalletError as e: print(e); sys.exit(1)
    return pw

def cmd_new(ks):
    if os.path.exists(ks): print("refusing to overwrite", ks); sys.exit(1)
    pw = _getpw(confirm=True)
    pk, sk = reg.get(SUITE).keygen()
    addr = address(SUITE, pk)
    data = {"network": NETWORK_ID.decode(), "suite": SUITE, "pubkey": pk.hex(),
            "address": addr, "label": "TESTNET", "kdf": KDF_NEW, "enc_sk": _encrypt(sk, pw, KDF_NEW)}
    _write_new(ks, json.dumps(data, indent=2).encode())     # V-086: owner-only, complete or not at all
    print(BANNER); print("created:", ks); print("address:", addr)

def _write_new(path, data: bytes):
    from .wallet_core import write_new_file, WalletError
    try: write_new_file(path, data)
    except WalletError as e: print(e); sys.exit(1)

def _raw(ks):
    with open(ks) as f: return json.load(f)

def _load(ks):
    """The keystore, with its address in the current (checksummed) form. Keystores written before
    2026-12-18 store the pre-checksum form; they still open, and get the new address."""
    d = _raw(ks)
    if d.get("suite") != SUITE:          # V-099: the chain accepts only ML-DSA-44; such a key can never spend
        print(f"{ks}: this key uses signature scheme {d.get('suite')!r}, which the Cairn chain does not accept "
              f"(only ML-DSA-44, {SUITE}). It cannot send coins."); sys.exit(1)
    try: d["address"] = address_of_record(d["suite"], bytes.fromhex(d["pubkey"]), d["address"])
    except AddressError: print(f"{ks}: the stored address does not belong to the stored key"); sys.exit(1)
    return d

def cmd_address(ks):
    d = _load(ks)
    print(BANNER); print("address:", d["address"]); print("valid (addr==H(suite,pubkey)): True")

def _open_state(node_db):
    from .node import Node
    n = Node(node_db, {}, reg)        # read existing DB; validators irrelevant for read
    return n

def cmd_balance(ks, node_db):
    d = _load(ks); n = _open_state(node_db)
    try:
        bal = n.state.balance(d["address"]); nn = n.state.nonce(d["address"]); st = n.state.stake(d["address"])
        h = n.height(); fh = n.finalized_height()
    finally:
        n.close()
    # Finalized vs pending: the state tree reflects the chain TIP (height h). Balance is
    # FINALIZED only up to finalized_height (fh). If fh == h the tip is finalized; if fh < h
    # the most recent (h - fh) block(s) are still PENDING (reversible until finalized).
    final = fh >= h
    print(BANNER)
    print(f"address        : {d['address']}")
    print(f"balance (tip)  : {bal:,} pebbles = {bal/1e8:.8f} CRN   [TESTNET — no value]")
    print(f"nonce          : {nn}   stake: {st}")
    print(f"chain height   : {h}   finalized height: {fh}")
    if final:
        print("status         : FINALIZED — tip balance is irreversible (fh == tip)")
    else:
        print(f"status         : PENDING — last {h - fh} block(s) not yet finalized; "
              f"balance may change until finalized")

# how transactions reach a node; set from the command line by main()
CONN = {"mode": "tls", "net": None, "node_id": None}
TXOPT = {"expires": None, "interval": None}     # --expires BLOCKS; the network's block interval, if known

# V-091: a signed transaction is valid only until a block height written into it and signed, so one
# that was never included (or that a wallet "cancelled") cannot be broadcast and included later.
EXPIRY_S = 3600                 # default lifetime: about an hour of blocks
DEFAULT_INTERVAL_S = 5.0        # when the network's block interval is not known


def expiry_blocks(interval=None) -> int:
    """How many blocks a new transaction stays valid by default: about EXPIRY_S of blocks."""
    import math
    iv = interval if isinstance(interval, (int, float)) and interval > 0 else DEFAULT_INTERVAL_S
    return max(60, min(100_000, math.ceil(EXPIRY_S / iv)))
WALLET_SW = "cairn-wallet"
FRAME_MAX = 8_000_000            # a node's own frame limit


class SubmitError(Exception):
    pass


def _frame(obj, chan=None) -> bytes:
    """A length-prefixed JSON frame; sealed (V-027) once the greeting has set up `chan`."""
    d = json.dumps(obj).encode()
    return chan.seal(d) if chan is not None else len(d).to_bytes(4, "big") + d


async def _read_frame(r, limit, chan=None):
    from . import pqkex as PQ
    hdr = await r.readexactly(4); n = int.from_bytes(hdr, "big")
    tag = PQ.TAG if chan is not None else 0
    if n <= tag or n > limit + tag: raise SubmitError("the node sent a malformed frame")
    body = await r.readexactly(n)
    if chan is not None:
        try:
            body = chan.open(hdr, body)
        except PQ.ChannelError:
            raise SubmitError("a frame from the node failed its integrity check (possible tampering): nothing sent")
    return json.loads(body)


def _client_ctx(net):
    from . import transport as T
    if net: return T.open_client_context(net)
    # network not given: same settings without ALPN; the network is learnt from the node's greeting
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3; ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # the node's certificate is bound by the signed greeting below
    return ctx


async def _read_finished(r, sess) -> bool:
    """V-105: the node's first sealed frame must be its finished frame (proto.pqkex.Session)."""
    from . import pqkex as PQ
    hdr = await r.readexactly(4); n = int.from_bytes(hdr, "big")
    if n != len(PQ.FIN_PREFIX) + PQ.FIN_SIZE + PQ.TAG: return False
    return sess.check_finished(hdr, await r.readexactly(n))


def _short(cid: str) -> str:
    return (cid[:16] + "…") if cid else "(none: a chain without on-chain admission)"


def canonical_node_id(v):
    """X-5: a node identity as the handshake proves it: an address, in small letters (the all-capitals
    spelling of the same address is accepted and lowered). ValueError, with the reason, otherwise."""
    from .crypto_core import parse_address
    if not isinstance(v, str) or not v.strip():
        raise ValueError("a node identity is an address (crn1…)")
    v = v.strip()
    try:
        parse_address(v)
    except AddressError as e:
        raise ValueError(f"node identity {v!r} is not a valid address: {e}")
    return v.lower()


# X-2: what a timeout at each stage of the greeting means (one deadline covers them all)
_STAGE_TIMEOUT = {
    "greeting": "the node did not send a Cairn greeting (wrong port, or not an open-mode node)",
    "auth": "the node refused this connection's identity check (possible interception, or the node is "
            "overloaded): nothing sent",
    "finished": "the node did not confirm the connection keys (possible interception or tampering): nothing sent"}


async def _greet(r, w, T, PQ, net, cid, node_id, stage):
    """The greeting of submit_open, up to the node's verified finished frame and identity check.
    `stage[0]` names the step in progress (for the timeout message). Returns (channel, the node's
    identity, its greeting, the network name, the link version)."""
    try:
        ph = await _read_frame(r, T.HELLO_MAX)
    except (asyncio.IncompleteReadError, ValueError):
        raise SubmitError(_STAGE_TIMEOUT["greeting"])
    acc = T.ACCEPTED_VERSIONS
    if isinstance(ph, dict) and ph.get("t") == "hello" and type(ph.get("v")) is int and ph["v"] not in acc:
        want = " or ".join(str(v) for v in sorted(acc))
        if ph["v"] < 2:
            raise SubmitError("the node runs older software without the post-quantum connection layer "
                              f"(greeting version {ph['v']}, this wallet needs {want}): nothing sent. "
                              "The node must be upgraded")
        if ph["v"] < min(acc):
            raise SubmitError(f"the node runs older software (greeting version {ph['v']}, this wallet needs "
                              f"{want}): nothing sent. The node must be upgraded")
        raise SubmitError(f"the node runs newer software (greeting version {ph['v']}, this wallet accepts "
                          f"{want}): nothing sent. Upgrade this wallet")
    try:
        T.check_hello(ph, dialer=False)
    except ValueError as e:
        raise SubmitError(f"the node's greeting is not one this wallet understands ({e})")
    if net is not None and ph["net"] != net:
        raise SubmitError(f"the node is on network {ph['net']!r}, not {net!r}: nothing sent")
    net = ph["net"]
    if ph["cid"] != cid:
        raise SubmitError(f"the node is on chain {_short(ph['cid'])}, but the transaction is for chain "
                          f"{_short(cid)}: nothing sent. The network may have been relaunched, or the node "
                          "belongs to another network with the same name")
    ppk = bytes.fromhex(ph["pk"])
    pk, sk = reg.get(SUITE).keygen()        # throwaway identity for this connection only
    ek, dk = PQ.kem_keygen()                 # throwaway ML-KEM-768 key for this connection only
    nonce = os.urandom(16).hex()
    hello = {"t": "hello", "v": T.AUTH_VERSION, "net": net, "cid": cid, "pk": pk.hex(), "n": nonce,
             "kex": T.KEX, "ek": ek.hex(), "sw": WALLET_SW}
    w.write(_frame(hello))
    fp = T.peer_fingerprint(w.get_extra_info("ssl_object"))
    if not fp: raise SubmitError("the node presented no certificate")
    lv = T.link_version(T.AUTH_VERSION, ph["v"])                 # U-6
    kw = dict(chain_id=cid, pk_client=pk, pk_server=ppk, kem_ek=ek,
              hello_c=T.hello_hash(hello), hello_s=T.hello_hash(ph), version=lv)
    def tr(role, ct=b""):
        return T.auth_transcript(net, fp, nonce, ph["n"], role, kem_ct=ct, **kw)
    sig = reg.sign(SUITE, "p2p", sk, tr("c"))
    w.write(_frame({"t": "auth", "sig": sig.hex()})); await w.drain()
    stage[0] = "auth"
    ct = b""
    try:
        pa = await _read_frame(r, T.HELLO_MAX)
        psig, ct = T.check_auth(pa, listener=True)
        ok = reg.verify(SUITE, "p2p", ppk, tr("s", ct), psig)
    except asyncio.IncompleteReadError:
        # The node checks our proof before giving its own (V-067). Our proof names the certificate
        # we were shown, so a relay or interceptor between us makes the node refuse it here.
        raise SubmitError(_STAGE_TIMEOUT["auth"])
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        raise SubmitError("the node failed to prove its identity for this connection "
                          "(possible interception): nothing sent")
    th = T.session_transcript_hash(net, fp, nonce, ph["n"], kem_ct=ct, **kw)
    sess = PQ.Session(PQ.kem_decaps(dk, ct), th, dialer=True)
    w.write(sess.finished_frame()); await w.drain()
    stage[0] = "finished"
    try:
        fin = await _read_finished(r, sess)
    except asyncio.IncompleteReadError:
        fin = False
    if not fin:                              # V-105: keys not confirmed: send nothing
        raise SubmitError(_STAGE_TIMEOUT["finished"])
    chan = sess.channel
    ident = address(SUITE, ppk)
    if node_id is not None and ident != node_id:
        raise SubmitError(f"the node proved identity {ident}, not the expected {node_id}: nothing sent")
    return chan, ident, ph, net, lv


async def submit_open(tx, host, port, net=None, node_id=None, timeout=10.0, chain_id=None) -> dict:
    """Deliver `tx` to an open-mode node: TLS 1.3, then the mutual ML-DSA greeting of proto.transport
    (each side signs the network, the chain id, both nonces, both keys, both whole greetings and the
    node's certificate fingerprint, which defeats a relaying man in the middle) with its ML-KEM-768
    key exchange (V-027: the wallet sends an encapsulation key, the node's signed reply carries the
    ciphertext; later frames are sealed with keys from it), then the exchange of sealed finished
    frames (V-105: both sides confirm the keys), then wait until the node has admitted the
    connection (its first status message) before sending. Returns what the node proved and reported.

    `chain_id` (V-105): the chain `tx` is signed for (Node.chain_id; "" on a chain without one). Nothing
    is sent if it is unknown (None), if `tx` is not signed for it, or if the node is on another chain."""
    from . import transport as T
    from . import pqkex as PQ
    from .consensus_min import verify_tx
    if chain_id is None:
        raise SubmitError("this wallet does not know which chain the transaction is for (no chain id): nothing "
                          "sent. Use it with a node directory or chain database of that network")
    if node_id is not None:
        try:
            node_id = canonical_node_id(node_id)          # X-5: refused before connecting, not after
        except ValueError as e:
            raise SubmitError(f"{e}: nothing sent")
    try:
        cid = T.chain_tag(chain_id)
    except ValueError:
        raise SubmitError(f"malformed chain id {chain_id!r}: nothing sent")
    if tx is None or not verify_tx(reg, tx, cid or None):
        raise SubmitError(f"the transaction is not signed for chain {_short(cid)}: nothing sent")
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(host, int(port), ssl=_client_ctx(net)), timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as e:
        raise SubmitError(f"could not open an encrypted connection to {host}:{port} ({e.__class__.__name__}: {e})"
                          " - is a node listening there with TLS? (use --plain only for a test node without TLS)")
    stage = ["greeting"]
    try:
        try:
            async with asyncio.timeout(T.HANDSHAKE_TIMEOUT):     # X-2: one deadline for the whole greeting
                chan, ident, ph, net, lv = await _greet(r, w, T, PQ, net, cid, node_id, stage)
        except TimeoutError:
            raise SubmitError(_STAGE_TIMEOUT[stage[0]])
        mf = ph.get("mf", 0)                     # signed with the whole greeting (V-105)
        if mf > 0:
            from .mempool import tx_min_fee
            need = tx_min_fee(tx, mf)
            if tx.fee < need:
                raise SubmitError(f"this node relays only transactions paying at least {need:,} peb "
                                  f"({mf} peb per byte); this one pays {tx.fee:,}: nothing sent. "
                                  "Use the fee `min`, or at least that amount")
        # admitted? the node announces its height to every admitted peer about once a second
        status = None
        try:
            async def first_status():
                while True:
                    m = await _read_frame(r, FRAME_MAX, chan)
                    if isinstance(m, dict) and m.get("t") == "status": return m
            status = await asyncio.wait_for(first_status(), timeout)
        except asyncio.IncompleteReadError:
            raise SubmitError("the node closed the connection after the greeting: it may be full or limiting "
                              "connections from your address; try again later or another node")
        except asyncio.TimeoutError:
            raise SubmitError("the node accepted the greeting but sent nothing for %.0f s: nothing sent" % timeout)
        from .p2p import tx_to_dict
        w.write(_frame({"t": "tx", "d": tx_to_dict(tx)}, chan)); await w.drain()
        await asyncio.sleep(0.3)                 # let the frame leave before the close notification
        h = status.get("h")
        return {"mode": "tls", "net": net, "chain": cid, "node": ident, "node_checked": node_id is not None,
                "height": h if isinstance(h, int) else None, "role": status.get("role"),
                "version": lv}
    finally:
        try:
            w.close(); await asyncio.wait_for(w.wait_closed(), 2.0)
        except Exception:
            pass


def _submit_plain(tx, host, port):
    from .p2p import tx_to_dict
    async def go():
        r, w = await asyncio.open_connection(host, int(port))
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        w.write(len(payload).to_bytes(4, "big") + payload); await w.drain(); w.close()
    try:
        asyncio.run(go())
    except OSError as e:
        raise SubmitError(f"could not connect to {host}:{port} ({e})")
    return {"mode": "plain"}


def _loopback_host(host) -> bool:
    import ipaddress
    if str(host).lower() == "localhost": return True
    try: return ipaddress.ip_address(str(host)).is_loopback
    except ValueError: return False


def _submit(tx, host, port, conn=None, chain=None):
    """`chain`: the chain id `tx` is signed for (from _build); V-105: the node must be on that chain."""
    c = CONN if conn is None else conn
    try:
        if c.get("mode") == "plain":
            # X-6: no encryption, no identity check, no chain check. Only for test nodes without TLS: a
            # chain with a chain id (on-chain admission) is refused unless the node is on this machine.
            if chain and not _loopback_host(host):
                raise SubmitError("--plain (no encryption, no identity or chain check) is for test nodes on "
                                  "this machine; this chain has a chain id, so send to a node over the "
                                  "encrypted connection (leave out --plain)")
            print("WARNING: --plain sends the transaction unencrypted, without checking the node's identity "
                  "or chain: for a test node without TLS only", file=sys.stderr)
            return _submit_plain(tx, host, port)
        return asyncio.run(submit_open(tx, host, port, c.get("net"), c.get("node_id"),
                                       chain_id=chain))
    except SubmitError as e:
        print(f"not submitted: {e}"); sys.exit(1)
    except (OSError, ValueError, asyncio.IncompleteReadError) as e:      # includes ssl.SSLError
        print(f"not submitted: the connection to {host}:{port} failed ({e.__class__.__name__}: {e})"); sys.exit(1)


def _delivered(info, host, port):
    if info.get("mode") == "plain":
        return f"sent UNENCRYPTED to {host}:{port} (no confirmation; legacy test mode)"
    hh = f", node height {info['height']}" if info.get("height") is not None else ""
    out = (f"delivered over TLS to {host}:{port}: node {info['node']} on network {info['net']!r}{hh}; "
           "the node relays it to the validators")
    if not info.get("node_checked", True):
        # X-7: whoever answered at that address got the signed transaction. It cannot change it, but it
        # could drop it; say so, and how to require the node's identity
        out += ("\nNOTE: the node's identity was not checked (any node at that address was accepted). "
                "Pass --node-id <its identity> to require it, or use the node's directory")
    return out


def parse_fee(fee) -> int:
    """A fee in pebbles, or `min`: the default minimum that nodes relay (proto.mempool)."""
    from .mempool import DEFAULT_MIN_FEE_PER_BYTE, suite_min_fee
    if str(fee).strip().lower() == "min":
        return suite_min_fee(reg, SUITE, DEFAULT_MIN_FEE_PER_BYTE)
    try: v = int(fee)
    except ValueError: print(f"not submitted: the fee must be a number of pebbles or `min`, not {fee!r}"); sys.exit(1)
    if v < 0: print("not submitted: the fee cannot be negative"); sys.exit(1)
    return v

def _build(ks, node_db, kind, to, amount, fee):
    """Sign a tx for the chain of `node_db`, after checking it against that node's state with the
    chain's own rules (the same apply_tx that block execution uses, on a scratch overlay).
    Returns (tx, chain id as proto.transport.chain_tag names it)."""
    from .consensus_min import apply_tx, overlay
    d = _load(ks); amount = int(amount); fee = parse_fee(fee)
    n = _open_state(node_db)
    try:
        frm = d["address"]
        if kind != "transfer" and n.admission is None:
            print(f"this chain has no on-chain validator admission: '{kind}' is not available"); sys.exit(1)
        life = expiry_blocks(TXOPT["interval"]) if TXOPT["expires"] is None else TXOPT["expires"]
        tx = Tx(frm, frm if to is None else to, amount, n.state.nonce(frm) + 1, fee, SUITE,
                bytes.fromhex(d["pubkey"]), kind=kind, exp=n.height() + life if life else 0)
        try:
            apply_tx(reg, overlay(n.state), tx, n.height() + 1, "crn1-fee-check", n.admission)
        except Exception as e:
            print(f"not submitted: the chain would refuse this {kind}: {e}"); sys.exit(1)
        chain = n.chain_id                 # V-058: signed into the tx on chains with admission
    finally:
        n.close()
    try: sk = unlock_sk(d, _getpw())
    except ValueError as e: print("not submitted:", e); sys.exit(1)
    from .transport import chain_tag
    return sign_tx(reg, tx, sk, chain), chain_tag(chain)   # V-105: the node it goes to must be on this chain

def _expiry_note(tx):
    if not tx.exp:
        return "it never expires: until it is included or its nonce is used, anyone holding a copy can submit it"
    return (f"valid until block {tx.exp}: if no block includes it by then, it can never be included, "
            "and you can send it again")

def cmd_send(ks, node_db, to, amount, fee, host="127.0.0.1", port=7200):
    tx, chain = _build(ks, node_db, "transfer", to, amount, fee)
    info = _submit(tx, host, port, chain=chain)
    print(BANNER)
    print(f"submitted TESTNET tx: {tx.amount:,} peb {tx.frm[:12]}… -> {to[:12]}…  nonce={tx.nonce} fee={tx.fee}")
    print(_delivered(info, host, port))
    print("not yet in a block: confirm with `balance` after the next blocks")
    print(_expiry_note(tx))

def cmd_bond(ks, node_db, amount, fee, host="127.0.0.1", port=7200):
    tx, chain = _build(ks, node_db, "bond", None, amount, fee); info = _submit(tx, host, port, chain=chain)
    print(BANNER); print(_delivered(info, host, port))
    print(f"submitted bond of {tx.amount:,} peb (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("you become a candidate; the chain decides at the next epoch boundary. Check with `stake`.")
    print(_expiry_note(tx))

def cmd_unbond(ks, node_db, amount, fee, host="127.0.0.1", port=7200):
    tx, chain = _build(ks, node_db, "unbond", None, amount, fee); info = _submit(tx, host, port, chain=chain)
    print(BANNER); print(_delivered(info, host, port))
    print(f"submitted unbond of {tx.amount:,} peb (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("it stays slashable and returns to your balance after the unbonding delay. Check with `stake`.")
    print(_expiry_note(tx))

def cmd_unjail(ks, node_db, fee, host="127.0.0.1", port=7200):
    tx, chain = _build(ks, node_db, "unjail", None, 0, fee); info = _submit(tx, host, port, chain=chain)
    print(BANNER); print(_delivered(info, host, port))
    print(f"submitted unjail (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("you become a candidate again; the chain decides at the next epoch boundary.")
    print(_expiry_note(tx))

def consensus_key_of(arg) -> str:
    """The address of a consensus key given as a node directory, a node.pub.json file, an address or
    a public key in hex (V-094)."""
    from .crypto_core import is_address
    if os.path.isdir(arg): arg = os.path.join(arg, "node.pub.json")
    if os.path.isfile(arg):
        try:
            with open(arg) as f: d = json.load(f)
            return address_of_record(d.get("suite", SUITE), bytes.fromhex(d["pubkey"]), d["address"])
        except (OSError, ValueError, KeyError, TypeError, AddressError) as e:
            print(f"not submitted: {arg} is not a node's public key file ({e})"); sys.exit(1)
    if is_address(arg): return arg
    try: pk = bytes.fromhex(arg)
    except ValueError: pk = b""
    if len(pk) != reg.get(SUITE).pk_len:
        print("not submitted: the consensus key must be a node directory, its node.pub.json, an address "
              "(crn1…, small letters) or a public key in hex"); sys.exit(1)
    return address(SUITE, pk)

def cmd_setkey(ks, node_db, key, fee, host="127.0.0.1", port=7200):
    ck = consensus_key_of(key)
    tx, chain = _build(ks, node_db, "setkey", ck, 0, fee); info = _submit(tx, host, port, chain=chain)
    print(BANNER); print(_delivered(info, host, port))
    print(f"submitted setkey: consensus key {ck} for {tx.frm} (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("it takes effect at the next validator-set change; until then the previous key signs. "
          "Check with `stake`.")
    print(_expiry_note(tx))

def stake_status(n, addr) -> dict:
    """Everything the chain records about `addr` as a (would-be) validator."""
    from . import admission as adm
    h = n.height(); p = n.admission
    now = n.validator_set_at(h + 1); last = n.validator_set_at(10**18)
    until, tomb = adm.jail_info(n.state, addr)
    out = {"height": h, "stake": n.state.stake(addr), "balance": n.state.balance(addr),
           "candidate": addr in adm.candidates(n.state),
           "in_set_now": addr in now, "weight_now": now.get(addr, 0),
           "in_set_scheduled": addr in last, "set_size_now": len(now),
           "set_total_scheduled": sum(last.values()),
           "jailed_until": until, "tombstoned": bool(tomb),
           "unbonding": adm.unbonding_of(n.state, addr),
           "liveness": adm.liveness(n.state).get(addr),
           # V-094: the key the next set change uses, and the one votes need now
           "consensus_key": adm.registered_key(n.state, addr) or addr,
           "consensus_key_now": adm.keys_at(n.state, h + 1).get(addr, addr)}
    lk = adm.lock_of(n.state, addr)
    mtp = n.median_time_past()                           # proto.blocktime: what the next block judges locks by
    out["block_time"] = n.block_time(); out["median_time_past"] = mtp
    if lk is not None:
        from .blocktime import iso
        out["lock"] = {"amount": lk[0], "cliff": lk[1], "end": lk[2],
                       "cliff_utc": iso(lk[1]), "end_utc": iso(lk[2]),
                       "locked_now": adm.locked_at(lk, mtp) if mtp is not None else lk[0]}
    if p is not None:
        # V-103: weight may be below stake while an increase waits for the entry cap; V-104: release
        # and unjail times; V-107: a pending correlated double-sign penalty
        out["weight_scheduled"] = last.get(addr, 0)
        out["unbonding_detail"] = adm.unbonding_detail(n.state, addr, p)
        out["jailed_until_time"] = adm.jail_until_time(n.state, addr) or None
        out["penalty_pending"] = adm.slash_pending(n.state, addr) is not None
        out["next_boundary"] = (h // p.epoch + 1) * p.epoch
        room, cur, _used = adm.exit_room(n.state, h + 1, p)
        if addr in cur:
            out["exit"] = {"room": room, "until": adm.next_exit_window(h + 1, p), "weight": cur[addr]}
        out["params"] = {k: getattr(p, k) for k in ("min_bond", "epoch", "delay", "unbond_delay", "unbond_time", "jail_time",
                         "jail_blocks", "live_window", "min_signed_bps")}
    return out

def _utc(t):
    from .blocktime import iso
    return iso(t) if t is not None else "unknown"

def cmd_stake(ks, node_db):
    d = _load(ks); n = _open_state(node_db)
    try:
        if n.admission is None:
            print("this chain has no on-chain validator admission"); return
        st = stake_status(n, d["address"])
    finally:
        n.close()
    pb = st["params"]
    print(BANNER)
    print(f"address        : {d['address']}")
    print(f"chain height   : {st['height']}   next epoch boundary: {st['next_boundary']}")
    print(f"chain time     : block {_utc(st['block_time'])}, median time past {_utc(st['median_time_past'])}")
    print(f"bonded stake   : {st['stake']:,} peb   (minimum {pb['min_bond']:,})   balance: {st['balance']:,} peb")
    if st["tombstoned"]:
        status = "TOMBSTONED for double-signing: can never validate again; remaining stake can be unbonded"
    elif st["jailed_until"]:
        status = (f"JAILED for downtime: send `unjail` from height {st['jailed_until']}"
                  if st["height"] + 1 < st["jailed_until"] else "JAILED for downtime: `unjail` is possible now")
    elif st["in_set_now"]:
        status = f"VALIDATING, weight {st['weight_now']:,} of a set of {st['set_size_now']}"
        if not st["in_set_scheduled"]:
            status += " (leaving: a scheduled set no longer includes you)"
        elif st["stake"] < pb["min_bond"]:
            status += f" (leaving: stake below the minimum; out from about height {st['next_boundary'] + pb['delay']})"
    elif st["in_set_scheduled"]:
        status = "admitted: joins the set at a scheduled height"
    elif st["stake"] and not st["candidate"]:
        status = ("bonded but not a candidate (dropped from a full candidate list by larger bonds): "
                  "bond more to re-enter, or unbond")
    elif st["candidate"]:
        status = f"candidate: considered at height {st['next_boundary']}"
        if st["stake"] * 3 >= st["set_total_scheduled"] + st["stake"]:
            status += ("; NOTE: your stake would be a third or more of the set, and stake entering in one"
                       " epoch must stay below that, so you will be deferred until the set has grown")
    else:
        status = "not bonded"
    print(f"status         : {status}")
    if st["in_set_scheduled"] and st["weight_scheduled"] < st["stake"]:
        print(f"voting weight  : {st['weight_scheduled']:,} peb; the other {st['stake'] - st['weight_scheduled']:,} peb "
              "waits: weight entering the set in one epoch must stay below a third of it")
    if st["jailed_until_time"] and not st["tombstoned"]:
        print(f"unjail         : also not before chain time {_utc(st['jailed_until_time'])} (median time past)")
    if st["penalty_pending"]:
        print("penalty        : a correlated double-sign penalty is not settled yet; the stake is held until then")
    if st["liveness"]:
        seen, missed = st["liveness"]
        print(f"liveness       : missed {missed} of the last {seen} commit records "
              f"(window {pb['live_window']}, need {pb['min_signed_bps'] / 100:.0f}%)")
    if "lock" in st:
        lk = st["lock"]
        free = max(0, st["stake"] - lk["locked_now"])
        print(f"locked stake   : {lk['locked_now']:,} peb of a genesis lock of {lk['amount']:,} "
              f"(nothing released until after {lk['cliff_utc']}, all released at {lk['end_utc']}; "
              f"judged by the chain's median time past, now {_utc(st['median_time_past'])}); "
              f"can unbond now: {free:,} peb")
    if "exit" in st:
        ex = st["exit"]
        print(f"exit limit     : validators may withdraw less than a third of the set's stake per epoch; "
              f"{ex['room']:,} peb of it can still leave before height {ex['until']:,} "
              f"(stake you bonded above your weight of {ex['weight']:,} is not counted)")
    for u in st["unbonding_detail"]:
        when = ("" if not u["mark_height"] else f" and chain time {_utc(u['not_before'])}" if u["not_before"]
                else f" and {pb['unbond_time']:,} s of chain time after height {u['mark_height']:,}")
        print(f"unbonding      : {u['amount']:,} peb, released at height {u['height']}{when}")
    ck, now = st["consensus_key"], st["consensus_key_now"]
    print(f"consensus key  : {'this account key' if ck == d['address'] else ck}"
          + ("" if ck == now else f" (registered; the key in force now is "
             f"{'the account key' if now == d['address'] else now} until the next set change)"))

def cmd_receipt(ks, node_db, out=None):
    from .receipts import make_receipt, verify_receipt
    d = _load(ks); n = _open_state(node_db)
    try:
        key = (b"acct:" + d["address"].encode())
        rc = make_receipt(n.state.t, key, n.height())
        ok = verify_receipt(rc)
    finally:
        n.close()
    rec = {"address": d["address"], "height": rc.height, "root": rc.root.hex(),
           "key": rc.key.hex(), "value": rc.value.hex() if rc.value else None,
           "kind": rc.kind, "verified": ok, "label": "TESTNET"}
    print(BANNER); print(json.dumps(rec, indent=2))
    if out: json.dump(rec, open(out, "w"), indent=2); print("exported:", out)

def cmd_backup(ks, out):
    d = _raw(ks)
    _write_new(out, json.dumps(d, indent=2).encode())       # V-086: never overwrites; owner-only
    print(BANNER); print("encrypted backup written:", out, "(same password required to restore)")

def cmd_recover(ks):
    d = _load(ks); pw = _getpw()
    try:
        sk = unlock_sk(d, pw)
        print(BANNER); print("recovery OK: password decrypts the key; address", d["address"],
                             "- sk length", len(sk), "bytes (not shown)")
    except Exception:
        print("recovery FAILED: wrong password or corrupt keystore"); sys.exit(1)

def _take_options(a):
    """Pull the connection options out of the argument list (they may appear anywhere)."""
    rest, it = [], iter(a)
    for x in it:
        k, eq, v = x.partition("=")
        if x == "--plain": CONN["mode"] = "plain"
        elif k == "--expires":
            v = v if eq else next(it, None)
            try: TXOPT["expires"] = int(v); assert TXOPT["expires"] >= 0
            except (TypeError, ValueError, AssertionError):
                print("--expires needs a number of blocks (0: never expires)"); sys.exit(1)
        elif k in ("--net", "--node-id"):
            v = v if eq else next(it, None)
            if not v: print(f"{k} needs a value"); sys.exit(1)
            if k == "--node-id":
                try: v = canonical_node_id(v)            # X-5: small letters; a malformed one is refused here
                except ValueError as e: print(f"--node-id: {e}"); sys.exit(1)
            CONN["net" if k == "--net" else "node_id"] = v
        elif x.startswith("--"): print(f"unknown option {x}"); sys.exit(1)
        else: rest.append(x)
    if CONN["mode"] == "plain" and (CONN["net"] or CONN["node_id"]):
        print("--net/--node-id need the encrypted connection; drop --plain"); sys.exit(1)
    return rest


# positional argument count of each submitting command without [host port]
_SUBMIT_ARGS = {"send": 6, "bond": 5, "unbond": 5, "unjail": 4, "setkey": 5}
_READ_CMDS = {"balance", "stake", "receipt"}


def _use_datadir(a):
    """A node directory (proto.cairn_node) may stand in for node.db: read that node's chain, and by
    default submit to that node on this machine, requiring its network and its identity."""
    if len(a) < 3 or a[0] not in _READ_CMDS | set(_SUBMIT_ARGS) or not os.path.isdir(a[2]):
        return a
    d = a[2]; a = list(a); a[2] = os.path.join(d, "chain.db")
    if not os.path.exists(a[2]): print(f"{d} has no chain yet: run the node first"); sys.exit(1)
    try:
        with open(os.path.join(d, "network.json")) as f: TXOPT["interval"] = json.load(f).get("block_interval")
    except (OSError, ValueError, AttributeError):
        pass
    if a[0] in _SUBMIT_ARGS and len(a) == _SUBMIT_ARGS[a[0]] and CONN["mode"] == "tls":
        try:
            with open(os.path.join(d, "config.json")) as f: port = json.load(f)["listen"][1]
            with open(os.path.join(d, "network.json")) as f: net = json.load(f)["network"]
        except (OSError, ValueError, KeyError):
            print(f"{d} is not a node directory (config.json / network.json missing)"); sys.exit(1)
        a += ["127.0.0.1", str(port)]
        CONN["net"] = CONN["net"] or net
        try:
            with open(os.path.join(d, "status.json")) as f: CONN["node_id"] = CONN["node_id"] or json.load(f).get("node")
        except (OSError, ValueError):
            pass
        if CONN["node_id"] is None:              # X-7: say it rather than skip the check silently
            print(f"NOTE: {d} has no status.json naming the node's identity yet (has the node run?); the "
                  "identity of the node at that port will not be checked", file=sys.stderr)
    return a


def main(a):
    a = _use_datadir(_take_options(a))
    if not a: print(__doc__); return
    c = a[0]
    {"new": lambda: cmd_new(a[1]), "address": lambda: cmd_address(a[1]),
     "balance": lambda: cmd_balance(a[1], a[2]),
     "send": lambda: cmd_send(*a[1:]),
     "stake": lambda: cmd_stake(a[1], a[2]),
     "bond": lambda: cmd_bond(*a[1:]), "unbond": lambda: cmd_unbond(*a[1:]),
     "unjail": lambda: cmd_unjail(*a[1:]), "setkey": lambda: cmd_setkey(*a[1:]),
     "receipt": lambda: cmd_receipt(a[1], a[2], a[3] if len(a) > 3 else None),
     "backup": lambda: cmd_backup(a[1], a[2]), "recover": lambda: cmd_recover(a[1])}[c]()

if __name__ == "__main__":
    main(sys.argv[1:])
