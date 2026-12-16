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
  python -m proto.wallet receipt <keystore.json> <node.db> [out.json]
  python -m proto.wallet backup <keystore.json> <backup.json>
  python -m proto.wallet recover <keystore.json>     # verify password decrypts the key
"""
from __future__ import annotations
import asyncio, getpass, hashlib, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .crypto_core import SuiteRegistry, address, NETWORK_ID
from .consensus_min import Tx, sign_tx
from .p2p import tx_to_dict

reg = SuiteRegistry()
SUITE = 0x0001
BANNER = "*** CAIRN TESTNET WALLET — tokens have NO monetary value; transactions are PUBLIC ***"

def _kdf(pw: bytes, salt: bytes) -> bytes:
    # n=2^14, r=8, p=1 (~16 MiB); explicit maxmem so OpenSSL doesn't reject it
    return hashlib.scrypt(pw, salt=salt, n=2**14, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)

def _encrypt(sk: bytes, pw: str) -> dict:
    salt = os.urandom(16); key = _kdf(pw.encode(), salt); nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, sk, None)
    return {"kdf": "scrypt-n32768-r8-p1", "salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex()}

def _decrypt(enc: dict, pw: str) -> bytes:
    key = _kdf(pw.encode(), bytes.fromhex(enc["salt"]))
    return AESGCM(key).decrypt(bytes.fromhex(enc["nonce"]), bytes.fromhex(enc["ct"]), None)

def _getpw(confirm=False):
    if os.environ.get("CAIRN_WALLET_PW"):          # for scripted/test use
        return os.environ["CAIRN_WALLET_PW"]
    pw = getpass.getpass("keystore password: ")
    if confirm and pw != getpass.getpass("confirm password: "):
        print("passwords differ"); sys.exit(1)
    return pw

def cmd_new(ks):
    if os.path.exists(ks): print("refusing to overwrite", ks); sys.exit(1)
    pw = _getpw(confirm=True)
    pk, sk = reg.get(SUITE).keygen()
    addr = address(SUITE, pk)
    data = {"network": NETWORK_ID.decode(), "suite": SUITE, "pubkey": pk.hex(),
            "address": addr, "label": "TESTNET", "kdf": "scrypt-n16384-r8-p1", "enc_sk": _encrypt(sk, pw)}
    json.dump(data, open(ks, "w"), indent=2)
    print(BANNER); print("created:", ks); print("address:", addr)

def _load(ks): return json.load(open(ks))

def cmd_address(ks):
    d = _load(ks)
    ok = address(d["suite"], bytes.fromhex(d["pubkey"])) == d["address"]
    print(BANNER); print("address:", d["address"]); print("valid (addr==H(suite,pubkey)):", ok)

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

def cmd_send(ks, node_db, to, amount, fee, host="127.0.0.1", port=7200):
    d = _load(ks); pw = _getpw()
    sk = _decrypt(d["enc_sk"], pw)
    n = _open_state(node_db)
    try:
        frm = d["address"]; nonce = n.state.nonce(frm) + 1; bal = n.state.balance(frm)
        chain = n.chain_id                 # V-058: signed into the tx on chains with admission
    finally:
        n.close()
    amount = int(amount); fee = int(fee)
    if amount + fee > bal:
        print(f"insufficient balance: need {amount+fee}, have {bal}"); sys.exit(1)
    tx = sign_tx(reg, Tx(frm, to, amount, nonce, fee, SUITE, bytes.fromhex(d["pubkey"])), sk, chain)
    async def _submit():
        r, w = await asyncio.open_connection(host, int(port))
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        w.write(len(payload).to_bytes(4, "big") + payload); await w.drain(); w.close()
    asyncio.run(_submit())
    print(BANNER)
    print(f"submitted TESTNET tx: {amount:,} peb {frm[:12]}… -> {to[:12]}…  nonce={nonce} fee={fee}")
    print(f"(gossiped to {host}:{port}; confirm with `balance` after the next block)")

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
    d = _load(ks); json.dump(d, open(out, "w"), indent=2)
    print(BANNER); print("encrypted backup written:", out, "(same password required to restore)")

def cmd_recover(ks):
    d = _load(ks); pw = _getpw()
    try:
        sk = _decrypt(d["enc_sk"], pw)
        print(BANNER); print("recovery OK: password decrypts the key; address", d["address"],
                             "- sk length", len(sk), "bytes (not shown)")
    except Exception:
        print("recovery FAILED: wrong password or corrupt keystore"); sys.exit(1)

def main(a):
    if not a: print(__doc__); return
    c = a[0]
    {"new": lambda: cmd_new(a[1]), "address": lambda: cmd_address(a[1]),
     "balance": lambda: cmd_balance(a[1], a[2]),
     "send": lambda: cmd_send(*a[1:]),
     "receipt": lambda: cmd_receipt(a[1], a[2], a[3] if len(a) > 3 else None),
     "backup": lambda: cmd_backup(a[1], a[2]), "recover": lambda: cmd_recover(a[1])}[c]()

if __name__ == "__main__":
    main(sys.argv[1:])
