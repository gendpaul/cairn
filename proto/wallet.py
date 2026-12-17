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
  python -m proto.wallet receipt <keystore.json> <node.db> [out.json]

Amounts and fees are in pebbles (1 CRN = 100,000,000 pebbles). bond/unbond/unjail need a chain with
on-chain validator admission. Bonding makes you a CANDIDATE; the chain decides at each epoch
boundary whether you join the set, and your node must be running to validate. Bonded stake can be
burned for double-signing; unbonded stake stays slashable until it is released.

Before anything is signed, the wallet runs the transaction against the node's current state with the
chain's own rules, so a mistake is reported without spending a fee or a nonce.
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

def _submit(tx, host, port):
    async def go():
        r, w = await asyncio.open_connection(host, int(port))
        payload = json.dumps({"t": "tx", "d": tx_to_dict(tx)}).encode()
        w.write(len(payload).to_bytes(4, "big") + payload); await w.drain(); w.close()
    asyncio.run(go())

def _build(ks, node_db, kind, to, amount, fee):
    """Sign a tx for the chain of `node_db`, after checking it against that node's state with the
    chain's own rules (the same apply_tx that block execution uses, on a scratch overlay)."""
    from .consensus_min import apply_tx, overlay
    d = _load(ks); amount = int(amount); fee = int(fee)
    n = _open_state(node_db)
    try:
        frm = d["address"]
        if kind != "transfer" and n.admission is None:
            print(f"this chain has no on-chain validator admission: '{kind}' is not available"); sys.exit(1)
        tx = Tx(frm, frm if to is None else to, amount, n.state.nonce(frm) + 1, fee, SUITE,
                bytes.fromhex(d["pubkey"]), kind=kind)
        try:
            apply_tx(reg, overlay(n.state), tx, n.height() + 1, "crn1-fee-check", n.admission)
        except Exception as e:
            print(f"not submitted: the chain would refuse this {kind}: {e}"); sys.exit(1)
        chain = n.chain_id                 # V-058: signed into the tx on chains with admission
    finally:
        n.close()
    return sign_tx(reg, tx, _decrypt(d["enc_sk"], _getpw()), chain)

def cmd_send(ks, node_db, to, amount, fee, host="127.0.0.1", port=7200):
    tx = _build(ks, node_db, "transfer", to, amount, fee)
    _submit(tx, host, port)
    print(BANNER)
    print(f"submitted TESTNET tx: {tx.amount:,} peb {tx.frm[:12]}… -> {to[:12]}…  nonce={tx.nonce} fee={tx.fee}")
    print(f"(gossiped to {host}:{port}; confirm with `balance` after the next block)")

def cmd_bond(ks, node_db, amount, fee, host="127.0.0.1", port=7200):
    tx = _build(ks, node_db, "bond", None, amount, fee); _submit(tx, host, port)
    print(BANNER)
    print(f"submitted bond of {tx.amount:,} peb (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("you become a candidate; the chain decides at the next epoch boundary. Check with `stake`.")

def cmd_unbond(ks, node_db, amount, fee, host="127.0.0.1", port=7200):
    tx = _build(ks, node_db, "unbond", None, amount, fee); _submit(tx, host, port)
    print(BANNER)
    print(f"submitted unbond of {tx.amount:,} peb (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("it stays slashable and returns to your balance after the unbonding delay. Check with `stake`.")

def cmd_unjail(ks, node_db, fee, host="127.0.0.1", port=7200):
    tx = _build(ks, node_db, "unjail", None, 0, fee); _submit(tx, host, port)
    print(BANNER)
    print(f"submitted unjail (nonce {tx.nonce}, fee {tx.fee}) to {host}:{port}")
    print("you become a candidate again; the chain decides at the next epoch boundary.")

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
           "liveness": adm.liveness(n.state).get(addr)}
    if p is not None:
        out["next_boundary"] = (h // p.epoch + 1) * p.epoch
        out["params"] = {k: getattr(p, k) for k in ("min_bond", "epoch", "delay", "unbond_delay",
                         "jail_blocks", "live_window", "min_signed_bps")}
    return out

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
    if st["liveness"]:
        seen, missed = st["liveness"]
        print(f"liveness       : missed {missed} of the last {seen} commit records "
              f"(window {pb['live_window']}, need {pb['min_signed_bps'] / 100:.0f}%)")
    for rel, amt in st["unbonding"]:
        print(f"unbonding      : {amt:,} peb, released at height {rel}")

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
     "stake": lambda: cmd_stake(a[1], a[2]),
     "bond": lambda: cmd_bond(*a[1:]), "unbond": lambda: cmd_unbond(*a[1:]),
     "unjail": lambda: cmd_unjail(*a[1:]),
     "receipt": lambda: cmd_receipt(a[1], a[2], a[3] if len(a) > 3 else None),
     "backup": lambda: cmd_backup(a[1], a[2]), "recover": lambda: cmd_recover(a[1])}[c]()

if __name__ == "__main__":
    main(sys.argv[1:])
