"""Cairn wallet — a small command-line wallet.

Generates real Ed25519 keypairs, checks balances against a running node, and
builds/signs/broadcasts transactions.

Examples:
  python -m cairn.wallet new
  python -m cairn.wallet address <PRIVATE_KEY_HEX>
  python -m cairn.wallet balance <ADDRESS>
  python -m cairn.wallet fund   <ADDRESS> [AMOUNT_CRN]     (testnet faucet — puts test CRN in a wallet)
  python -m cairn.wallet attest <ADDRESS>                  (testnet: gain personhood so a staked wallet becomes a steward)
  python -m cairn.wallet send   <PRIVATE_KEY> <TO> <AMOUNT_CRN> <FEE_CRN> <NONCE>
  python -m cairn.wallet stake  <PRIVATE_KEY> <AMOUNT_CRN> <FEE_CRN> <NONCE>   (become / grow a steward)
  python -m cairn.wallet unstake <PRIVATE_KEY> <AMOUNT_CRN> <FEE_CRN> <NONCE>  (begins unbonding)

The node URL defaults to http://127.0.0.1:8899 (override with CAIRN_NODE env var).
Transactions are automatically bound to the node's chain-id (replay protection).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request

from . import PEBBLES_PER_CRN, crypto
from . import transaction as txmod

NODE = os.environ.get("CAIRN_NODE", "http://127.0.0.1:8899")


def _get(path: str):
    with urllib.request.urlopen(NODE + path, timeout=5) as r:
        return json.loads(r.read())


def _post(path: str, body: dict):
    data = json.dumps(body).encode()
    req = urllib.request.Request(NODE + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def _chain_id() -> str:
    """The node's chain-id (for replay protection); empty if the node doesn't use it."""
    try:
        return _get("/api/head").get("chain_id", "")
    except Exception:
        return ""


def _submit(tx) -> dict:
    """Broadcast a transaction, trying both node styles (launch node vs. dev node)."""
    for path in ("/tx", "/api/tx"):
        try:
            return _post(path, tx.to_dict())
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
    return {"ok": False, "error": "no transaction endpoint found on node"}


def _sign_and_submit(tx, priv: str):
    tx.on_chain(_chain_id()).sign(priv)   # bind to this network, then sign
    resp = _submit(tx)
    print("broadcast:", resp)
    print("txid     :", tx.txid)


def cmd_new():
    priv, pub = crypto.generate_keypair()
    addr = crypto.address_from_public_key(pub)
    print("New Cairn wallet")
    print("  address     :", addr)
    print("  public key  :", pub)
    print("  private key :", priv)
    print("\nKeep the private key secret. Fund this address to start using CRN.")


def cmd_address(priv: str):
    pub = crypto.public_key_hex(priv)
    print(crypto.address_from_public_key(pub))


def cmd_balance(addr: str):
    info = _get(f"/api/balance/{addr}")
    print(f"address   : {info['address']}")
    print(f"balance   : {info['balance_crn']:,.4f} CRN")
    if info.get("locked_crn", 0):
        print(f"spendable : {info['spendable_crn']:,.4f} CRN")
        print(f"locked    : {info['locked_crn']:,.4f} CRN (vesting)")
    print(f"staked    : {info['stake_crn']:,.4f} CRN")
    print(f"nonce     : {info['nonce']}")


def cmd_fund(addr: str, amount_crn: str = "100"):
    # Networked testnet seeds expose /faucet (fixed grant); dev nodes expose
    # /api/faucet (amount-specified). Try the networked one first, then fall back.
    resp = None
    try:
        resp = _post("/faucet", {"address": addr})
    except urllib.error.HTTPError as e:
        if e.code != 404:
            resp = {"error": str(e)}
    if not resp:
        resp = _post("/api/faucet", {"address": addr, "amount_crn": float(amount_crn)})
    if resp.get("ok"):
        print(f"faucet granted {resp.get('granted_crn', amount_crn)} CRN to {addr}")
        print("(appears once the next block is produced — check `balance`)")
        if resp.get("next"):
            print("next:", resp["next"])
    else:
        print("faucet error:", resp.get("info") or resp.get("error"))


def cmd_attest(addr: str):
    """Ask a testnet seed to attest this address (grant personhood) so that, once
    staked, it becomes an active steward. Mainnet uses real proof-of-personhood."""
    resp = _post("/attest", {"address": addr})
    if resp.get("ok"):
        print(f"attestations requested for {addr}: {resp.get('attestations_issued')} issued")
        print("(personhood updates once mined — check `balance`; staked + attested = active steward)")
    else:
        print("attest error:", resp.get("error"))


def _crn(x): return int(round(float(x) * PEBBLES_PER_CRN))


def cmd_send(priv: str, to: str, amount_crn: str, fee_crn: str, nonce: str):
    pub = crypto.public_key_hex(priv)
    tx = txmod.new_transfer(pub, to, _crn(amount_crn), _crn(fee_crn), int(nonce))
    _sign_and_submit(tx, priv)


def cmd_stake(priv: str, amount_crn: str, fee_crn: str, nonce: str):
    pub = crypto.public_key_hex(priv)
    tx = txmod.new_stake(pub, _crn(amount_crn), _crn(fee_crn), int(nonce))
    _sign_and_submit(tx, priv)
    print(f"staked {amount_crn} CRN. Once attested, you become an active steward.")


def cmd_unstake(priv: str, amount_crn: str, fee_crn: str, nonce: str):
    pub = crypto.public_key_hex(priv)
    tx = txmod.new_unstake(pub, _crn(amount_crn), _crn(fee_crn), int(nonce))
    _sign_and_submit(tx, priv)
    print(f"unstaking {amount_crn} CRN — it enters the unbonding queue before it's spendable.")


def main(argv: list[str]):
    if not argv:
        print(__doc__)
        return
    cmd, *rest = argv
    try:
        if cmd == "new":
            cmd_new()
        elif cmd == "address":
            cmd_address(rest[0])
        elif cmd == "balance":
            cmd_balance(rest[0])
        elif cmd == "fund":
            cmd_fund(*rest[:2])
        elif cmd == "attest":
            cmd_attest(rest[0])
        elif cmd == "send":
            cmd_send(*rest[:5])
        elif cmd == "stake":
            cmd_stake(*rest[:4])
        elif cmd == "unstake":
            cmd_unstake(*rest[:4])
        else:
            print(f"unknown command: {cmd}\n")
            print(__doc__)
    except IndexError:
        print("missing arguments.\n")
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
