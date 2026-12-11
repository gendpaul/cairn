"""
proto.ledger — neutral signed-record pipeline.

ISOLATED PROTOTYPE (Phase III). DELIBERATELY does NOT commit to account vs UTXO.

A Record is a signed, suite-tagged, domain-separated state transition:
    { suite_id, pubkey, body(canonical bytes), signature }
The *interpretation* of `body` (what state it reads/writes) is supplied by an
injected `interpreter(store, sender_addr, body) -> (writes, deletes)`. The prototype
ships a trivial NEUTRAL interpreter (a nonce-guarded key register) purely to exercise
the pipeline + double-apply (replay) prevention + ownership check. Account/UTXO
semantics are a FUTURE decision (TRANSACTION_MODEL_COMPARISON.md); nothing here bakes
either in.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable
from . import codec
from .crypto_core import SuiteRegistry, address


@dataclass
class Record:
    suite_id: int
    pubkey: bytes
    body: bytes            # canonical-encoded application payload (opaque here)
    signature: bytes

    def encode(self) -> bytes:
        return codec.encode({
            "s": self.suite_id, "p": self.pubkey, "b": self.body, "g": self.signature,
        })

    @staticmethod
    def decode(raw: bytes) -> "Record":
        d = codec.decode(raw)
        return Record(d["s"], d["p"], d["b"], d["g"])


def sign_record(reg: SuiteRegistry, suite_id: int, sk: bytes, pk: bytes, body: bytes) -> Record:
    sig = reg.sign(suite_id, "tx", sk, body)
    return Record(suite_id, pk, body, sig)


def verify_record(reg: SuiteRegistry, rec: Record) -> bool:
    return reg.verify(rec.suite_id, "tx", rec.pubkey, rec.body, rec.signature)


class Ledger:
    """Ties registry + store together via an injected interpreter. Neutral."""
    def __init__(self, reg: SuiteRegistry, store, interpreter: Callable):
        self.reg = reg
        self.store = store
        self.interp = interpreter

    def submit(self, rec: Record):
        # 1. ownership / authenticity: signature valid under the declared suite+domain
        if not verify_record(self.reg, rec):
            raise ValueError("invalid signature / suite / domain")
        sender = address(rec.suite_id, rec.pubkey)
        # 2. interpret -> state writes (replay/double-spend prevention lives in interp)
        writes, deletes = self.interp(self.store, sender, rec.body)
        # 3. persist atomically with new authenticated root
        h = self.store.height() + 1
        return self.store.apply(h, rec.encode(), writes, deletes)


# ---- NEUTRAL demo interpreter (placeholder; not account, not UTXO) ----
def demo_interpreter(store, sender: str, body: bytes):
    """
    Nonce-guarded key register: body = {"nonce": int, "key": bytes, "val": bytes}.
    Demonstrates ownership (sender derived from sig), replay prevention (monotonic
    per-sender nonce), and deterministic writes — WITHOUT choosing account/UTXO.
    """
    d = codec.decode(body)
    nonce_key = ("nonce:" + sender).encode()
    cur = store.get(nonce_key)
    cur_nonce = int.from_bytes(cur, "big") if cur else 0
    if d["nonce"] != cur_nonce + 1:
        raise ValueError(f"bad nonce (replay?) got {d['nonce']} want {cur_nonce+1}")
    writes = {
        nonce_key: (cur_nonce + 1).to_bytes(8, "big"),
        ("reg:" + sender + ":").encode() + d["key"]: d["val"],
    }
    return writes, []
