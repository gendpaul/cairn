"""
proto.mempool — bounded transaction pool with admission checks (V-060, V-061).

Before V-060/V-061 the pool was a plain dict: any correctly signed transaction was stored and relayed,
whatever its nonce or the sender's balance, and nothing ever removed one that could not be included.
  - V-060: a transaction whose nonce was already used (for example an old one replayed from the
    chain) stayed in the pool, and block building stopped at it, so the sender's later transactions
    were never proposed: anyone could freeze any account.
  - V-061: transactions that can never be included (no balance, nonces far ahead) were kept and
    relayed without limit: memory exhaustion of every validator.

This pool admits a transaction only if it can be included soon, keeps at most MAX_TXS of them, and
drops what can no longer be included. It is NODE-LOCAL policy: nothing here is a consensus rule, and a
block is still valid or invalid exactly as before.

It is a dict keyed by (sender, nonce) so existing code and tests that read it, or put trusted local
transactions into it directly, keep working; only `admit()` applies the checks.
"""
from __future__ import annotations
import time

KIND_COST_AMOUNT = ("transfer", "bond")     # kinds whose amount leaves the sender's balance


def tx_cost(tx) -> int:
    """What the transaction takes from the sender's balance if included."""
    return tx.fee + (tx.amount if tx.kind in KIND_COST_AMOUNT else 0)


def same_tx(a, b) -> bool:
    return (a.frm, a.to, a.amount, a.nonce, a.fee, a.kind, a.pubkey, a.sig) == \
           (b.frm, b.to, b.amount, b.nonce, b.fee, b.kind, b.pubkey, b.sig)


class Mempool(dict):
    MAX_TXS = 10_000            # whole pool; about 18 KB of memory each (post-quantum key + signature)
    NONCE_WINDOW = 64           # a sender's nonces must lie in (chain nonce, chain nonce + 64]
    TTL = 1800.0                # s: a transaction not included by then is dropped (its sender may resend)
    MAX_REPLACEMENTS = 3        # times one (sender, nonce) may be replaced while it waits

    def __init__(self):
        super().__init__()
        self._t = {}            # key -> admission time (monotonic)
        self._by = {}           # sender -> set of nonces present
        self._repl = {}         # key -> replacements so far

    # ---- dict bookkeeping (direct writes by trusted local code are allowed and tracked)
    def __setitem__(self, k, tx):
        super().__setitem__(k, tx)
        self._t.setdefault(k, time.monotonic())
        self._by.setdefault(k[0], set()).add(k[1])

    def _forget(self, k):
        self._t.pop(k, None); self._repl.pop(k, None)
        s = self._by.get(k[0])
        if s is not None:
            s.discard(k[1])
            if not s: del self._by[k[0]]

    def __delitem__(self, k):
        super().__delitem__(k); self._forget(k)

    def pop(self, k, *default):
        if k in self: self._forget(k)
        return super().pop(k, *default)

    def popitem(self):
        k, v = super().popitem(); self._forget(k); return k, v

    def clear(self):
        super().clear(); self._t.clear(); self._by.clear(); self._repl.clear()

    # ---- admission
    def admit(self, tx, state, now=None) -> str:
        """Add `tx` (signature already verified) if it can be included soon. Returns "added" or
        "replaced" (relay it), or the reason it was refused (do not relay it)."""
        now = time.monotonic() if now is None else now
        k = (tx.frm, tx.nonce)
        cur = state.nonce(tx.frm)
        if tx.nonce <= cur:
            return "stale"                               # V-060: that nonce is used already
        if tx.nonce > cur + self.NONCE_WINDOW:
            return "nonce_too_far"
        old = self.get(k)
        if old is not None:
            if same_tx(old, tx): return "duplicate"
            if tx.fee < old.fee: return "replacement_fee_lower"
            if self._repl.get(k, 0) >= self.MAX_REPLACEMENTS: return "replacement_limit"
        # the sender must be able to pay this and its earlier waiting transactions
        need = tx_cost(tx) + sum(tx_cost(self[(tx.frm, n)]) for n in self._by.get(tx.frm, ())
                                 if n < tx.nonce)
        if need > state.balance(tx.frm):
            return "insufficient_balance"
        if old is None and len(self) >= self.MAX_TXS:
            self.expire(now)
            if len(self) >= self.MAX_TXS:
                victim = self._eviction_candidate(exclude=tx.frm)
                if victim is None or self[victim].fee >= tx.fee:
                    return "pool_full"
                del self[victim]
        if old is not None:
            n_repl = self._repl.get(k, 0) + 1
            del self[k]
            self[k] = tx; self._repl[k] = n_repl; self._t[k] = now
            return "replaced"
        self[k] = tx; self._t[k] = now
        return "added"

    def _eviction_candidate(self, exclude=None):
        """The lowest-fee transaction among those that are the LAST of their sender's queue (removing
        one from the middle would leave a gap that blocks the rest)."""
        best = None
        for frm, ns in self._by.items():
            if frm == exclude or not ns: continue
            k = (frm, max(ns)); t = self[k]
            if best is None or t.fee < self[best].fee: best = k
        return best

    # ---- cleanup
    def drop_used(self, state, senders=None) -> int:
        """Drop transactions whose nonce is used on chain (V-060). `senders`: only these (the senders
        of a just-committed block); None: everyone."""
        gone = 0
        for frm in list(self._by if senders is None else senders):
            ns = self._by.get(frm)
            if not ns: continue
            cur = state.nonce(frm)
            for n in [n for n in ns if n <= cur]:
                del self[(frm, n)]; gone += 1
        return gone

    def expire(self, now=None) -> int:
        now = time.monotonic() if now is None else now
        old = [k for k, t in self._t.items() if now - t > self.TTL]
        for k in old: del self[k]
        return len(old)

    def senders(self):
        return list(self._by)
