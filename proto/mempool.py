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
import hashlib, heapq, itertools, time
from collections import OrderedDict
from .crypto_core import is_consensus_suite, parse_address, AddressError

KIND_COST_AMOUNT = ("transfer", "bond")     # kinds whose amount leaves the sender's balance


def tx_cost(tx) -> int:
    """What the transaction takes from the sender's balance if included."""
    return tx.fee + (tx.amount if tx.kind in KIND_COST_AMOUNT else 0)


def same_tx(a, b) -> bool:
    return (a.frm, a.to, a.amount, a.nonce, a.fee, a.kind, a.suite_id, a.pubkey, a.sig) == \
           (b.frm, b.to, b.amount, b.nonce, b.fee, b.kind, b.suite_id, b.pubkey, b.sig)


# ---- minimum fee (node policy, NOT a consensus rule: a block with a cheaper transaction is still valid)
# A node relays and proposes only transactions paying at least `per_byte` pebbles per byte. The size
# counted is the key, the signature and a fixed allowance for the other fields, so it is known before
# signing. ML-DSA-44: 1,312 + 2,420 + 128 = 3,860 bytes; at the default 25 peb/byte, 96,500 peb
# (about 0.001 CRN) per transaction.
DEFAULT_MIN_FEE_PER_BYTE = 25      # what the node program (proto.cairn_node) uses unless configured
FEE_OVERHEAD_BYTES = 128


def fee_bytes(pk_len: int, sig_len: int) -> int:
    return pk_len + sig_len + FEE_OVERHEAD_BYTES


def min_fee(pk_len: int, sig_len: int, per_byte: int) -> int:
    return per_byte * fee_bytes(pk_len, sig_len)


def tx_min_fee(tx, per_byte: int) -> int:
    """A transaction's minimum fee. A signature of the wrong length cannot lower it: such a transaction
    fails signature verification anyway."""
    return min_fee(len(tx.pubkey), len(tx.sig), per_byte)


def suite_min_fee(reg, suite_id: int, per_byte: int) -> int:
    """The minimum fee for a transaction signed with `suite_id`, before signing (for wallets)."""
    s = reg.get(suite_id)
    return min_fee(s.pk_len, s.sig_len, per_byte)


def _to_suite_ok(to) -> bool:
    """False only for a well-formed address of a scheme the chain does not accept (V-099). A malformed
    address is left to the block rules, which refuse it anyway."""
    try: return is_consensus_suite(parse_address(to)[0])
    except AddressError: return True


def _stake(state, addr) -> int:
    f = getattr(state, "stake", None)
    return f(addr) if f is not None else 0


class Mempool(dict):
    MAX_TXS = 10_000            # whole pool; about 18 KB of memory each (post-quantum key + signature)
    NONCE_WINDOW = 64           # a sender's nonces must lie in (chain nonce, chain nonce + 64]
    TTL = 1800.0                # s: a transaction not included by then is dropped (its sender may resend)
    MAX_REPLACEMENTS = 3        # times one (sender, nonce) may be replaced while it waits
    REFUSED_TTL = 10.0          # s: V-069, a refused transaction sent again is refused from a memo
    REFUSED_CAP = 50_000
    EXPIRE_EVERY = 5.0          # s: V-069, the full expiry scan runs at most this often
    min_fee_per_byte = 0        # set by the node (proto.cairn_node: DEFAULT_MIN_FEE_PER_BYTE unless configured)

    def __init__(self):
        super().__init__()
        self._t = {}            # key -> admission time (monotonic)
        self._by = {}           # sender -> set of nonces present
        self._repl = {}         # key -> replacements so far
        self._refused = OrderedDict()   # V-069: (sender, nonce, fee, sig hash) -> refused until
        self._last_expire = float("-inf")
        self._ends = []         # V-069: heap of (fee, seq, key) for queue ends; stale entries skipped lazily
        self._seq = itertools.count()

    # ---- dict bookkeeping (direct writes by trusted local code are allowed and tracked)
    def __setitem__(self, k, tx):
        super().__setitem__(k, tx)
        self._t.setdefault(k, time.monotonic())
        ns = self._by.setdefault(k[0], set()); ns.add(k[1])
        if k[1] == max(ns): self._push_end(k)

    def _push_end(self, k):
        heapq.heappush(self._ends, (self[k].fee, next(self._seq), k))
        if len(self._ends) > 4 * len(self) + 1000:           # drop stale entries now and then
            self._ends = [(self[e].fee, next(self._seq), e) for e in
                          ((f, max(ns)) for f, ns in self._by.items() if ns)]
            heapq.heapify(self._ends)

    def _forget(self, k):
        self._t.pop(k, None); self._repl.pop(k, None)
        s = self._by.get(k[0])
        if s is not None:
            was_end = bool(s) and k[1] == max(s)
            s.discard(k[1])
            if not s: del self._by[k[0]]
            elif was_end: self._push_end((k[0], max(s)))     # the sender's new last transaction

    def __delitem__(self, k):
        super().__delitem__(k); self._forget(k)

    def pop(self, k, *default):
        if k in self: self._forget(k)
        return super().pop(k, *default)

    def popitem(self):
        k, v = super().popitem(); self._forget(k); return k, v

    def clear(self):
        super().clear(); self._t.clear(); self._by.clear(); self._repl.clear(); self._ends.clear()

    # ---- admission
    def precheck(self, tx, state, height=None) -> str | None:
        """Checks that need no signature work. None, or the reason to refuse. `height`: the next block's
        height, for the expiry check (V-091)."""
        if not is_consensus_suite(tx.suite_id): return "suite_not_accepted"   # V-099: ML-DSA-44 only
        if getattr(tx, "kind", "transfer") == "transfer" and not _to_suite_ok(tx.to):
            return "suite_not_accepted"                            # V-099: coins nobody could spend
        if height is not None and tx.exp and tx.exp < height: return "expired"
        cur = state.nonce(tx.frm)
        if tx.nonce <= cur: return "stale"                         # V-060: that nonce is used already
        if tx.nonce > cur + self.NONCE_WINDOW: return "nonce_too_far"
        if self.min_fee_per_byte and tx.fee < tx_min_fee(tx, self.min_fee_per_byte):
            return "fee_below_minimum"                             # V-068: block space is not free
        bal = state.balance(tx.frm); cost = tx_cost(tx)
        if cost > bal: return "insufficient_balance"
        if cost == 0 and bal == 0 and _stake(state, tx.frm) == 0:
            return "zero_cost_unfunded"                            # V-068: free spam from empty keys
        if tx.amount == 0 and tx.to != tx.frm and getattr(tx, "kind", "transfer") == "transfer":
            return "zero_amount_transfer"                          # V-090: address-poisoning bait
        return None

    def _refusal_key(self, tx):
        return (tx.frm, tx.nonce, tx.fee, hashlib.sha256(tx.sig).digest()[:16])

    def admit(self, tx, state, now=None, height=None) -> str:
        """Add `tx` (signature already verified) if it can be included soon. Returns "added" or
        "replaced" (relay it), or the reason it was refused (do not relay it)."""
        now = time.monotonic() if now is None else now
        k = (tx.frm, tx.nonce)
        why = self.precheck(tx, state, height)
        if why: return why
        rk = self._refusal_key(tx)
        if self._refused.get(rk, 0) > now:
            return "pool_full"                           # V-069: refused moments ago; no rescan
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
            if now - self._last_expire >= self.EXPIRE_EVERY:
                self._last_expire = now; self.expire(now)
            if len(self) >= self.MAX_TXS:
                victim = self._eviction_candidate(exclude=tx.frm)
                if victim is None or self[victim].fee >= tx.fee:
                    self._refused[rk] = now + self.REFUSED_TTL
                    while len(self._refused) > self.REFUSED_CAP: self._refused.popitem(last=False)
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
        one from the middle would leave a gap that blocks the rest). V-069: from a heap, in O(log n);
        a scan of the whole pool for every transaction offered to a full pool cost far more than the
        signature check in front of it."""
        h = self._ends; skipped = []; best = None
        while h:
            fee, _s, k = h[0]
            t = self.get(k); ns = self._by.get(k[0])
            if t is None or t.fee != fee or not ns or k[1] != max(ns):
                heapq.heappop(h); continue                 # stale: replaced, removed, or no longer last
            if k[0] == exclude:
                skipped.append(heapq.heappop(h)); continue
            best = k; break
        for e in skipped: heapq.heappush(h, e)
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

    def drop_expired(self, height) -> int:
        """Drop transactions that can no longer be included from block `height` on (V-091)."""
        old = [k for k, t in self.items() if t.exp and t.exp < height]
        for k in old: del self[k]
        return len(old)

    def expire(self, now=None) -> int:
        now = time.monotonic() if now is None else now
        old = [k for k, t in self._t.items() if now - t > self.TTL]
        for k in old: del self[k]
        return len(old)

    def senders(self):
        return list(self._by)
