"""
proto.test_mempool — V-060 (an old transaction replayed to the validators froze its sender's account)
and V-061 (the transaction pool had no bound).
Run: python -m proto.test_mempool

- a transaction whose nonce is already used is refused and not relayed, even with its message bytes
  re-spaced (the replay that froze an account), and the sender's next transaction is proposed;
- block building skips a used nonce instead of stopping at it;
- a transaction from an account that cannot pay, or with a nonce far ahead, is refused before any
  signature work, and is not relayed;
- a sender's waiting transactions must be payable together;
- the pool is capped: when full a newcomer gets in only by paying a higher fee than the cheapest
  waiting transaction at the END of some sender's queue (never one from the middle);
- replacement of a waiting transaction: an identical copy is a duplicate, a lower fee is refused,
  an equal or higher fee replaces it, at most MAX_REPLACEMENTS times;
- waiting transactions expire, and those whose nonce got used are dropped;
- a transaction refused because it could not be paid yet is accepted when sent again after the
  account is funded.
"""
import asyncio, json, tempfile, unittest
from .bft_net import ConsensusValidator
from .consensus_min import Tx, sign_tx
from .evidence import SUITE
from .mempool import Mempool
from .monetary import PEB
from .p2p import tx_to_dict
from .test_slashing import reg, K, OUT, _keys, _node, Chain


def _pay(k, to, amount, nonce, chain, fee=0):
    return sign_tx(reg, Tx(k[0], to, amount, nonce, fee, SUITE, k[1]), k[2], chain)


def _msg(tx, spaced=False):
    m = {"t": "tx", "d": tx_to_dict(tx)}
    raw = json.dumps(m, separators=(", ", ": ") if spaced else (",", ":")).encode()
    return raw, m


class _Q:
    """Stands in for a peer connection: records what is sent to it."""
    def __init__(self): self.sent = []; self.role = "v"; self.status_seen = False
    def put_nowait(self, item): self.sent.append(item)
    def qsize(self): return len(self.sent)


def _cv(n):
    cv = ConsensusValidator(n, *K[0], n.validator_set_at(1), "127.0.0.1", 0, [], reg)
    peer = _Q(); cv.peers["p"] = (None, peer)
    return cv, peer


def _relayed(peer):
    return sum(1 for x in peer.sent if (isinstance(x, dict) and x.get("t") == "inv")
               or getattr(x, "t", None) == "tx")


class TestReplay(unittest.TestCase):
    def test_used_nonce_refused_and_account_not_frozen(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); c = Chain(n); cv, peer = _cv(n)
                t1 = _pay(K[1], OUT[0], 5, 1, n.chain_id)
                await cv._on_msg(*_msg(t1))
                self.assertIn((K[1][0], 1), cv.mempool); self.assertEqual(_relayed(peer), 1)
                c.step(txs=[t1]); cv.mempool.pop((K[1][0], 1))     # included (as the commit path does)
                self.assertEqual(n.state.nonce(K[1][0]), 1)
                # the attack: the same public transaction, message re-spaced so the bytes differ
                await cv._on_msg(*_msg(t1, spaced=True))
                self.assertNotIn((K[1][0], 1), cv.mempool)
                self.assertEqual(cv.stats.get("tx_refused_stale"), 1)
                self.assertEqual(_relayed(peer), 1, "a refused transaction is not relayed")
                t2 = _pay(K[1], OUT[0], 5, 2, n.chain_id)
                await cv._on_msg(*_msg(t2))
                self.assertEqual([(t.frm, t.nonce) for t in cv._select_txs()], [(K[1][0], 2)])
        asyncio.run(go())

    def test_block_building_skips_a_used_nonce(self):
        """A transaction admitted while valid whose nonce was then used by another one (for example a
        replacement included elsewhere) must not stop the sender's later transactions."""
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); c = Chain(n); cv, _p = _cv(n)
                a = _pay(K[1], OUT[0], 5, 1, n.chain_id); b = _pay(K[1], OUT[0], 6, 1, n.chain_id)
                await cv._on_msg(*_msg(a))
                c.step(txs=[b])                                     # the other one with nonce 1 got in
                t2 = _pay(K[1], OUT[0], 5, 2, n.chain_id); await cv._on_msg(*_msg(t2))
                got = cv._select_txs()
                self.assertEqual([(t.frm, t.nonce) for t in got], [(K[1][0], 2)])
                self.assertNotIn((K[1][0], 1), cv.mempool, "the used one is dropped")
        asyncio.run(go())


class TestAdmission(unittest.TestCase):
    def test_unpayable_and_far_nonces_refused_before_signature_work(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, peer = _cv(n); F = _keys(1)[0]
                await cv._on_msg(*_msg(_pay(F, OUT[0], 1, 1, n.chain_id)))          # no balance
                far = _pay(K[1], OUT[0], 1, 1 + Mempool.NONCE_WINDOW, n.chain_id)
                await cv._on_msg(*_msg(far))
                junk = Tx(K[1][0], OUT[0], 1, 500, 0, SUITE, K[1][1], b"\x00" * 10)  # bad signature
                await cv._on_msg(*_msg(junk))
                self.assertEqual(len(cv.mempool), 0); self.assertEqual(_relayed(peer), 0)
                self.assertEqual(cv.stats.get("tx_refused_insufficient_balance"), 1)
                self.assertEqual(cv.stats.get("tx_refused_nonce_too_far"), 2)
                self.assertIsNone(cv.stats.get("tx_bad_sig"), "refused before the signature check")
                ok = _pay(K[1], OUT[0], 1, Mempool.NONCE_WINDOW, n.chain_id)          # last nonce allowed
                await cv._on_msg(*_msg(ok)); self.assertEqual(len(cv.mempool), 1)
        asyncio.run(go())

    def test_waiting_transactions_must_be_payable_together(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); cv, _p = _cv(n); bal = n.state.balance(OUT[0])
                half = bal // 2 - 1
                for nonce in (1, 2, 3):
                    await cv._on_msg(*_msg(_pay(OUT, K[0][0], half, nonce, n.chain_id)))
                self.assertEqual(sorted(cv.mempool), [(OUT[0], 1), (OUT[0], 2)])
                self.assertEqual(cv.stats.get("tx_refused_insufficient_balance"), 1)
        asyncio.run(go())

    def test_refused_for_balance_accepted_after_funding(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                n = _node(d); c = Chain(n); cv, _p = _cv(n); F = _keys(1)[0]
                msg = _msg(_pay(F, OUT[0], 1, 1, n.chain_id))
                await cv._on_msg(*msg); self.assertEqual(len(cv.mempool), 0)
                c.step(txs=[_pay(K[1], F[0], 10 * PEB, 1, n.chain_id)])
                await cv._on_msg(*msg)                              # the same bytes again
                self.assertIn((F[0], 1), cv.mempool)
        asyncio.run(go())


class _State:
    def __init__(self, bal=10**12): self.n = {}; self.b = {}; self.default = bal
    def nonce(self, a): return self.n.get(a, 0)
    def balance(self, a): return self.b.get(a, self.default)


def _t(frm, nonce, fee=0, amount=1, sig=b"s"):
    return Tx(frm, "to", amount, nonce, fee, SUITE, b"pk", sig)


class TestPool(unittest.TestCase):
    def test_cap_and_fee_eviction_from_queue_ends_only(self):
        mp = Mempool(); mp.MAX_TXS = 4; st = _State()
        for frm, nonce, fee in (("a", 1, 1), ("a", 2, 5), ("b", 1, 2), ("c", 1, 3)):
            self.assertEqual(mp.admit(_t(frm, nonce, fee), st), "added")
        self.assertEqual(mp.admit(_t("d", 1, 2), st), "pool_full", "not more than the cheapest end")
        self.assertEqual(mp.admit(_t("d", 1, 3), st), "added")
        # a's queue end is nonce 2 (fee 5); a/1 (fee 1) is in the middle and must not be the victim
        self.assertIn(("a", 1), mp); self.assertNotIn(("b", 1), mp)
        self.assertEqual(len(mp), 4)
        self.assertEqual(mp.admit(_t("e", 1, 100), st), "added")
        self.assertIn(("a", 1), mp, "never a gap in a sender's queue")

    def test_full_pool_never_evicts_the_newcomers_own_queue(self):
        mp = Mempool(); mp.MAX_TXS = 2; st = _State()
        mp.admit(_t("a", 1, 0), st); mp.admit(_t("b", 1, 9), st)
        self.assertEqual(mp.admit(_t("a", 2, 50), st), "added")
        self.assertEqual(sorted(mp), [("a", 1), ("a", 2)])

    def test_replacement_rules(self):
        mp = Mempool(); st = _State()
        self.assertEqual(mp.admit(_t("a", 1, 5), st), "added")
        self.assertEqual(mp.admit(_t("a", 1, 5), st), "duplicate")
        self.assertEqual(mp.admit(_t("a", 1, 4, sig=b"x"), st), "replacement_fee_lower")
        for i in range(Mempool.MAX_REPLACEMENTS):
            self.assertEqual(mp.admit(_t("a", 1, 5, sig=b"r%d" % i), st), "replaced")
        self.assertEqual(mp.admit(_t("a", 1, 9, sig=b"z"), st), "replacement_limit")
        self.assertEqual(len(mp), 1)

    def test_expiry_and_drop_used(self):
        mp = Mempool(); st = _State()
        mp.admit(_t("a", 1), st, now=0.0); mp.admit(_t("a", 2), st, now=0.0); mp.admit(_t("b", 1), st, now=0.0)
        st.n["a"] = 1
        self.assertEqual(mp.drop_used(st, {"a"}), 1); self.assertEqual(sorted(mp), [("a", 2), ("b", 1)])
        self.assertEqual(mp.expire(now=Mempool.TTL + 1), 2); self.assertEqual(len(mp), 0)
        self.assertEqual(mp.senders(), [])

    def test_direct_writes_are_tracked(self):
        mp = Mempool(); st = _State()
        mp[("a", 1)] = _t("a", 1); mp[("a", 2)] = _t("a", 2)
        self.assertEqual(mp.senders(), ["a"])
        mp.pop(("a", 1)); del mp[("a", 2)]
        self.assertEqual(mp.senders(), []); self.assertEqual(mp.pop(("x", 1), None), None)
        mp[("b", 1)] = _t("b", 1); mp.clear(); self.assertEqual((len(mp), mp.senders()), (0, []))
        st.b["c"] = 3
        self.assertEqual(mp.admit(_t("c", 1, fee=1, amount=2), st), "added")
        self.assertEqual(mp.admit(_t("c", 2, fee=0, amount=1), st), "insufficient_balance")


if __name__ == "__main__":
    unittest.main()
