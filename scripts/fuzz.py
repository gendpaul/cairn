"""Property-based / fuzz harness for Cairn.

Throws long sequences of random AND hostile transactions at the chain — malformed
signatures, negative/huge amounts, wrong nonces, garbage governance/finality/
evidence payloads, random unstakes and slashes — and asserts that the core
invariants NEVER break and nothing crashes:

  * supply conservation:  total_supply == genesis_supply + issued - burned
  * no negative balances / stake / unbonding
  * spendable balance never exceeds balance, never negative beyond rounding
  * issuance never exceeds the hard cap
  * finality is monotonic and never reverts a finalized checkpoint
  * the whole chain re-audits deterministically, and an independent node
    re-executing the exact blocks reproduces the identical state root

A crash or a violated invariant is a finding. Run:  python scripts/fuzz.py [seed] [rounds]
"""

from __future__ import annotations

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

from cairn import PEBBLES_PER_CRN, consensus, crypto, governance
from cairn.blockchain import Blockchain, GenesisAllocation
from cairn.block import Block
from cairn import transaction as txmod


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


class Fuzzer:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.stewards = [wallet() for _ in range(4)]
        self.users = [wallet() for _ in range(4)]
        self.attesters = [wallet() for _ in range(2)]
        allocs = [GenesisAllocation(s["addr"], balance=C(2000), stake=C(3000), pub=s["pub"])
                  for s in self.stewards]
        allocs += [GenesisAllocation(u["addr"], balance=C(5000)) for u in self.users]
        allocs += [GenesisAllocation(a["addr"], balance=C(500)) for a in self.attesters]
        self.chain = Blockchain(allocs, trusted_attesters=[a["pub"] for a in self.attesters])
        self.keys = {w["addr"]: w["priv"] for w in self.stewards + self.users + self.attesters}
        self.genesis_supply = self.chain.state.total_supply()
        self.stats = {"submitted": 0, "blocks": 0, "checks": 0}
        self._last_finalized = 0
        self._fin_nonces = {}   # per-instance (not shared across fuzzers)

    # ---- random transaction generators -----------------------------------
    def _who(self):
        pool = self.stewards + self.users + self.attesters
        w = self.rng.choice(pool)
        return w

    def _amount(self):
        # A spread including zero, negative, tiny, normal, and absurd amounts.
        return self.rng.choice([0, -5, -C(1), 1, C(self.rng.randint(1, 50)), C(10 ** 9)])

    def _nonce(self, addr):
        real = self.chain.state.nonce_of(addr)
        return self.rng.choice([real, real, real, 0, real + 1, real - 1, 999999])

    def random_tx(self):
        w = self._who()
        addr = w["addr"]
        kind = self.rng.choice(["transfer", "transfer", "stake", "unstake", "attest",
                                "propose", "vote", "finalize", "evidence", "garbage"])
        fee = self.rng.choice([0, C(0.1), C(1), -1, C(10 ** 9)])
        nonce = self._nonce(addr)
        try:
            if kind == "transfer":
                to = self.rng.choice(self.users + self.stewards)["addr"]
                tx = txmod.new_transfer(w["pub"], to, self._amount(), fee, nonce)
            elif kind == "stake":
                tx = txmod.new_stake(w["pub"], self._amount(), fee, nonce)
            elif kind == "unstake":
                amt = self.rng.choice([C(self.rng.randint(1, 40)), C(10 ** 9), -1])
                tx = txmod.new_unstake(w["pub"], amt, fee, nonce)
            elif kind == "attest":
                tgt = self.rng.choice(self.users + self.stewards)["addr"]
                tx = txmod.new_attest(w["pub"], tgt, fee, nonce)
            elif kind == "propose":
                payload = self.rng.choice([{"value": self.rng.randint(-100, 2000)},
                                           {"attester_pub": self.rng.choice(self.attesters)["pub"]},
                                           {"garbage": 1}])
                kind2 = self.rng.choice([governance.SET_MAX_WEIGHT_SHARE, governance.ADD_ATTESTER,
                                         governance.REMOVE_ATTESTER, "bogus"])
                tx = txmod.new_proposal(w["pub"], kind2, payload, fee, nonce)
            elif kind == "vote":
                pid = self.rng.choice(list(self.chain.state.gov.proposals) or ["nope"])
                tx = txmod.new_vote(w["pub"], pid, self.rng.random() < 0.5, fee, nonce)
            elif kind == "finalize":
                h = self.rng.choice([0, 5, 10, self.chain.height, self.rng.randint(0, 40)])
                bh = self.chain.blocks[h].hash if 0 <= h < len(self.chain.blocks) else "x" * 64
                tx = txmod.new_finality_vote(w["pub"], h, bh, fee, nonce)
            elif kind == "evidence":
                tx = self._maybe_equivocation(w, fee, nonce)
                if tx is None:
                    return None
            else:  # garbage: valid structure but often nonsense
                tx = txmod.Transaction(sender_pub=w["pub"], to="crn1" + "0" * 40,
                                       amount=self._amount(), fee=fee, nonce=nonce,
                                       kind=self.rng.choice(["transfer", "bogus"]))
            # 30% of the time, corrupt the signature or a field to test rejection.
            r = self.rng.random()
            if r < 0.5:
                tx.sign(w["priv"])
            elif r < 0.65:
                tx.sign(self.rng.choice(self.users)["priv"])   # wrong key
            elif r < 0.8:
                tx.sign(w["priv"]); tx.amount = self._amount()  # tamper after signing
            # else: leave unsigned
            return tx
        except Exception:
            return None   # our own generation may reject nonsense; that's fine

    def _maybe_equivocation(self, reporter, fee, nonce):
        # Craft two conflicting signed blocks by a random steward, sometimes invalid.
        victim = self.rng.choice(self.stewards)
        vpriv = victim["priv"]
        vpub = crypto.public_key_hex(vpriv)

        def variant(tag):
            b = Block(height=1, prev_hash=self.chain.blocks[0].hash, producer=victim["addr"],
                      producer_pub=vpub, prev_beacon=self.chain.blocks[0].beacon,
                      timestamp=float(len(tag)))
            b.make_reveal(vpriv); b.state_root = tag; b.sign(vpriv)
            return b
        a = variant("A" + str(self.rng.randint(0, 9)))
        # Most of the time submit INVALID evidence (identical/garbage) so it's
        # rejected — this keeps the chain alive long enough to also fuzz finality,
        # while still exercising real slashing occasionally.
        if self.rng.random() < 0.85:
            b = a if self.rng.random() < 0.5 else self.rng.choice([a, variant("A" + str(self.rng.randint(0, 9)))])
        else:
            b = variant("B" + str(self.rng.randint(0, 9)))
        return txmod.new_evidence(reporter["pub"], a.to_dict(), b.to_dict(), fee, nonce)

    # ---- invariants -------------------------------------------------------
    def check_invariants(self):
        st = self.chain.state
        supply = st.total_supply()
        expected = self.genesis_supply + st.issued - st.burned
        assert supply == expected, f"SUPPLY: {supply} != genesis+issued-burned {expected}"
        assert st.issued <= consensus.MAX_SUPPLY, "issuance exceeded cap"
        assert supply <= consensus.MAX_SUPPLY, f"total supply {supply} exceeded hard cap"
        for addr, a in st.accounts.items():
            assert a.balance >= 0, f"negative balance {addr}"
            assert a.stake >= 0, f"negative stake {addr}"
            assert all(x >= 0 for x, _ in a.unbonding), f"negative unbonding {addr}"
            assert st.spendable_of(addr, self.chain.height) <= a.balance, "spendable>balance"
        # finality is monotonic and never reverts
        assert st.finalized_height >= self._last_finalized, "finalized height went backwards"
        if st.finalized_height > 0:
            assert self.chain.blocks[st.finalized_height].hash == st.finalized_hash, \
                "finalized hash mismatch"
        self._last_finalized = st.finalized_height
        self.stats["checks"] += 1

    # ---- main loop --------------------------------------------------------
    def run(self, rounds: int):
        for _ in range(rounds):
            for _ in range(self.rng.randint(0, 8)):
                tx = self.random_tx()
                if tx is not None:
                    ok, _ = self.chain.submit(tx)   # must never raise
                    self.stats["submitted"] += 1
            # steward finality votes (so finality actually advances sometimes)
            if self.rng.random() < 0.7:
                self._emit_real_finality()
            leader = self.chain.next_leader()
            if leader and leader in self.keys:
                self.chain.produce_block(self.keys[leader])   # must never raise
                self.stats["blocks"] += 1
            self.check_invariants()

        # Deterministic re-execution: an independent node replays the exact blocks.
        replay = Blockchain([GenesisAllocation(s["addr"], balance=C(2000), stake=C(3000), pub=s["pub"])
                             for s in self.stewards]
                            + [GenesisAllocation(u["addr"], balance=C(5000)) for u in self.users]
                            + [GenesisAllocation(a["addr"], balance=C(500)) for a in self.attesters],
                            trusted_attesters=[a["pub"] for a in self.attesters])
        ok, msg = replay.try_adopt(self.chain.blocks)
        assert ok, f"independent replay rejected the chain: {msg}"
        assert replay.tip.state_root == self.chain.tip.state_root, "replay state root differs"
        ok, msg = self.chain.audit()
        assert ok, f"audit failed: {msg}"

    def _emit_real_finality(self):
        ckpt = consensus.last_checkpoint(self.chain.height, self.chain.state.params.epoch_length)
        if ckpt <= 0 or ckpt >= len(self.chain.blocks):
            return
        bh = self.chain.blocks[ckpt].hash
        for s in self.stewards:
            if not self.chain.state.is_active_steward(s["addr"]):
                continue
            n = self._fin_nonces.get(s["addr"], self.chain.state.nonce_of(s["addr"]))
            tx = txmod.new_finality_vote(s["pub"], ckpt, bh, 0, n)
            tx.sign(s["priv"])
            if self.chain.submit(tx)[0]:
                self._fin_nonces[s["addr"]] = n + 1


def main():
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else random.randrange(1 << 30)
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    print("=" * 64)
    print(f"CAIRN FUZZ HARNESS — seed {seed}, {rounds} rounds")
    print("=" * 64)
    f = Fuzzer(seed)
    try:
        f.run(rounds)
    except AssertionError as e:
        print(f"\n✗ INVARIANT VIOLATED (seed {seed}): {e}")
        sys.exit(1)
    except Exception as e:
        import traceback
        print(f"\n✗ CRASH on hostile input (seed {seed}): {e!r}")
        traceback.print_exc()
        sys.exit(2)
    s = f.stats
    print(f"\n✓ survived {s['blocks']} blocks, {s['submitted']} random/hostile txs submitted,")
    print(f"  {s['checks']} invariant checkpoints — supply conserved, no crashes, audit clean,")
    print(f"  and an independent node reproduced the identical state root.")
    print(f"  height={f.chain.height}, finalized={f.chain.finalized_height}, "
          f"issued={f.chain.state.issued // PEBBLES_PER_CRN} CRN, "
          f"burned={f.chain.state.burned // PEBBLES_PER_CRN} CRN")


if __name__ == "__main__":
    main()
