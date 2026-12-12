"""
proto.node — integrated node: persistent State(JMT) + consensus, atomic block commits.

ISOLATED PROTOTYPE. Binds M1b (JMT) + M3 (txmodel) + M4 (consensus_min) with
crash-safe persistence (one SQLite transaction per block) and recovery/snapshots.
Also runnable as a standalone process for a file-gossip multi-node network (__main__).
"""
from __future__ import annotations
import sqlite3
from . import codec
from .crypto_core import SuiteRegistry
from .txmodel import State
from .consensus_min import Block, execute_block, proposer_for, FinalityTracker
from . import monetary


class Node:
    def __init__(self, path: str, validators: dict[str, int], reg: SuiteRegistry | None = None,
                 policy: monetary.Policy | None = None):
        self.path = path
        self.reg = reg or SuiteRegistry()
        self.validators = dict(validators)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS leaves(key BLOB PRIMARY KEY, value BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)")
        self.db.commit()
        self.state = State()
        self._load()
        self.finality = FinalityTracker(self.validators)
        self._explicit_policy = policy
        self.policy = policy or self._policy_from_meta()

    def _policy_from_meta(self):
        """Reconstruct the consensus monetary policy from stored genesis supply (restart-safe)."""
        g = self._meta("genesis_supply", None)
        if g is None:
            return None               # pre-genesis; set at genesis()
        return monetary.ScheduleGPolicy(g)

    def _load(self):
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            self.state.t.update(key, value)
        self.state.drain_dirty()

    def _meta(self, k, default=None):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return codec.decode(r[0]) if r else default

    def _set_meta(self, k, v):
        self.db.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (k, codec.encode(v))); self.db.commit()

    # ---- validator-set transitions (V-023) ----
    def validator_set_at(self, height) -> dict:
        """Historical validator-set verification: the stake map active AT `height`."""
        trans = self._meta("vset_transitions", None)
        if not trans:
            return dict(self.validators)
        active = dict(self.validators)
        for h, s in sorted(trans, key=lambda x: x[0]):
            if h <= height: active = dict(s)
            else: break
        return active

    def adopt_set_for(self, height: int):
        """Adopt the validator set active AT `height` as the node's live set (V-031). Used during
        catch-up so execute_block's proposer-membership check uses the historically-correct set as
        sync crosses a transition. Does not affect the state root (the set lives in meta, not the
        trie), so this is safe to call before applying each synced block."""
        active = self.validator_set_at(height)
        if active != self.validators:
            self.validators = dict(active)
            self.finality = FinalityTracker(self.validators)

    def set_validator_set(self, effective_height: int, stakes: dict):
        """Schedule a validator-set transition effective from `effective_height` (deterministic)."""
        trans = [t for t in (self._meta("vset_transitions", []) or []) if t[0] != effective_height]
        trans.append([effective_height, dict(stakes)])
        trans.sort(key=lambda x: x[0])
        self._set_meta("vset_transitions", trans)
        if effective_height <= self.height() + 1:          # already/next active -> adopt now
            self.validators = dict(stakes)
            self.finality = FinalityTracker(self.validators)

    def height(self): return self._meta("height", 0)
    def stored_root(self):
        r = self.db.execute("SELECT v FROM meta WHERE k='root'").fetchone()
        return r[0] if r else self.state.root()
    def finalized_height(self): return self._meta("final_h", 0)

    # ---- genesis ----
    def genesis(self, allocations: list[tuple]):
        if self.height() != 0: return
        total = sum(bal + stake for _, bal, stake in allocations)
        monetary.validate_genesis_supply(total)          # V-010: genesis <= cap
        for addr, bal, stake in allocations:
            self.state.credit_genesis(addr, bal, stake)
        if self.state.supply() != total:
            raise ValueError("genesis supply accounting mismatch")
        # persist genesis supply so every node (and restarts) derive the same policy
        self.db.execute("INSERT INTO meta(k,v) VALUES('genesis_supply',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (codec.encode(total),))
        self.db.commit()
        if self.policy is None:
            self.policy = self._explicit_policy or monetary.ScheduleGPolicy(total)
        self._commit_block(0, self.state.root())

    def build_block(self, txs=None) -> Block:
        """Construct the next block with the CONSENSUS-correct reward (never a chosen value)."""
        h = self.height() + 1
        return Block(h, self.stored_root(), proposer_for(h, list(self.validators)),
                     reward=self.policy.permitted_reward(h), txs=txs or [])

    def genesis_supply(self) -> int:
        return self._meta("genesis_supply", 0)

    # ---- apply a block (deterministic execution + atomic persist) ----
    def apply_block(self, blk: Block) -> bytes:
        if blk.height != self.height() + 1:
            raise ValueError(f"non-contiguous block {blk.height} have {self.height()}")
        if blk.parent_root != self.stored_root():
            raise ValueError("parent root mismatch")
        # execute on a checkpoint; if it raises, nothing persists
        execute_block(self.reg, self.state, blk, set(self.validators), self.policy)
        # V-010: independent supply invariant (<= cap, <= scheduled ceiling)
        monetary.check_supply_invariant(self.state.supply(), blk.height, self.policy,
                                        self.genesis_supply())
        new_root = self.state.root()
        if blk.new_root and blk.new_root != new_root:
            self.state.drain_dirty()                     # discard
            raise ValueError("state root mismatch (nondeterminism or invalid block)")
        blk.new_root = new_root
        self._commit_block(blk.height, new_root)
        return new_root

    def _commit_block(self, height, root):
        dirty = self.state.drain_dirty()
        cur = self.db.cursor()
        try:
            cur.execute("BEGIN")
            for k, v in dirty.items():
                cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (codec.encode(height),))
            cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
            self.db.commit()
        except Exception:
            self.db.rollback(); raise

    def slash(self, validator: str, amount: int) -> int:
        """Apply a deterministic, bounded equivocation slash (V-024); persists the state burn."""
        burnt = self.state.slash(validator, amount)
        root = self.state.root()                           # realize dirty nodes before draining
        cur = self.db.cursor()
        for k, v in self.state.drain_dirty().items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        self.db.commit()
        return burnt

    def record_final(self, height, root):
        self.db.execute("INSERT INTO meta(k,v) VALUES('final_h',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (codec.encode(height),))
        self.db.execute("INSERT INTO meta(k,v) VALUES('final_root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        self.db.commit()

    # ---- recovery / snapshot ----
    def recover_and_verify(self) -> bool:
        fresh = State()
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            fresh.t.update(key, value)
        if fresh.root() != self.stored_root():
            return False
        # V-010: recovered supply must still satisfy cap + scheduled ceiling
        if self.policy is not None:
            monetary.check_supply_invariant(fresh.supply(), self.height(), self.policy,
                                            self.genesis_supply())
        return True

    def snapshot(self) -> dict:
        return {bytes(k): bytes(v) for k, v in self.db.execute("SELECT key,value FROM leaves")}

    @staticmethod
    def verify_snapshot_against_checkpoint(snap: dict, trusted_root: bytes, trusted_height: int,
                                           policy=None, genesis_supply=0) -> bool:
        """V-015/V-017: a snapshot is trustworthy ONLY if the state it contains independently
        HASHES to a trusted root established out-of-band (weak-subjectivity checkpoint) — NOT a
        root the same peer supplied. Also re-checks the supply invariant at the trusted height."""
        fresh = State()
        for k, v in snap.items():
            fresh.t.update(k, v)
        if fresh.root() != trusted_root:
            return False                          # contents do not match the INDEPENDENT commitment
        if policy is not None:
            monetary.check_supply_invariant(fresh.supply(), trusted_height, policy, genesis_supply)
        return True

    @staticmethod
    def from_snapshot(path, validators, snap: dict, height, root, reg=None):
        n = Node(path, validators, reg)
        cur = n.db.cursor(); cur.execute("BEGIN")
        for k, v in snap.items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (codec.encode(height),))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        n.db.commit()
        n.state = State()
        n._load()
        n.policy = n.policy or n._policy_from_meta()
        # V-010: a snapshot's supply must satisfy cap + scheduled ceiling, AND the loaded
        # state must actually hash to the claimed root (checked by caller via recover_and_verify).
        if n.policy is not None:
            monetary.check_supply_invariant(n.state.supply(), height, n.policy, n.genesis_supply())
        return n

    def close(self): self.db.close()
