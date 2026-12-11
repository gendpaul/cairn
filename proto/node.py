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


class Node:
    def __init__(self, path: str, validators: dict[str, int], reg: SuiteRegistry | None = None):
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

    def _load(self):
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            self.state.t.update(key, value)
        self.state.drain_dirty()

    def _meta(self, k, default=None):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return codec.decode(r[0]) if r else default

    def height(self): return self._meta("height", 0)
    def stored_root(self):
        r = self.db.execute("SELECT v FROM meta WHERE k='root'").fetchone()
        return r[0] if r else self.state.root()
    def finalized_height(self): return self._meta("final_h", 0)

    # ---- genesis ----
    def genesis(self, allocations: list[tuple]):
        if self.height() != 0: return
        for addr, bal, stake in allocations:
            self.state.credit_genesis(addr, bal, stake)
        self._commit_block(0, self.state.root())

    # ---- apply a block (deterministic execution + atomic persist) ----
    def apply_block(self, blk: Block) -> bytes:
        if blk.height != self.height() + 1:
            raise ValueError(f"non-contiguous block {blk.height} have {self.height()}")
        if blk.parent_root != self.stored_root():
            raise ValueError("parent root mismatch")
        # execute on a checkpoint; if it raises, nothing persists
        execute_block(self.reg, self.state, blk, set(self.validators))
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
        return fresh.root() == self.stored_root()

    def snapshot(self) -> dict:
        return {bytes(k): bytes(v) for k, v in self.db.execute("SELECT key,value FROM leaves")}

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
        return n

    def close(self): self.db.close()
