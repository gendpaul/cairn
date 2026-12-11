"""
proto.blockstore — batched, block-level persistence over the incremental SMT (M1).

ISOLATED PROTOTYPE. Architecture-neutral.

  - authoritative state = SQLite `leaves(key,value)`; `meta(height,root)`.
  - apply_block(height, writes): ALL leaf writes + height + root commit in ONE
    SQLite transaction (batched disk commit, one fsync/block).
  - the SMT (in RAM) is updated incrementally and its root stored each block.
  - recover(): rebuild the SMT from persisted leaves, recompute the root, and CHECK
    it equals the stored root -> detects corruption + proves deterministic replay.
  - interrupted writes: a transaction either fully commits or fully rolls back
    (SQLite atomicity + WAL), so a crash mid-block leaves the last COMPLETE block.
"""
from __future__ import annotations
import sqlite3
from .smt import SparseMerkleTree


class BlockStore:
    def __init__(self, path: str):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS leaves(key BLOB PRIMARY KEY, value BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)")
        self.db.commit()
        self.smt = SparseMerkleTree()
        self._load_smt()

    def _load_smt(self):
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            self.smt.update(key, value)

    def height(self) -> int:
        r = self.db.execute("SELECT v FROM meta WHERE k='height'").fetchone()
        return int.from_bytes(r[0], "big") if r else 0

    def stored_root(self) -> bytes:
        r = self.db.execute("SELECT v FROM meta WHERE k='root'").fetchone()
        return r[0] if r else self.smt.root()

    def apply_block(self, height: int, writes: dict[bytes, bytes]):
        if height != self.height() + 1:
            raise ValueError(f"non-contiguous block {height} (have {self.height()})")
        # update SMT first (in RAM) to compute the new root
        for k, v in writes.items():
            self.smt.update(k, v)
        new_root = self.smt.root()
        cur = self.db.cursor()
        try:
            cur.execute("BEGIN")
            for k, v in writes.items():
                cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            cur.execute("INSERT INTO meta(k,v) VALUES('height',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (height.to_bytes(8, "big"),))
            cur.execute("INSERT INTO meta(k,v) VALUES('root',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (new_root,))
            self.db.commit()
            return new_root
        except Exception:
            self.db.rollback()
            raise

    def recover_and_verify(self) -> bool:
        """Rebuild SMT from persisted leaves; return True iff recomputed root == stored root."""
        fresh = SparseMerkleTree()
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            fresh.update(key, value)
        return fresh.root() == self.stored_root()

    def close(self):
        self.db.close()
