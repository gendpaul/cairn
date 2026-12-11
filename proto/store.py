"""
proto.store — persistent state storage + crash recovery + deterministic replay.

ISOLATED PROTOTYPE (Phase III). Architecture-neutral.
Backend: SQLite (stdlib, WAL mode) — a real embedded DB; swap for RocksDB/LMDB later.

Guarantees demonstrated:
  - DURABILITY: each applied record commits (kv writes + log append + meta) in ONE
    SQLite transaction -> atomic; a crash mid-apply leaves NO partial state.
  - CRASH RECOVERY: reopen -> state is exactly the last committed height.
  - DETERMINISTIC RECONSTRUCTION: replay the append-only log from genesis on a fresh
    store reproduces byte-identical state + identical Merkle root.
"""
from __future__ import annotations
import sqlite3
from typing import Optional
from . import state as st


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")   # durability over speed for the prototype
        self.db.execute("CREATE TABLE IF NOT EXISTS kv(key BLOB PRIMARY KEY, value BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS log(height INTEGER PRIMARY KEY, record BLOB NOT NULL, root BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)")
        self.db.commit()

    # ---- state access ----
    def get(self, key: bytes) -> Optional[bytes]:
        r = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return r[0] if r else None

    def snapshot(self) -> dict[bytes, bytes]:
        return {k: v for k, v in self.db.execute("SELECT key, value FROM kv")}

    def height(self) -> int:
        r = self.db.execute("SELECT v FROM meta WHERE k='height'").fetchone()
        return int.from_bytes(r[0], "big") if r else 0

    def root(self) -> bytes:
        r = self.db.execute("SELECT v FROM meta WHERE k='root'").fetchone()
        return r[0] if r else st.merkle_root({})

    # ---- atomic apply ----
    def apply(self, height: int, record: bytes, writes: dict[bytes, bytes],
              deletes: list[bytes] | None = None):
        """Apply a record's state writes at `height`, atomically, and commit the new root."""
        if height != self.height() + 1:
            raise ValueError(f"non-contiguous height {height} (have {self.height()})")
        cur = self.db.cursor()
        try:
            cur.execute("BEGIN")
            for k, v in writes.items():
                cur.execute("INSERT INTO kv(key,value) VALUES(?,?) "
                            "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            for k in (deletes or []):
                cur.execute("DELETE FROM kv WHERE key=?", (k,))
            new_state = {k: v for k, v in cur.execute("SELECT key,value FROM kv")}
            new_root = st.merkle_root(new_state)
            cur.execute("INSERT INTO log(height,record,root) VALUES(?,?,?)", (height, record, new_root))
            cur.execute("INSERT INTO meta(k,v) VALUES('height',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (height.to_bytes(8, "big"),))
            cur.execute("INSERT INTO meta(k,v) VALUES('root',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (new_root,))
            self.db.commit()
            return new_root
        except Exception:
            self.db.rollback()
            raise

    def log_entries(self):
        return list(self.db.execute("SELECT height, record, root FROM log ORDER BY height"))

    def close(self):
        self.db.close()
