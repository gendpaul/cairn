"""
proto.certstore — durable per-height finality-certificate store (Phase IX §1, V-015/V-031).

To serve QC-verified incremental sync to a lagging or restarted validator, a node must RETAIN,
for every finalized height, the finalized block AND its finality certificate (the set of signed
PRECOMMIT votes that formed the >2/3 quorum). The live consensus engine discards votes once a
height commits; this store captures (block, cert) at commit time so the history can be re-served
and INDEPENDENTLY re-verified by a syncing peer (never trusted on the serving peer's say-so).

Crash model: this is an AUXILIARY store, not the authoritative ledger (that is node.py's SQLite
`leaves`/`meta`, committed with synchronous=FULL). A certificate lost to a crash is simply
re-fetched from another peer, so this store uses WAL + synchronous=NORMAL for throughput. It is
keyed by height (one row per finalized height) and is safe to prune below a weak-subjectivity
checkpoint without affecting ledger integrity.
"""
from __future__ import annotations
import sqlite3, json


class CertStore:
    def __init__(self, path: str):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS certs("
                        "height INTEGER PRIMARY KEY, bid TEXT NOT NULL, "
                        "blk BLOB NOT NULL, cert BLOB NOT NULL)")
        self.db.commit()

    def put(self, height: int, bid: str, blk_dict: dict, cert_votes: list) -> None:
        """Persist (block, finality certificate) for a finalized height. Idempotent per height."""
        self.db.execute(
            "INSERT INTO certs(height,bid,blk,cert) VALUES(?,?,?,?) "
            "ON CONFLICT(height) DO UPDATE SET bid=excluded.bid, blk=excluded.blk, cert=excluded.cert",
            (int(height), bid, json.dumps(blk_dict).encode(), json.dumps(cert_votes).encode()))
        self.db.commit()

    def put_many(self, rows) -> None:
        """put() for several (height, bid, blk_dict, cert_votes) rows, in ONE commit."""
        self.db.executemany(
            "INSERT INTO certs(height,bid,blk,cert) VALUES(?,?,?,?) "
            "ON CONFLICT(height) DO UPDATE SET bid=excluded.bid, blk=excluded.blk, cert=excluded.cert",
            [(int(h), bid, json.dumps(b).encode(), json.dumps(c).encode()) for h, bid, b, c in rows])
        self.db.commit()

    def get(self, height: int):
        r = self.db.execute("SELECT bid, blk, cert FROM certs WHERE height=?", (int(height),)).fetchone()
        if r is None:
            return None
        return {"bid": r[0], "blk": json.loads(r[1]), "cert": json.loads(r[2])}

    def get_range(self, a: int, b: int, max_bytes: int | None = None) -> list:
        """Return [{height,bid,blk,cert}, ...] for heights a..b inclusive, ascending & contiguous.
        Stops at the first missing height so a caller never receives a gap. With max_bytes, stops
        before the encoded rows would exceed that size (always returns at least one row)."""
        out = []; size = 0
        h = int(a)
        while h <= int(b):
            r = self.db.execute("SELECT bid, blk, cert FROM certs WHERE height=?", (h,)).fetchone()
            if r is None:
                break
            row_bytes = len(r[1]) + len(r[2]) + len(r[0]) + 48
            if max_bytes is not None and out and size + row_bytes > max_bytes:
                break
            size += row_bytes
            out.append({"height": h, "bid": r[0], "blk": json.loads(r[1]), "cert": json.loads(r[2])})
            h += 1
        return out

    def span(self):
        """(min_height, max_height) available, or (0, 0) if empty."""
        r = self.db.execute("SELECT MIN(height), MAX(height) FROM certs").fetchone()
        if r is None or r[0] is None:
            return (0, 0)
        return (int(r[0]), int(r[1]))

    def max_height(self) -> int:
        return self.span()[1]

    def count(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) FROM certs").fetchone()[0])

    def prune_below(self, min_h: int) -> int:
        """Drop certificates below a weak-subjectivity checkpoint. Returns rows removed.
        Safe: the authoritative ledger is unaffected; a peer needing older history syncs from
        another peer or a checkpoint snapshot (node.from_snapshot)."""
        cur = self.db.execute("DELETE FROM certs WHERE height < ?", (int(min_h),))
        self.db.commit()
        return cur.rowcount

    def close(self):
        self.db.close()
