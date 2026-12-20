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
keyed by height (one row per finalized height). A pruned node drops old rows (prune_below); an
archive node keeps them all (docs/NODE.md, "Disk space").

Storage format (compact v1). Rows used to be JSON with every key and signature in hex: about 7.6 KB
per vote, 0.5 MB per block at 100 validators. Each row's `blk` and `cert` are now a binary encoding
of the same JSON value (`encode` / `decode` below):
  - lowercase hex strings are stored as raw bytes (half the size);
  - public keys and addresses (fields "pk", "v", "proposer", "frm") are stored once, in the table
    `ivals`, and referred to by number: a validator's 1,312-byte key is written once, not per vote;
  - a long hex value repeated inside one row (the block id in every vote) is written once per row.
Decoding gives back the identical JSON value, so json.dumps of it is byte-for-byte what was stored
and served before: the `blocks` sync reply and the vote format do not change. Public keys cannot be
rebuilt from the chain state instead: the state records a consensus key only as its address (a hash
of the key), and keeps the key history only for the evidence window.

Rows written by older versions (JSON) are converted when the store is opened (`migrate`); until
then, and if a conversion is interrupted, reads accept both forms.
"""
from __future__ import annotations
import json, sqlite3, struct

MAGIC = b"\xc1\x01"                     # compact v1; a JSON row starts with "{" or "["
INTERN_FIELDS = frozenset(("pk", "v", "proposer", "frm"))
INTERN_MIN = 16                         # shorter values are cheaper inline
BACKREF_MIN = 16                        # hex values of at least this many bytes may be back-referenced
# dict keys by number. APPEND ONLY: the position is the stored code.
STATIC_KEYS = ("h", "r", "s", "b", "v", "pk", "sig", "t", "height", "parent", "proposer", "reward",
               "txs", "new_root", "commit", "evidence", "frm", "to", "amount", "nonce", "fee", "suite",
               "kind", "exp", "a", "bid", "blk", "cert", "again", "time")
_KEYNUM = {k: i for i, k in enumerate(STATIC_KEYS)}
_NK = len(STATIC_KEYS)

T_NONE, T_FALSE, T_TRUE, T_INT, T_STR, T_HEX, T_LIST, T_DICT, T_FLOAT, T_REF, T_BACK = range(11)


def _varint(out: bytearray, n: int):
    while True:
        b = n & 0x7F; n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b); return


def _rvarint(buf, i):
    n = 0; shift = 0
    while True:
        b = buf[i]; i += 1
        n |= (b & 0x7F) << shift
        if b < 0x80: return n, i
        shift += 7


def _hexbytes(s: str):
    """The bytes of `s` if it is non-empty lowercase hex of even length, else None."""
    if not s or len(s) & 1: return None
    try:
        b = bytes.fromhex(s)
    except ValueError:
        return None
    return b if b.hex() == s else None              # fromhex also takes upper case and spaces


class _Enc:
    def __init__(self, intern):
        self.out = bytearray(); self.intern = intern; self.back = {}

    def str_(self, s: str, backref=True):
        out = self.out; b = _hexbytes(s)
        if b is not None:
            if backref and len(b) >= BACKREF_MIN:
                i = self.back.get(s)
                if i is not None:
                    out.append(T_BACK); _varint(out, i); return
                self.back[s] = len(self.back)
            out.append(T_HEX); _varint(out, len(b)); out += b
        else:
            e = s.encode(); out.append(T_STR); _varint(out, len(e)); out += e

    def val(self, x, field=None):
        out = self.out
        if x is None: out.append(T_NONE)
        elif x is True: out.append(T_TRUE)
        elif x is False: out.append(T_FALSE)
        elif type(x) is int:
            out.append(T_INT); _varint(out, (x << 1) if x >= 0 else ((-x << 1) - 1))
        elif type(x) is str:
            if self.intern is not None and field in INTERN_FIELDS and len(x) >= INTERN_MIN:
                one = _Enc(None); one.str_(x, backref=False)
                out.append(T_REF); _varint(out, self.intern(bytes(one.out)))
            else:
                self.str_(x)
        elif type(x) is list:
            out.append(T_LIST); _varint(out, len(x))
            for y in x: self.val(y)
        elif type(x) is dict:
            out.append(T_DICT); _varint(out, len(x))
            for k, y in x.items():
                if type(k) is not str: raise TypeError("dict keys must be strings")
                n = _KEYNUM.get(k)
                if n is not None:
                    _varint(out, n)
                else:
                    e = k.encode(); _varint(out, _NK + len(e)); out += e
                self.val(y, k)
        elif type(x) is float:
            out.append(T_FLOAT); out += struct.pack("<d", x)
        else:
            raise TypeError(f"cannot encode {type(x).__name__}")


def encode(obj, intern=None) -> bytes:
    """The compact form of a JSON value. `intern(encoded value) -> id` stores a key or address once
    (see CertStore); without it every value is written inline."""
    e = _Enc(intern); e.out += MAGIC; e.val(obj)
    return bytes(e.out)


class _Dec:
    def __init__(self, buf, lookup):
        self.buf = buf; self.lookup = lookup; self.back = []

    def val(self, i):
        buf = self.buf; t = buf[i]; i += 1
        if t == T_HEX:
            n, i = _rvarint(buf, i); s = buf[i:i + n].hex()
            if n >= BACKREF_MIN: self.back.append(s)
            return s, i + n
        if t == T_DICT:
            n, i = _rvarint(buf, i); d = {}
            for _ in range(n):
                k, i = _rvarint(buf, i)
                if k < _NK:
                    k = STATIC_KEYS[k]
                else:
                    ln = k - _NK; k = buf[i:i + ln].decode(); i += ln
                d[k], i = self.val(i)
            return d, i
        if t == T_INT:
            z, i = _rvarint(buf, i)
            return (z >> 1) if not z & 1 else -((z + 1) >> 1), i
        if t == T_REF:
            n, i = _rvarint(buf, i)
            return _Dec(self.lookup(n), None).val(0)[0], i
        if t == T_BACK:
            n, i = _rvarint(buf, i)
            return self.back[n], i
        if t == T_STR:
            n, i = _rvarint(buf, i)
            return buf[i:i + n].decode(), i + n
        if t == T_LIST:
            n, i = _rvarint(buf, i); out = []
            for _ in range(n):
                y, i = self.val(i); out.append(y)
            return out, i
        if t == T_NONE: return None, i
        if t == T_TRUE: return True, i
        if t == T_FALSE: return False, i
        if t == T_FLOAT: return struct.unpack_from("<d", buf, i)[0], i + 8
        raise ValueError(f"bad tag {t}")


def is_compact(blob) -> bool:
    return bytes(blob[:2]) == MAGIC


def decode(blob, lookup=None):
    """A stored `blk`/`cert` value: compact (MAGIC) or the old JSON form. `lookup(id)` returns an
    interned value's encoding (Interned)."""
    blob = bytes(blob)
    if blob[:2] != MAGIC:
        return json.loads(blob)
    v, i = _Dec(blob, lookup).val(2)
    if i != len(blob): raise ValueError("trailing bytes")
    return v


class Interned:
    """Read side of the `ivals` table for one SQLite connection. Ids are never reused or changed
    once committed, so the cache stays valid."""
    def __init__(self, db):
        self.db = db; self.cache = {}

    def __call__(self, i):
        e = self.cache.get(i)
        if e is None:
            r = self.db.execute("SELECT enc FROM ivals WHERE id=?", (i,)).fetchone()
            if r is None: raise ValueError(f"unknown interned value {i}")
            e = self.cache[i] = bytes(r[0])
        return e


def load(db, blob, lookup=None):
    """Decode a column read straight from the `certs` table through connection `db` (for tools)."""
    return decode(blob, lookup or Interned(db))


def wire_json(blob, lookup) -> bytes:
    """A stored column as the JSON bytes peers receive: the stored JSON itself for an old row, else
    json.dumps of the decoded value (byte-for-byte what the old format stored)."""
    blob = bytes(blob)
    if blob[:2] != MAGIC: return blob
    return json.dumps(decode(blob, lookup)).encode()


def minimal_quorum(height, bid, votes, stakes):
    """The fewest of a certificate's votes that still hold > 2/3 of `stakes`: among its precommits
    for `bid` at `height`, the round holding the most stake, that round's validators by stake (largest
    first, then address) up to the first sum over 2/3, in address order. The votes themselves are
    unchanged. Use it only on votes whose signatures were checked (a verified certificate, or the
    node's own commit). None if they hold no quorum under `stakes`."""
    total = sum(stakes.values())
    if total <= 0 or not isinstance(votes, list): return None
    rounds = {}
    for m in votes:
        if not isinstance(m, dict): continue
        v, r = m.get("v"), m.get("r")
        if (v in stakes and type(r) is int and m.get("h") == height and m.get("s") == "precommit"
                and m.get("b") == bid):
            rounds.setdefault(r, {}).setdefault(v, m)
    if not rounds: return None
    best = rounds[max(rounds, key=lambda r: sum(stakes[v] for v in rounds[r]))]
    keep = []; acc = 0
    for v in sorted(best, key=lambda v: (-stakes[v], v)):
        keep.append(v); acc += stakes[v]
        if acc * 3 > total * 2:
            return [best[v] for v in sorted(keep)]
    return None


class CertStore:
    def __init__(self, path: str, migrate: bool = True):
        self.path = path
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS certs("
                        "height INTEGER PRIMARY KEY, bid TEXT NOT NULL, "
                        "blk BLOB NOT NULL, cert BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS ivals(id INTEGER PRIMARY KEY, enc BLOB NOT NULL UNIQUE)")
        self.db.execute("CREATE TABLE IF NOT EXISTS cmeta(k TEXT PRIMARY KEY, v INTEGER NOT NULL)")
        self.db.commit()
        self._ids = {bytes(e): i for i, e in self.db.execute("SELECT id, enc FROM ivals")}
        self._lookup = Interned(self.db)
        self.migrated = self.migrate() if migrate else 0

    # ---- writing (interned values are cached only once their transaction commits) ----
    def _intern_fn(self, pending):
        def intern(enc):
            i = self._ids.get(enc)
            if i is None:
                i = pending.get(enc)
                if i is None:
                    i = pending[enc] = self.db.execute("INSERT INTO ivals(enc) VALUES(?)", (enc,)).lastrowid
            return i
        return intern

    def _txn(self, sql, make_rows, extra=None):
        pending = {}
        try:
            self.db.executemany(sql, make_rows(self._intern_fn(pending)))
            if extra: self.db.execute(*extra)
            self.db.commit()
        except BaseException:
            try: self.db.rollback()
            except Exception: pass
            raise
        self._ids.update(pending)

    _UPSERT = ("INSERT INTO certs(height,bid,blk,cert) VALUES(?,?,?,?) "
               "ON CONFLICT(height) DO UPDATE SET bid=excluded.bid, blk=excluded.blk, cert=excluded.cert")

    def put(self, height: int, bid: str, blk_dict: dict, cert_votes: list) -> None:
        """Persist (block, finality certificate) for a finalized height. Idempotent per height."""
        self.put_many([(height, bid, blk_dict, cert_votes)])

    def put_many(self, rows) -> None:
        """put() for several (height, bid, blk_dict, cert_votes) rows, in ONE commit."""
        rows = list(rows)
        self._txn(self._UPSERT, lambda intern: [(int(h), bid, encode(b, intern), encode(c, intern))
                                                for h, bid, b, c in rows])

    # ---- reading ----
    def _row(self, bid, blk, cert, height=None):
        d = {"bid": bid, "blk": decode(blk, self._lookup), "cert": decode(cert, self._lookup)}
        if height is not None: d = {"height": height, **d}
        return d

    def get(self, height: int):
        r = self.db.execute("SELECT bid, blk, cert FROM certs WHERE height=?", (int(height),)).fetchone()
        return None if r is None else self._row(*r)

    def bid(self, height: int):
        """The stored block id at `height`, or None (no decoding)."""
        r = self.db.execute("SELECT bid FROM certs WHERE height=?", (int(height),)).fetchone()
        return r[0] if r else None

    def get_range(self, a: int, b: int, max_bytes: int | None = None) -> list:
        """Return [{height,bid,blk,cert}, ...] for heights a..b inclusive, ascending & contiguous.
        Stops at the first missing height so a caller never receives a gap. With max_bytes, stops
        before the stored rows would exceed that size (always returns at least one row)."""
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
            out.append(self._row(*r, height=h))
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

    def _thin_next(self) -> int:
        r = self.db.execute("SELECT v FROM cmeta WHERE k='thin_next'").fetchone()
        return r[0] if r else 0

    def thin(self, upto: int, stakes_at, limit: int) -> int:
        """Reduce the node's own stored certificates at heights <= `upto` to a minimal quorum
        (`minimal_quorum`), at most `limit` rows per call, resuming where the last call stopped. A
        certificate needs only > 2/3 of the stake; the votes past that are kept while the height is
        recent (commit records credit every signer, and fall back to this store after a restart) and
        dropped after. Rows from older versions are never thinned (see migrate): their votes may not
        all have been checked. `stakes_at(h)`: the stake map at h. Returns rows rewritten."""
        nxt = self._thin_next()
        rows = self.db.execute("SELECT height, bid, cert FROM certs WHERE height >= ? AND height <= ? "
                               "ORDER BY height LIMIT ?", (nxt, int(upto), int(limit))).fetchall()
        if not rows: return 0
        upd = []
        for h, bid, c in rows:
            votes = decode(c, self._lookup)
            q = minimal_quorum(h, bid, votes, stakes_at(h))
            if q is not None and len(q) < len(votes): upd.append((h, q))
        self._txn("UPDATE certs SET cert=? WHERE height=?",
                  lambda intern: [(encode(q, intern), h) for h, q in upd],
                  ("INSERT OR REPLACE INTO cmeta(k,v) VALUES('thin_next',?)", (rows[-1][0] + 1,)))
        return len(upd)

    def thin_done(self, a: int, b: int):
        """Rows a..b were stored already thinned (verified certificates from sync): if the thinning
        cursor has reached a, move it past b, so it does not walk them again."""
        if self._thin_next() >= int(a):
            self.db.execute("INSERT OR REPLACE INTO cmeta(k,v) VALUES('thin_next',?)", (int(b) + 1,))
            self.db.commit()

    def prune_below(self, min_h: int, keep=(), limit: int | None = None) -> int:
        """Drop stored blocks and certificates below `min_h`, except the heights in `keep` (trusted
        checkpoints: the start-up check compares them with the stored chain). At most `limit` rows per
        call, oldest first, so a large backlog goes in small steps. Returns rows removed.
        Safe: the authoritative ledger is unaffected; a peer needing older history syncs from an
        archive node (config.json "archive": true). Freed pages are reused for new rows."""
        keep = sorted({int(h) for h in keep if int(h) < int(min_h)})
        q = "SELECT height FROM certs WHERE height < ?"
        args = [int(min_h)]
        if keep:
            q += f" AND height NOT IN ({','.join('?' * len(keep))})"; args += keep
        q += " ORDER BY height"
        if limit is not None:
            q += " LIMIT ?"; args.append(int(limit))
        cur = self.db.execute(f"DELETE FROM certs WHERE height IN ({q})", args)
        self.db.commit()
        return cur.rowcount

    # ---- rows written by older versions (JSON) ----
    def migrate(self, batch: int = 256) -> int:
        """Convert old JSON rows to the compact form, oldest first, `batch` rows per commit. If it is
        interrupted it resumes at the next open; reads accept both forms meanwhile. Returns rows
        converted. The file does not shrink: SQLite reuses the freed pages for new rows."""
        if self.db.execute("SELECT v FROM cmeta WHERE k='format'").fetchone():
            return 0
        if self.count():                      # never thin rows an older version wrote
            self.db.execute("INSERT OR IGNORE INTO cmeta(k,v) VALUES('thin_next',?)", (self.max_height() + 1,))
        done = 0
        r = self.db.execute("SELECT v FROM cmeta WHERE k='mig_next'").fetchone()
        nxt = r[0] if r else 0
        while True:
            rows = self.db.execute("SELECT height, blk, cert FROM certs WHERE height >= ? "
                                   "ORDER BY height LIMIT ?", (nxt, batch)).fetchall()
            if not rows: break
            nxt = rows[-1][0] + 1
            old = [(h, decode(b, self._lookup), decode(c, self._lookup)) for h, b, c in rows
                   if not (is_compact(b) and is_compact(c))]
            self._txn("UPDATE certs SET blk=?, cert=? WHERE height=?",
                      lambda intern: [(encode(b, intern), encode(c, intern), h) for h, b, c in old],
                      ("INSERT OR REPLACE INTO cmeta(k,v) VALUES('mig_next',?)", (nxt,)))
            done += len(old)
        self.db.execute("INSERT OR REPLACE INTO cmeta(k,v) VALUES('format',1)")
        self.db.execute("DELETE FROM cmeta WHERE k='mig_next'")
        self.db.commit()
        return done

    def close(self):
        self.db.close()
