"""
proto.diskguard — node-level storage protection (V-044, Phase IX completion §1).

The first 72 h soak was killed by disk exhaustion: the host disk filled, SQLite and the vote log
started failing, those failures were swallowed, and the guest file system went read-only. This
module gives a node:

  * free-space monitoring of EVERY storage location it depends on, checked independently
    (e.g. the node's data directory AND the host volume that backs it);
  * configurable WARN and CRITICAL thresholds, with a separate RESUME threshold (hysteresis) so a
    node does not restart into the condition that stopped it;
  * storage-growth monitoring: the node's own on-disk footprint, its growth rate, and the
    estimated time until the critical threshold is reached;
  * classification of storage write failures (disk full, quota, read-only, I/O error) so callers
    can STOP instead of continuing with in-memory state that no longer matches what is durable;
  * a durable halt marker and a restart preflight that refuses to restart a halted node until
    space is back above the resume threshold and the ledger re-verifies.

Safety argument (why halting is the correct response):
  Node.apply_block executes on the in-memory trie and then persists in ONE SQLite transaction.
  If that transaction fails, SQLite rolls it back, but the in-memory trie already holds the
  block's effects. Continuing would make the node propose/verify against state that is not
  durable. The only safe continuation is to stop and reload from the durable database on
  restart. Stopping is always consensus-safe (a halted validator cannot equivocate); it costs
  only liveness, and only if more than 1/3 of stake halts at once.

  The double-sign guard persists (fsync) a vote record BEFORE the vote is signed. If that write
  fails the vote is never signed, so a full disk cannot cause equivocation after a restart.
"""
from __future__ import annotations
import errno, json, os, shutil, sqlite3, time

GB = 1_000_000_000

STORAGE_ERRNOS = {errno.ENOSPC, errno.EDQUOT, errno.EROFS, errno.EIO}
_SQLITE_STORAGE_MSGS = ("disk is full", "disk i/o error", "readonly database", "read-only",
                        "unable to open database", "database or disk is full")


def is_storage_error(e: BaseException) -> bool:
    """True if `e` means the node can no longer persist data (as opposed to invalid input)."""
    if isinstance(e, OSError) and getattr(e, "errno", None) in STORAGE_ERRNOS:
        return True
    if isinstance(e, (sqlite3.OperationalError, sqlite3.DatabaseError)):
        msg = str(e).lower()
        return any(s in msg for s in _SQLITE_STORAGE_MSGS)
    return False


class StorageHalted(RuntimeError):
    """Raised by the restart preflight when a halted node may not restart yet."""


class DiskGuard:
    """Free-space and growth monitor for one node.

    paths      — {name: path} of every storage location to watch, checked INDEPENDENTLY
                 (the minimum free space across them decides the level).
    footprint  — list of files whose total size is the node's own on-disk footprint.
    warn_free / critical_free / resume_free — bytes. critical < resume <= warn is enforced.
    warn_eta_s — also WARN when growth would reach critical_free within this many seconds."""

    OK, WARN, CRITICAL = "ok", "warn", "critical"

    def __init__(self, paths: dict, footprint: list | None = None, warn_free: int = 10 * GB,
                 critical_free: int = 2 * GB, resume_free: int | None = None,
                 warn_eta_s: float = 3600.0, interval: float = 5.0, window: int = 60,
                 usage_fn=None):
        self.paths = dict(paths)
        self.footprint = list(footprint or [])
        self.warn_free = int(warn_free); self.critical_free = int(critical_free)
        self.resume_free = int(resume_free if resume_free is not None
                               else min(self.warn_free, self.critical_free * 2))
        if not (self.critical_free < self.resume_free <= self.warn_free):
            raise ValueError("thresholds must satisfy critical < resume <= warn")
        self.warn_eta_s = float(warn_eta_s); self.interval = float(interval)
        self.window = int(window)
        self._usage = usage_fn or (lambda p: shutil.disk_usage(p).free)
        self._hist = []                                  # [(t, footprint_bytes)]
        self.last = None

    def footprint_bytes(self) -> int:
        n = 0
        for p in self.footprint:
            for suffix in ("", "-wal", "-shm", "-journal"):
                try: n += os.stat(p + suffix).st_size
                except OSError: pass
        return n

    def free(self) -> dict:
        out = {}
        for name, p in self.paths.items():
            try: out[name] = int(self._usage(p))
            except OSError:
                out[name] = 0                            # an unreachable volume counts as full
        return out

    def growth_bps(self) -> float:
        """Least-squares growth rate of the node's footprint over the sample window (bytes/s)."""
        h = self._hist
        if len(h) < 3: return 0.0
        t0 = h[0][0]; xs = [t - t0 for t, _ in h]; ys = [b for _, b in h]
        n = len(h); mx = sum(xs) / n; my = sum(ys) / n
        den = sum((x - mx) ** 2 for x in xs)
        return 0.0 if den <= 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den

    def sample(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        fp = self.footprint_bytes()
        self._hist.append((now, fp))
        if len(self._hist) > self.window: self._hist = self._hist[-self.window:]
        free = self.free()
        min_free = min(free.values()) if free else 0
        g = self.growth_bps()
        eta = (min_free - self.critical_free) / g if g > 0 and min_free > self.critical_free else None
        if min_free <= self.critical_free:
            level = self.CRITICAL
        elif min_free <= self.warn_free or (eta is not None and eta <= self.warn_eta_s):
            level = self.WARN
        else:
            level = self.OK
        self.last = {"t": now, "level": level, "free": free, "min_free": min_free,
                     "footprint": fp, "growth_bps": round(g, 1),
                     "eta_critical_s": None if eta is None else round(eta, 1)}
        return self.last

    def may_resume(self) -> tuple[bool, dict]:
        s = self.sample()
        return s["min_free"] >= self.resume_free, s


# ---------------------------------------------------------------- halt marker + restart preflight
def marker_path(node_path: str) -> str:
    return node_path + ".halt"


def write_halt_marker(node_path: str, reason: str, detail: dict | None = None) -> bool:
    """Best effort (the disk may be full): a tiny file, fsynced. Returns False if it could not be
    written — the caller must then also report the halt another way (exit status / stderr)."""
    rec = {"reason": reason, "t": time.time(), "detail": detail or {}}
    p = marker_path(node_path)
    try:
        with open(p + ".tmp", "w") as f:
            f.write(json.dumps(rec)); f.flush(); os.fsync(f.fileno())
        os.replace(p + ".tmp", p)
        return True
    except OSError:
        return False


def read_halt_marker(node_path: str):
    try:
        with open(marker_path(node_path)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def preflight_space(node_path: str, guard: DiskGuard | None) -> dict:
    """The disk half of preflight. Run it BEFORE opening the node's databases: on a full volume
    SQLite cannot even set its journal mode, so opening first turns a clean refusal into a raw
    'disk I/O error' crash (found by the live tmpfs disk-full experiment)."""
    marker = read_halt_marker(node_path)
    report = {"marker": marker}
    if guard is not None:
        ok, s = guard.may_resume()
        report["disk"] = s
        if marker is None and s["level"] == DiskGuard.CRITICAL:
            raise StorageHalted(f"free space below critical threshold: {s['free']}")
        if marker is not None and not ok:
            raise StorageHalted(f"halted ({marker['reason']}); free space {s['min_free']} B is below "
                                f"the resume threshold {guard.resume_free} B")
    return report


def open_node_checked(factory, node_path: str, guard: DiskGuard | None):
    """preflight_space, then open; a storage error while opening becomes StorageHalted."""
    preflight_space(node_path, guard)
    try:
        return factory()
    except Exception as e:
        if is_storage_error(e):
            raise StorageHalted(f"cannot open node database: {e!r}") from e
        raise


def preflight(node, guard: DiskGuard | None, certstore_path: str | None = None) -> dict:
    """Run before (re)starting a node. If a storage halt marker exists, the node may restart only
    when (1) free space is back above the RESUME threshold on every watched volume, (2) the
    durable ledger re-verifies (stored leaves hash to the stored root; supply invariant holds),
    and (3) the certificate store passes SQLite's integrity check. On success the marker is
    archived (never silently deleted). Raises StorageHalted otherwise.

    Without a marker it still refuses to start below the CRITICAL threshold."""
    report = preflight_space(node.path, guard)
    marker = report["marker"]
    if marker is None:
        return report
    if not node.recover_and_verify():
        raise StorageHalted("ledger failed re-verification after storage halt; restore from a "
                            "verified snapshot or resync")
    report["ledger_verified_height"] = node.height()
    if certstore_path and os.path.exists(certstore_path):
        db = sqlite3.connect(certstore_path)
        try:
            r = db.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            db.close()
        report["certstore_check"] = r
        if r != "ok":
            raise StorageHalted(f"certificate store integrity check failed: {r}")
    os.replace(marker_path(node.path), marker_path(node.path) + f".resolved.{int(time.time())}")
    report["resumed"] = True
    return report
