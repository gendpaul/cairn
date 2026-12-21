"""
proto.durable — the validator's vote log, written on its own I/O thread (V-050). The lock journal
(proto.bft_net.LockJournal, RC8) uses a second writer of the same kind.

A validator must make each vote durable BEFORE the vote leaves the node: after a crash, the log is
what stops it from signing a conflicting vote (the double-sign guard). That fsync used to run on the
consensus event loop. With a slow or busy disk, the loop then did nothing else for the whole wait,
so gossip, sync serving and other validators' votes all waited too (V-050 profile: 15.9 % of wall
time in this one fsync under joiner load).

This thread keeps the guarantee and frees the loop:
  * ORDERED: records are written and confirmed in submission order.
  * DURABLE BEFORE RELEASE: a future resolves only after the fsync that covers its record. The
    caller signs and sends the vote only then.
  * GROUP COMMIT: records queued together share one fsync.
  * FAIL-STOP: after any write or fsync error, every pending and later record fails too. Nothing
    queued behind a failure is ever reported durable.
"""
from __future__ import annotations
import concurrent.futures, os, queue, threading

_STOP = object()


class VoteLogWriter:
    def __init__(self, path: str, fsync=os.fsync):
        self.path = path; self._fsync = fsync            # injectable, for tests
        self._q: "queue.SimpleQueue" = queue.SimpleQueue()
        self.failed: BaseException | None = None
        self.batches = 0; self.records = 0               # instrumentation: records / batches = grouping
        self._closed = False; self._lock = threading.Lock()
        self._t = threading.Thread(target=self._run, name="cairn-votelog", daemon=True)
        self._t.start()

    def submit(self, line: str) -> "concurrent.futures.Future":
        f = concurrent.futures.Future()
        with self._lock:
            if self._closed: f.set_exception(RuntimeError("vote log closed")); return f
            self._q.put((line, f))
        return f

    def submit_truncate(self) -> "concurrent.futures.Future":
        """Empty the file, in order with the records (the lock journal, bft_net.LockJournal, keeps one
        height at a time). Records submitted after it are written to the emptied file."""
        return self.submit(None)

    def close(self, timeout=5.0):
        with self._lock:
            if self._closed: return
            self._closed = True; self._q.put(_STOP)
        self._t.join(timeout)

    def _run(self):
        fh = None
        while True:
            item = self._q.get()
            if item is _STOP: break
            batch = [item]; stop = False
            while True:                                  # take whatever else is already queued
                try: nxt = self._q.get_nowait()
                except queue.Empty: break
                if nxt is _STOP: stop = True; break
                batch.append(nxt)
            if self.failed is None:
                try:
                    if fh is None: fh = open(self.path, "a")
                    for line, _f in batch:
                        if line is None: fh.flush(); fh.truncate(0)
                        else: fh.write(line)
                    fh.flush(); self._fsync(fh.fileno())
                    self.batches += 1; self.records += len(batch)
                except BaseException as e:               # fail-stop: this and everything after
                    self.failed = e
            for _line, f in batch:
                if self.failed is None: f.set_result(True)
                else: f.set_exception(self.failed)
            if stop: break
        # drain anything submitted after close: never report it durable
        while True:
            try: item = self._q.get_nowait()
            except queue.Empty: break
            if item is not _STOP: item[1].set_exception(RuntimeError("vote log closed"))
        if fh is not None:
            try: fh.close()
            except Exception: pass
