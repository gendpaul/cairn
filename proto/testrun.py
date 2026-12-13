"""
proto.testrun — disciplined storage for resource-intensive tests (V-044 R4, Phase IX completion §1).

Every heavy test (mass join, live crash recovery) runs inside a TestRun:

  * WORK data (node databases) lives on the fast guest file system in a per-run directory, never
    /tmp. In this environment the guest ext4 disk is itself a file on the G: drive
    (G:\\CAIRN\\Ubuntu\\ext4.vhdx), so large datasets are physically on G:.
  * EVIDENCE (metrics, events, summaries, small logs) is written straight to the host G: drive
    (/mnt/g/CAIRN/testruns/<run>), so it survives the guest and its cleanup.
  * Free space is verified INDEPENDENTLY on the guest volume and the host volume before the run,
    and re-checked during it; the run aborts cleanly on breach of either minimum, or if its own
    work directory exceeds its byte budget.
  * finish(): writes summary.json to the evidence directory, THEN deletes the work directory,
    and records exactly how many bytes the cleanup freed. Nothing outside the run's own work
    directory is ever deleted.
"""
from __future__ import annotations
import json, os, shutil, time

GB = 1_000_000_000


def dir_bytes(d):
    tot = 0
    for dp, _dn, fn in os.walk(d):
        for f in fn:
            try: tot += os.path.getsize(os.path.join(dp, f))
            except OSError: pass
    return tot


def utc(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t if t is not None else time.time()))


class BudgetExceeded(RuntimeError):
    pass


class TestRun:
    def __init__(self, name, evidence_root="/mnt/g/CAIRN/testruns", work_root="~/cairn-work",
                 min_guest_free_gb=40.0, min_host_free_gb=40.0, max_work_gb=25.0):
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        self.name = f"{name}-{stamp}"
        self.evidence = os.path.join(os.path.expanduser(evidence_root), self.name)
        self.work = os.path.join(os.path.expanduser(work_root), self.name)
        self.min_guest = min_guest_free_gb * GB; self.min_host = min_host_free_gb * GB
        self.max_work = max_work_gb * GB
        os.makedirs(os.path.expanduser(work_root), exist_ok=True)
        os.makedirs(os.path.expanduser(evidence_root), exist_ok=True)
        free = self.free()
        if free["guest"] < self.min_guest or free["host"] < self.min_host:
            raise BudgetExceeded(f"refusing to start: free space {free} below minimums "
                                 f"guest {self.min_guest} / host {self.min_host}")
        os.makedirs(self.evidence); os.makedirs(self.work)
        self.t0 = time.time()
        self.event("run_start", free=free, work=self.work, evidence=self.evidence,
                   max_work_bytes=self.max_work)

    # independent checks of the two volumes
    def free(self):
        return {"guest": shutil.disk_usage(os.path.dirname(self.work) if hasattr(self, "work")
                                           else os.path.expanduser("~")).free,
                "host": shutil.disk_usage(os.path.dirname(self.evidence) if hasattr(self, "evidence")
                                          else "/mnt/g").free}

    def check(self):
        """Raise BudgetExceeded if either volume is below its minimum or the work dir is over budget."""
        free = self.free(); used = dir_bytes(self.work)
        info = {"free": free, "work_bytes": used}
        if free["guest"] < self.min_guest or free["host"] < self.min_host or used > self.max_work:
            self.event("BUDGET_ABORT", **info)
            raise BudgetExceeded(json.dumps(info))
        return info

    def path(self, *p):
        return os.path.join(self.work, *p)

    def epath(self, *p):
        return os.path.join(self.evidence, *p)

    def _append(self, fname, rec):
        with open(self.epath(fname), "a") as f:
            f.write(json.dumps(rec) + "\n")

    def event(self, kind, **kw):
        self._append("events.jsonl", {"t": time.time(), "utc": utc(), "kind": kind, **kw})

    def metric(self, **kw):
        self._append("metrics.jsonl", {"t": time.time(), **kw})

    def preserve(self, src, name=None, max_bytes=50_000_000):
        """Copy a small evidence file from the work dir to the evidence dir (size-capped)."""
        try:
            if os.path.getsize(src) <= max_bytes:
                shutil.copy2(src, self.epath(name or os.path.basename(src)))
                return True
        except OSError:
            pass
        return False

    def finish(self, summary: dict, keep_work=False):
        summary = dict(summary); summary["run"] = self.name; summary["elapsed_s"] = round(time.time() - self.t0, 1)
        with open(self.epath("summary.json"), "w") as f:
            json.dump(summary, f, indent=1)
        freed = 0
        if not keep_work and os.path.isdir(self.work):
            freed = dir_bytes(self.work)
            shutil.rmtree(self.work, ignore_errors=True)
        self.event("run_end", work_bytes_freed=freed, kept_work=keep_work, free=self.free())
        return summary
