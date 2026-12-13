"""
proto.diskfull_live — V-044 on a REAL full file system (Phase IX completion §1).

Must run inside a private user+mount namespace so it can mount a size-limited tmpfs without root:
    unshare -Urm python -m proto.diskfull_live <workdir> <out.json>

Four live validators in one process. v3's data directory is on a tmpfs of a few MB; the other three
use the normal disk. Two variants, each followed by a safe restart:

  A "backstop"  — v3 has NO disk guard. Its disk really fills; the kernel returns ENOSPC / SQLite
                  returns SQLITE_FULL. Expected: v3 halts on the write failure (never continues on
                  state it could not persist, never signs an unrecorded vote); the other three keep
                  finalizing (75% of stake).
  B "guarded"   — v3 has a DiskGuard with a critical threshold above zero. Expected: v3 stops on the
                  CRITICAL level BEFORE any write fails, and its halt marker is written.
  restart       — the tmpfs is enlarged; diskguard.preflight lets v3 restart only above the resume
                  threshold and after the ledger re-verifies; v3 catches up over QC-verified sync and
                  resumes; chain agreement and vote-log consistency are checked.
"""
from __future__ import annotations
import asyncio, json, os, shutil, subprocess, sys, time
from .crypto_core import SuiteRegistry, address
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .bft_net import ConsensusValidator, SUITE
from . import diskguard as DG

reg = SuiteRegistry()
MB = 1_000_000


def _keys(n):
    out = []
    for _ in range(n):
        pk, sk = reg.get(SUITE).keygen(); out.append((address(SUITE, pk), pk, sk))
    return out


def _mount(mp, size_mb, remount=False):
    os.makedirs(mp, exist_ok=True)
    if not remount:
        subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size_mb}m", "tmpfs", mp], check=True)
        return
    # util-linux `mount -o remount` fails inside an unprivileged user namespace ("mount point not
    # mounted"); the raw syscall works. MS_REMOUNT = 32. This is the operator freeing/adding space.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(b"tmpfs", mp.encode(), b"tmpfs", 32, f"size={size_mb}m".encode()) != 0:
        raise OSError(ctypes.get_errno(), "remount failed: " + os.strerror(ctypes.get_errno()))


def _vote_conflicts(path):
    seen = {}; bad = 0; n = 0
    try:
        for line in open(path):
            try: h, r, s, b = json.loads(line)
            except ValueError: continue                  # a torn final line is possible on ENOSPC
            n += 1
            if (h, r, s) in seen and seen[(h, r, s)] != b: bad += 1
            seen[(h, r, s)] = b
    except FileNotFoundError:
        pass
    return {"votes": n, "conflicts": bad}


async def variant(work, name, guarded, tmpfs_mb=6, ports0=7880):
    vals = _keys(4)
    stakes = {v[0]: 100 for v in vals}
    genesis = [(v[0], 1_000_000 * PEB // 4, 100) for v in vals]
    gs = sum(b + s for _, b, s in genesis)
    base = os.path.join(work, name); os.makedirs(base, exist_ok=True)
    mp = os.path.join(base, "v3disk"); _mount(mp, tmpfs_mb)
    ports = [ports0 + i for i in range(4)]; boot = [("127.0.0.1", p) for p in ports]

    def mk(i, guard=None):
        d = mp if i == 3 else base
        nd = Node(os.path.join(d, f"v{i}.db"), stakes, reg, policy=ScheduleGPolicy(gs)); nd.genesis(genesis)
        return ConsensusValidator(nd, vals[i][0], vals[i][1], vals[i][2], stakes, "127.0.0.1", ports[i], boot, reg,
                                  disk_guard=guard)
    g3 = None
    if guarded:
        g3 = DG.DiskGuard({"tmpfs": mp}, footprint=[os.path.join(mp, "v3.db")],
                          warn_free=int(2.5 * MB), critical_free=int(1.2 * MB), resume_free=2 * MB, interval=0.25)
    cvs = [mk(i, g3 if i == 3 else None) for i in range(4)]
    out = {"variant": name, "tmpfs_mb": tmpfs_mb}
    t0 = time.monotonic()
    v3_task = asyncio.create_task(cvs[3].serve(600.0))
    others = [asyncio.create_task(cv.serve(900.0)) for cv in cvs[:3]]
    # wait for v3 to halt (or give up)
    while not v3_task.done() and time.monotonic() - t0 < 300:
        await asyncio.sleep(0.5)
    if not v3_task.done():                               # did not halt within 300 s
        cvs[3].running = False; cvs[3]._stop_evt.set()
    await v3_task
    out["v3_halt_reason"] = cvs[3].halted
    out["v3_halt_after_s"] = round(time.monotonic() - t0, 1)
    out["v3_height_at_halt"] = cvs[3].node.height()
    out["v3_halt_marker_written"] = cvs[3].stats.get("halt_marker_written")
    out["v3_marker"] = DG.read_halt_marker(cvs[3].node.path)
    out["v3_apply_fail"] = cvs[3].stats.get("apply_fail", 0)
    out["v3_cert_write_fail"] = cvs[3].stats.get("cert_write_fail", 0)
    out["v3_last_disk_sample"] = cvs[3].disk
    out["tmpfs_free_at_halt"] = shutil.disk_usage(mp).free
    h_before = max(cv.node.height() for cv in cvs[:3])
    await asyncio.sleep(8.0)
    h_after = max(cv.node.height() for cv in cvs[:3])
    out["others_blocks_in_8s_after_halt"] = h_after - h_before
    try: cvs[3].node.close()
    except Exception: pass
    try: cvs[3].certstore.close()
    except Exception: pass

    # ---- safe restart: first while still full (must refuse), then after enlarging the disk
    g_restart = DG.DiskGuard({"tmpfs": mp}, footprint=[os.path.join(mp, "v3.db")],
                             warn_free=int(2.5 * MB), critical_free=int(1.2 * MB), resume_free=2 * MB, interval=0.5)
    mk = lambda: Node(os.path.join(mp, "v3.db"), stakes, reg, policy=ScheduleGPolicy(gs))
    try:
        nd3 = DG.open_node_checked(mk, os.path.join(mp, "v3.db"), g_restart)
        DG.preflight(nd3, g_restart, os.path.join(mp, "v3.db.certs")); out["restart_while_full"] = "ALLOWED"
        nd3.close()
    except DG.StorageHalted as e:
        out["restart_while_full"] = f"refused: {e}"
    _mount(mp, 64, remount=True)
    nd3 = Node(os.path.join(mp, "v3.db"), stakes, reg, policy=ScheduleGPolicy(gs))
    try:
        rep = DG.preflight(nd3, g_restart, os.path.join(mp, "v3.db.certs"))
        out["restart_after_space"] = {k: v for k, v in rep.items() if k in ("resumed", "ledger_verified_height", "certstore_check")}
    except DG.StorageHalted as e:
        out["restart_after_space"] = f"refused: {e}"
    cv3 = ConsensusValidator(nd3, vals[3][0], vals[3][1], vals[3][2], stakes, "127.0.0.1", ports[3], boot, reg,
                             disk_guard=g_restart)
    t_rs = time.monotonic()
    r_task = asyncio.create_task(cv3.serve(25.0))
    await r_task
    tip = max(cv.node.height() for cv in cvs[:3])
    out["restart_caught_up"] = cv3.node.height() >= tip - 3
    out["restart_heights"] = {"v3": cv3.node.height(), "tip": tip, "synced": cv3.stats["synced_blocks"],
                              "precommits_signed_after_restart": cv3.stats["precommits"]}
    out["restart_recover_s_window"] = round(time.monotonic() - t_rs, 1)
    for cv in cvs[:3]: cv.running = False; cv._stop_evt.set()
    await asyncio.gather(*others, return_exceptions=True)
    # agreement: same block at every common height in the finalized maps of the running nodes + v3 restart
    common = min(cv.node.height() for cv in cvs[:3] + [cv3])
    ids = {cv.finalized[common][0] for cv in cvs[:3] + [cv3] if common in cv.finalized}
    out["agreement_at_common_height"] = len(ids) <= 1
    roots = {cv.node.stored_root() for cv in cvs[:3] + [cv3] if cv.node.height() == common}
    out["root_agreement"] = len(roots) <= 1
    out["v3_vote_log"] = _vote_conflicts(os.path.join(mp, "v3.db.votes"))
    out["evidence_seen_by_others"] = sum(cv.stats["evidence"] for cv in cvs[:3])
    for cv in cvs[:3] + [cv3]:
        for o in (cv.node, getattr(cv, "certstore", None)):
            try: o.close()
            except Exception: pass
    r = subprocess.run(["umount", mp], capture_output=True, text=True)
    out["tmpfs_unmounted_cleanly"] = r.returncode == 0
    return out


async def main(work, out_path):
    res = {"t": time.time(), "variants": []}
    for name, g, p0 in (("A_backstop_no_guard", False, 7880), ("B_guarded", True, 7890)):
        try:
            res["variants"].append(await variant(work, name, guarded=g, ports0=p0))
        except Exception as e:
            import traceback
            res["variants"].append({"variant": name, "HARNESS_ERROR": traceback.format_exc()})
        with open(out_path, "w") as f: json.dump(res, f, indent=1, default=str)   # partial results kept
    print(json.dumps(res, indent=1, default=str))


if __name__ == "__main__":
    w = os.path.abspath(sys.argv[1]); os.makedirs(w, exist_ok=True)
    asyncio.run(main(w, sys.argv[2]))
