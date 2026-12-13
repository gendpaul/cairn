"""
proto.soak_dash — read-only live dashboard for a proto.soak_live run.

  python -m proto.soak_dash <run_dir> [port=8765]

Serves http://127.0.0.1:<port>/ . It only READS the run directory (status/*.json, metrics.jsonl,
events.jsonl, run.json, summary.json); it never touches the nodes, so starting or stopping it has
no effect on the soak.
"""
from __future__ import annotations
import json, os, sys, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))


def _read_json(p, default=None):
    try:
        with open(p) as f: return json.load(f)
    except Exception:
        return default


def _tail_jsonl(p, n):
    try:
        with open(p, "rb") as f:
            f.seek(0, 2); size = f.tell(); buf = b""; pos = size
            while pos > 0 and buf.count(b"\n") <= n:
                step = min(65536, pos); pos -= step; f.seek(pos); buf = f.read(step) + buf
        out = []
        for ln in buf.splitlines()[-n:]:
            try: out.append(json.loads(ln))
            except Exception: pass
        return out
    except FileNotFoundError:
        return []


def _all_jsonl(p, max_points):
    rows = []
    try:
        with open(p) as f:
            for ln in f:
                try: rows.append(json.loads(ln))
                except Exception: pass
    except FileNotFoundError:
        return []
    if len(rows) > max_points:
        k = len(rows) / max_points
        rows = [rows[int(i * k)] for i in range(max_points)] + [rows[-1]]
    return rows


class H(BaseHTTPRequestHandler):
    run_dir = "."

    def log_message(self, *a): pass

    def _send(self, code, body, ctype):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store"); self.send_header("Content-Length", str(len(b)))
        self.end_headers(); self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path); d = self.run_dir
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "soak_dash.html"), encoding="utf-8") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if u.path == "/api/live":
            run = _read_json(os.path.join(d, "run.json"), {})
            sts = []
            sdir = os.path.join(d, "status")
            for fn in sorted(os.listdir(sdir)) if os.path.isdir(sdir) else []:
                if fn.endswith(".json"):
                    s = _read_json(os.path.join(sdir, fn))
                    if s: sts.append(s)
            # live agreement check: same checkpoint height must carry the same state root everywhere
            ck = {}; div = []
            for s in sts:
                for c in s.get("checkpoints", []):
                    h, root = c[0], c[1]
                    if h in ck and ck[h] != root: div.append(h)
                    ck.setdefault(h, root)
            body = {"now": time.time(), "run": run, "nodes": sts,
                    "events": _tail_jsonl(os.path.join(d, "events.jsonl"), 200),
                    "last_metric": (_tail_jsonl(os.path.join(d, "metrics.jsonl"), 1) or [None])[0],
                    "summary": _read_json(os.path.join(d, "summary.json")),
                    "ckpt_compared": len(ck), "ckpt_divergent_heights": sorted(set(div))}
            return self._send(200, json.dumps(body), "application/json")
        if u.path == "/api/metrics":
            mp = int(parse_qs(u.query).get("max", ["1500"])[0])
            rows = _all_jsonl(os.path.join(d, "metrics.jsonl"), mp)
            extra = _all_jsonl(os.path.join(d, "metrics_extra.jsonl"), 10**9)
            if extra:   # nodes added to a running soak (proto.soak_addnode): merge by nearest sample time
                import bisect
                ts = [e["t"] for e in extra]
                for r in rows:
                    k = bisect.bisect_left(ts, r["t"])
                    best = min((j for j in (k - 1, k) if 0 <= j < len(extra)), key=lambda j: abs(ts[j] - r["t"]))
                    if abs(ts[best] - r["t"]) <= 90:
                        r.setdefault("nodes", {}).update(extra[best]["nodes"])
            return self._send(200, json.dumps(rows), "application/json")
        self._send(404, "not found", "text/plain")


if __name__ == "__main__":
    H.run_dir = os.path.abspath(os.path.expanduser(sys.argv[1]))
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"soak dashboard for {H.run_dir} on http://127.0.0.1:{port}/", flush=True)
    srv.serve_forever()
