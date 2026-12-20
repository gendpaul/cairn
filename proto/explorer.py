"""
proto.explorer — minimal self-hostable explorer + monitoring (Phase VI §10).
stdlib http.server only (no deps). Reads a node's SQLite DB READ-ONLY and serves a
dashboard + JSON API. Monetary figures are labeled: issued supply is INDEPENDENTLY
VERIFIABLE (recomputed from state); remaining issuance is an ESTIMATE (schedule not final).
Run: python -m proto.explorer <node.db> [port]   then open http://127.0.0.1:<port>/
"""
from __future__ import annotations
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from .crypto_core import SuiteRegistry

CAP_CRN = 100_000_000
PEB = 10**8
reg = SuiteRegistry()

def snapshot(node_db):
    from .node import Node
    n = Node(node_db, {}, reg)
    try:
        issued = n.state.supply()
        data = {
            "network": "cairn-proto-devnet",
            "label": "TESTNET — tokens have no monetary value",
            "height": n.height(),
            "finalized_height": n.finalized_height(),
            # proto.blocktime: newest block's time and the median time past (Unix seconds; None before them)
            "block_time": n.block_time(),
            "median_time_past": n.median_time_past(),
            "state_root": n.stored_root().hex(),
            "issued_supply_peb": issued,
            "issued_supply_CRN": issued / PEB,
            "issued_supply_note": "VERIFIABLE: recomputed from committed state tree",
            "cap_CRN": CAP_CRN,
            "remaining_issuance_CRN_estimate": CAP_CRN - issued / PEB,
            "remaining_note": "ESTIMATE: depends on the (not-yet-finalized) monetary schedule",
            "status": "online",
        }
    finally:
        n.close()
    return data

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>Cairn Explorer (TESTNET)</title>
<style>body{{font:14px system-ui;margin:2rem;background:#0b0c10;color:#e8e8e8}}
.b{{background:#16181d;border:1px solid #2a2d34;border-radius:8px;padding:1rem;margin:.5rem 0}}
h1{{font-size:1.2rem}}.k{{color:#8aa}}.v{{font-weight:600}}.w{{color:#d99;font-size:.8rem}}
code{{color:#9cf;word-break:break-all}}</style></head><body>
<h1>⛰ CAIRN Explorer <span class=w>TESTNET — no monetary value</span></h1>
<div id=root>loading…</div>
<script>
async function tick(){{let d=await (await fetch('/api')).json();
document.getElementById('root').innerHTML=`
<div class=b><span class=k>network</span> <span class=v>${{d.network}}</span> · <span class=v>${{d.status}}</span></div>
<div class=b><span class=k>height</span> <span class=v>${{d.height}}</span> &nbsp; <span class=k>finalized</span> <span class=v>${{d.finalized_height}}</span></div>
<div class=b><span class=k>block time</span> <span class=v>${{d.block_time?new Date(d.block_time*1000).toISOString():'none'}}</span> &nbsp; <span class=k>median time past</span> <span class=v>${{d.median_time_past?new Date(d.median_time_past*1000).toISOString():'none'}}</span></div>
<div class=b><span class=k>issued supply</span> <span class=v>${{d.issued_supply_CRN.toLocaleString()}} CRN</span><br><span class=w>${{d.issued_supply_note}}</span></div>
<div class=b><span class=k>remaining (est.)</span> <span class=v>${{d.remaining_issuance_CRN_estimate.toLocaleString()}} CRN</span> / cap ${{d.cap_CRN.toLocaleString()}}<br><span class=w>${{d.remaining_note}}</span></div>
<div class=b><span class=k>state root</span><br><code>${{d.state_root}}</code></div>`;}}
tick(); setInterval(tick, 3000);
</script></body></html>"""

def make_handler(node_db):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            if self.path.startswith("/api"):
                body = json.dumps(snapshot(node_db)).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json")
            else:
                body = PAGE.encode(); self.send_response(200); self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    return H

def main():
    node_db = sys.argv[1]; port = int(sys.argv[2]) if len(sys.argv) > 2 else 8800
    srv = HTTPServer(("127.0.0.1", port), make_handler(node_db))
    print(f"Cairn explorer (TESTNET) on http://127.0.0.1:{port}/  (db={node_db})")
    srv.serve_forever()

if __name__ == "__main__":
    main()
