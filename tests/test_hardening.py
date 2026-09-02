"""Integration tests for HTTP transport hardening: rate limit, body cap,
network-id check, and TLS. Spawns a real node process per test group.

Run:  python -m unittest tests.test_hardening
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from cairn import PEBBLES_PER_CRN, crypto
from cairn.httpnode import generate_self_signed_cert


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def genesis():
    s = wallet()
    return {"allocations": [{"address": s["addr"], "balance": C(500), "stake": C(3000), "pub": s["pub"]}],
            "trusted_attesters": []}, s


def request(url, data=None, headers=None, method=None):
    """Return (status_code, body_dict_or_None). Never raises on HTTP error."""
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    from cairn.httpnode import _TLS_UNVERIFIED
    ctx = _TLS_UNVERIFIED if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=3, context=ctx) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return None, None


class _NodeProc:
    def __init__(self, cfg):
        self.dir = tempfile.mkdtemp(prefix="cairn_hard_")
        path = os.path.join(self.dir, "cfg.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        self.proc = subprocess.Popen([sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        self.url = f"{'https' if cfg.get('tls') else 'http'}://127.0.0.1:{cfg['port']}"
        # wait for it to answer
        for _ in range(30):
            time.sleep(0.3)
            code, _ = request(self.url + "/health")
            if code == 200:
                break

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=3)
        except Exception:
            self.proc.kill()


class TestHardening(unittest.TestCase):
    def test_rate_limit_and_body_and_network(self):
        g, _ = genesis()
        port = free_port()
        node = _NodeProc({"id": "h", "port": port, "slot_seconds": 5, "peers": [],
                          "genesis": g, "rate_max": 8, "rate_window": 30, "max_body": 1000})
        try:
            base = node.url
            # health should be up
            code, body = request(base + "/health")
            self.assertEqual(code, 200)
            net = body["network_id"]

            # 1. oversized body -> 413 (limit is 1000 bytes for this node)
            big = b"x" * 2000
            code, _ = request(base + "/gossip/tx", data=big, headers={"X-Cairn-Network": net})
            self.assertEqual(code, 413)

            # 2. wrong network id -> 409
            code, _ = request(base + "/gossip/block", data=b"{}",
                              headers={"X-Cairn-Network": "deadbeef"})
            self.assertEqual(code, 409)

            # 3. flood past the configured rate cap -> at least one 429
            got_429 = False
            for _ in range(20):
                code, _ = request(base + "/health")
                if code == 429:
                    got_429 = True
                    break
            self.assertTrue(got_429, "rate limiter did not trigger")
        finally:
            node.stop()

    def test_tls_serves_https(self):
        g, _ = genesis()
        d = tempfile.mkdtemp(prefix="cairn_tls_")
        cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        generate_self_signed_cert(cert, key, "127.0.0.1")
        port = free_port()
        node = _NodeProc({"id": "tls", "port": port, "slot_seconds": 5, "peers": [],
                          "genesis": g, "tls": {"certfile": cert, "keyfile": key}})
        try:
            code, body = request(node.url + "/health")   # node.url is https://
            self.assertEqual(code, 200)
            self.assertTrue(body["ok"])
        finally:
            node.stop()


if __name__ == "__main__":
    unittest.main()
