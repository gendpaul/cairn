"""Integration test for the HTTP transport: two real node processes converge.

Slower than the unit tests (it spawns subprocesses and talks over sockets), but it
proves the network works across process boundaries. Run from the repo root:
    python -m unittest tests.test_http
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


def C(n):
    return int(round(n * PEBBLES_PER_CRN))


def wallet():
    priv, pub = crypto.generate_keypair()
    return {"priv": priv, "pub": pub, "addr": crypto.address_from_public_key(pub)}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return json.loads(r.read())
    except Exception:
        return None


class TestHttpNetwork(unittest.TestCase):
    def test_two_processes_converge(self):
        stewards = [wallet(), wallet()]
        allocs = [{"address": s["addr"], "balance": C(500), "stake": C(3000), "pub": s["pub"]}
                  for s in stewards]
        genesis = {"allocations": allocs, "trusted_attesters": []}
        ports = [free_port(), free_port()]
        urls = [f"http://127.0.0.1:{p}" for p in ports]

        cfg_dir = tempfile.mkdtemp(prefix="cairn_test_")
        procs = []
        try:
            for i, s in enumerate(stewards):
                cfg = {"id": f"n{i}", "port": ports[i], "slot_seconds": 1.0,
                       "peers": [urls[1 - i]], "keys": {s["addr"]: s["priv"]},
                       "genesis": genesis}
                path = os.path.join(cfg_dir, f"n{i}.json")
                with open(path, "w") as f:
                    json.dump(cfg, f)
                procs.append(subprocess.Popen(
                    [sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                    stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT))

            converged = False
            for _ in range(25):
                time.sleep(1)
                heads = [get(u + "/health") for u in urls]
                if all(heads) and heads[0]["height"] >= 3 and \
                   len({(h["height"], h["hash"]) for h in heads}) == 1:
                    converged = True
                    break
            self.assertTrue(converged, "two HTTP nodes did not converge in time")
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=3)
                except Exception:
                    p.kill()


if __name__ == "__main__":
    unittest.main()
