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
import urllib.error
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


def post(url, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try:
            body = e.read()
            e.close()
            return json.loads(body)
        except Exception:
            return {"error": f"http {e.code}"}
    except Exception as e:
        return {"error": str(e)}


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

    def test_faucet_and_attest_onboard_a_newcomer(self):
        """A seed with a faucet + attester keys takes a fresh wallet all the way to
        active steward over HTTP: fund -> stake -> attest -> active."""
        from cairn import transaction as txmod

        founder = wallet()
        community = wallet()
        att1, att2 = wallet(), wallet()
        allocs = [
            {"address": founder["addr"], "balance": C(500), "stake": C(3000), "pub": founder["pub"]},
            {"address": community["addr"], "balance": C(2_000_000), "stake": 0, "pub": ""},
        ]
        genesis = {"allocations": allocs, "trusted_attesters": [att1["pub"], att2["pub"]]}
        params = {"round_duration": 0.5, "epoch_length": 4, "min_stake": C(1000)}

        port = free_port()
        url = f"http://127.0.0.1:{port}"
        cfg = {
            "id": "seed", "port": port, "slot_seconds": 0.5, "peers": [],
            "keys": {founder["addr"]: founder["priv"]},
            "faucet": {"pub": community["pub"], "priv": community["priv"],
                       "grant_crn": 2000, "fee_crn": 0.5, "min_balance_crn": 1000},
            "attesters": [{"pub": att1["pub"], "priv": att1["priv"]},
                          {"pub": att2["pub"], "priv": att2["priv"]}],
            "finality": True, "require_chain_id": True, "params": params, "genesis": genesis,
        }
        cfg_dir = tempfile.mkdtemp(prefix="cairn_seed_")
        path = os.path.join(cfg_dir, "seed.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([sys.executable, "-m", "cairn.httpnode", path], cwd=ROOT,
                                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        try:
            # wait for the seed to be up and producing
            for _ in range(30):
                time.sleep(0.5)
                h = get(url + "/health")
                if h and h.get("height", 0) >= 1:
                    break
            self.assertTrue(h and h["faucet"] and h["attest"], "seed didn't advertise faucet/attest")
            chain_id = h["chain_id"]

            newcomer = wallet()
            # 1. faucet
            r = post(url + "/faucet", {"address": newcomer["addr"]})
            self.assertTrue(r.get("ok"), f"faucet failed: {r}")

            def wait_balance(pred, tries=30):
                for _ in range(tries):
                    time.sleep(0.5)
                    b = get(url + f"/api/balance/{newcomer['addr']}")
                    if b and pred(b):
                        return b
                return None

            b = wait_balance(lambda b: b["balance_crn"] >= 1500)
            self.assertIsNotNone(b, "faucet grant never landed")

            # 2. stake
            tx = txmod.new_stake(newcomer["pub"], C(1500), C(1), 0)
            tx.on_chain(chain_id).sign(newcomer["priv"])
            post(url + "/tx", tx.to_dict())
            b = wait_balance(lambda b: b["stake_crn"] >= 1500)
            self.assertIsNotNone(b, "stake never took effect")

            # 3. attest -> personhood
            r = post(url + "/attest", {"address": newcomer["addr"]})
            self.assertTrue(r.get("ok") and r.get("attestations_issued") == 2, f"attest failed: {r}")
            b = wait_balance(lambda b: b["personhood"] >= 1.0)
            self.assertIsNotNone(b, "personhood never reached 1.0")

            # 4. now an active steward
            active = False
            for _ in range(20):
                time.sleep(0.5)
                st = get(url + "/api/stewards") or []
                if any(row["address"] == newcomer["addr"] for row in st):
                    active = True
                    break
            self.assertTrue(active, "newcomer staked + attested but never became an active steward")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    unittest.main()
