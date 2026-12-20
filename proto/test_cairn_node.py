"""
proto.test_cairn_node: the node program, run as separate processes the way an operator runs it.
Run: python -m proto.test_cairn_node

- network-id is deterministic and changes with the genesis; a network file without admission is refused;
- V-081: the network name and the required genesis message enter the chain id;
- init creates a node directory (secret files 0600), refuses to overwrite, accepts a wallet keystore;
- live: four validators and one full node, each its own `run` process over TLS, form a network; the
  wallet, pointed at the full node's directory, sends a transfer through it and it is finalized;
  `status` reports; the full node stops cleanly on SIGTERM and resumes from where it stopped;
- a node whose network file names another chain id refuses to start.
"""
import json, os, signal, socket, subprocess, sys, tempfile, time, unittest
from . import cairn_node as CN
from .crypto_core import SuiteRegistry, address
from .evidence import SUITE
from .monetary import PEB

reg = SuiteRegistry()
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "test-only-password"
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", CAIRN_WALLET_PW=PW, CAIRN_NODE_PW=PW,
           PYTHONPATH=ROOT, PYTHONUNBUFFERED="1")
W = 1_000_000
ADM = {"epoch": 20, "delay": 2, "min_bond": 100, "max_validators": 10, "unbond_delay": 60,
       "evidence_max_age": 30, "commit_every": 2, "commit_lag": 2, "live_window": 20, "min_signed_bps": 1000}


def free_ports(n):
    socks = [socket.socket() for _ in range(n)]
    for s in socks: s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks: s.close()
    return ports


def keyfile(d, name):
    pk, sk = reg.get(SUITE).keygen(); a = address(SUITE, pk); p = os.path.join(d, name + ".key")
    with open(p, "w") as f: json.dump({"addr": a, "pk": pk.hex(), "sk": sk.hex()}, f)
    return p, a


def py(*a, timeout=120):
    r = subprocess.run([sys.executable, *map(str, a)], env=ENV, capture_output=True, text=True, timeout=timeout, cwd=ROOT)
    return r.returncode, r.stdout + r.stderr


def network(d, vaddrs, funded, ports, tag="t1"):
    net = {"network": "cairn-node-test", "genesis_message": f"cairn node test {tag}", "genesis_time": 1_767_225_600, "block_interval": 0.3,
           "admission": ADM,
           "alloc": [[a, 1000 * PEB, W] for a in vaddrs] + [[funded, 1000 * PEB, 0]],
           "seeds": [{"host": "127.0.0.1", "port": p, "id": a} for a, p in zip(vaddrs, ports)]}
    p = os.path.join(d, f"network-{tag}.json")
    with open(p, "w") as f: json.dump(net, f)
    code, out = py("-m", "proto.cairn_node", "network-id", p); assert code == 0, out
    net["chain_id"] = out.strip().splitlines()[0]
    with open(p, "w") as f: json.dump(net, f)
    return p, net


class TestFiles(unittest.TestCase):
    def test_network_id_and_init(self):
        with tempfile.TemporaryDirectory() as d:
            vs = [keyfile(d, f"v{i}") for i in range(4)]
            p, net = network(d, [a for _p, a in vs], vs[0][1], [7001, 7002, 7003, 7004])
            self.assertEqual(CN.chain_id_of(CN.load_network(p)), net["chain_id"], "deterministic")
            p2, net2 = network(d, [a for _p, a in vs], vs[0][1], [7001, 7002, 7003, 7004], tag="t2")
            self.assertNotEqual(net2["chain_id"], net["chain_id"], "the genesis message enters the chain id")
            bad = dict(net, chain_id="00" * 32); bp = os.path.join(d, "bad.json")
            with open(bp, "w") as f: json.dump(bad, f)
            code, out = py("-m", "proto.cairn_node", "network-id", bp)
            self.assertEqual(code, 1); self.assertIn("does not match", out)
            noadm = {k: v for k, v in net.items() if k != "admission"}; np_ = os.path.join(d, "noadm.json")
            with open(np_, "w") as f: json.dump(noadm, f)
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "x"), np_)
            self.assertEqual(code, 1); self.assertIn("admission is required", out)

            # V-089: init needs the chain id in the file, and refuses one that the contents do not produce
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "y"), bp)
            self.assertEqual(code, 1); self.assertIn("altered or damaged", out)
            nocid = {k: v for k, v in net.items() if k != "chain_id"}; ncp = os.path.join(d, "nocid.json")
            with open(ncp, "w") as f: json.dump(nocid, f)
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "z"), ncp)
            self.assertEqual(code, 1); self.assertIn("has no chain_id", out)
            for x in ("y", "z"): self.assertFalse(os.path.exists(os.path.join(d, x, "config.json")))
            with open(ncp, "w") as f: json.dump(dict(nocid, chain_id="NOT-HEX"), f)
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "w"), ncp)
            self.assertEqual(code, 1); self.assertIn("lowercase hex", out)

            nd = os.path.join(d, "full")
            code, out = py("-m", "proto.cairn_node", "init", nd, p, "--port", 7300)
            self.assertEqual(code, 0, out); self.assertIn("node identity  : crn1q", out)
            self.assertIn(f"chain id       : {net['chain_id']}", out)
            for f in ("config.json", "network.json", "node.key", "tls.cert", "tls.key"):
                self.assertTrue(os.path.exists(os.path.join(nd, f)), f)
            if os.name == "posix":
                for f in ("node.key", "tls.key"):
                    self.assertEqual(os.stat(os.path.join(nd, f)).st_mode & 0o777, 0o600, f)
            code, out = py("-m", "proto.cairn_node", "init", nd, p)
            self.assertEqual(code, 1); self.assertIn("refusing to overwrite", out)

            ks = os.path.join(d, "w.json")
            code, out = py("-m", "proto.wallet", "new", ks); self.assertEqual(code, 0, out)
            code, out = py("-m", "proto.cairn_node", "init", os.path.join(d, "val"), p, "--key", ks)
            self.assertEqual(code, 0, out)
            self.assertTrue(os.path.exists(os.path.join(d, "val", "node.keystore.json")))
            with open(ks) as f: self.assertIn(json.load(f)["address"], out)
            self.assertIn("genesis message: cairn node test t1", out)

    def test_genesis_message_required(self):                       # V-081
        with tempfile.TemporaryDirectory() as d:
            vs = [keyfile(d, f"v{i}") for i in range(4)]
            base = {"network": "cairn-v081", "genesis_message": "2027-01-01 first launch", "genesis_time": 1_767_225_600, "admission": ADM,
                    "alloc": [[a, 1000 * PEB, W] for _p, a in vs]}
            def load(**kw):
                net = {k: v for k, v in dict(base, **kw).items() if v is not None}
                p = os.path.join(d, "n.json")
                with open(p, "w") as f: json.dump(net, f)
                return CN.load_network(p)
            cid = CN.chain_id_of(load())
            self.assertEqual(CN.chain_id_of(load()), cid, "deterministic")
            self.assertNotEqual(CN.chain_id_of(load(genesis_message="2027-01-01 second launch")), cid,
                                "same allocations, new message: new chain id")
            self.assertNotEqual(CN.chain_id_of(load(network="cairn-v081b")), cid, "new name: new chain id")
            for kw, why in [({"genesis_message": None}, "lacks 'genesis_message'"),
                            ({"genesis_message": None, "tag": "1"}, "'tag' was replaced by 'genesis_message'"),
                            ({"tag": "1"}, "'tag' was replaced by 'genesis_message'"),
                            ({"genesis_message": ""}, "genesis message is required"),
                            ({"genesis_message": "  "}, "genesis message is required"),
                            ({"genesis_message": 7}, "genesis message is required"),
                            ({"genesis_message": "a\u202eb"}, "printable ASCII"),
                            ({"network": "Cairn Main"}, "network name"),
                            ({"genesis_time": None}, "lacks 'genesis_time'"),        # block timestamps
                            ({"genesis_time": "2026-01-01"}, "YYYY-MM-DDTHH:MM:SSZ")]:
                with self.assertRaises(CN.NodeError, msg=kw) as e: load(**kw)
                self.assertIn(why, str(e.exception))


class TestLive(unittest.TestCase):
    def test_network_of_processes(self):
        with tempfile.TemporaryDirectory() as d:
            ks = os.path.join(d, "wallet.json")
            code, out = py("-m", "proto.wallet", "new", ks); self.assertEqual(code, 0, out)
            with open(ks) as f: waddr = json.load(f)["address"]
            dest = address(SUITE, reg.get(SUITE).keygen()[0])
            vs = [keyfile(d, f"v{i}") for i in range(4)]
            ports = free_ports(5)
            netp, net = network(d, [a for _p, a in vs], waddr, ports[:4])
            dirs = []
            for i, (kp, _a) in enumerate(vs):
                nd = os.path.join(d, f"v{i}"); dirs.append(nd)
                code, out = py("-m", "proto.cairn_node", "init", nd, netp, "--key", kp, "--host", "127.0.0.1",
                               "--port", ports[i], "--local")
                self.assertEqual(code, 0, out)
            full = os.path.join(d, "full"); dirs.append(full)
            code, out = py("-m", "proto.cairn_node", "init", full, netp, "--host", "127.0.0.1", "--port", ports[4], "--local")
            self.assertEqual(code, 0, out)

            procs = {}
            def start(nd):
                with open(nd + ".log", "a") as log:          # the child keeps its own handle
                    procs[nd] = subprocess.Popen([sys.executable, "-m", "proto.cairn_node", "run", nd], env=ENV,
                                                 cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
            def status(nd):
                try:
                    with open(os.path.join(nd, "status.json")) as f: return json.load(f)
                except (OSError, ValueError):
                    return {}
            def wait(cond, secs, what):
                t = time.time() + secs
                while time.time() < t:
                    if cond(): return
                    time.sleep(0.5)
                logs = "".join(open(n + ".log").read()[-600:] for n in dirs if os.path.exists(n + ".log"))
                self.fail(f"timed out: {what}\n{logs}")
            try:
                for nd in dirs: start(nd)
                wait(lambda: status(full).get("finalized", 0) >= 8, 120, "the full node follows the chain")
                st = status(full)
                self.assertFalse(st["validator"]); self.assertEqual(st["validators"], 4)
                self.assertEqual(st["chain_id"], net["chain_id"])
                self.assertTrue(status(dirs[0]).get("validator"))

                code, out = py("-m", "proto.cairn_node", "status", full)
                self.assertEqual(code, 0, out); self.assertIn("RUNNING", out)
                code, out = py("-m", "proto.wallet", "balance", ks, full)
                self.assertEqual(code, 0, out); self.assertIn("100,000,000,000 pebbles", out)
                self.assertEqual(status(full).get("min_fee_per_byte"), 25, "new nodes get the default minimum fee")
                code, out = py("-m", "proto.wallet", "send", ks, full, dest, 777, 1)
                self.assertEqual(code, 1, out); self.assertIn("relays only transactions paying at least 96,500 peb", out)
                code, out = py("-m", "proto.wallet", "send", ks, full, dest, 777, "min")
                self.assertEqual(code, 0, out)
                self.assertIn(f"node {st['node']} on network 'cairn-node-test'", out)

                h0 = status(full)["height"]
                wait(lambda: status(full).get("finalized", 0) >= h0 + 6, 60, "blocks after the transfer")
                code, out = py("-m", "proto.wallet", "balance", ks, full)
                self.assertIn("nonce          : 1", out, "the transfer was included")

                procs[full].send_signal(signal.SIGTERM)
                self.assertEqual(procs[full].wait(60), 0, "clean stop on SIGTERM")
                stopped_at = status(full)["height"]
                self.assertTrue(status(full).get("stopped"))
                code, out = py("-m", "proto.cairn_node", "status", full)
                self.assertEqual(code, 1); self.assertIn("NOT RUNNING", out)
                time.sleep(3)
                start(full)
                wait(lambda: status(full).get("height", 0) > stopped_at + 5 and not status(full).get("stopped"),
                     90, "the full node resumes and catches up")
                with open(full + ".log") as f: log = f.read()
                self.assertIn(f"height {stopped_at}", log.split("*** CAIRN NODE")[-1], "resumed from its own chain")

                other = os.path.join(d, "other")
                code, out = py("-m", "proto.cairn_node", "init", other, netp, "--port", free_ports(1)[0], "--local")
                with open(os.path.join(other, "network.json")) as f: n2 = json.load(f)
                n2["chain_id"] = "ab" * 32
                with open(os.path.join(other, "network.json"), "w") as f: json.dump(n2, f)
                code, out = py("-m", "proto.cairn_node", "run", other, timeout=60)
                self.assertEqual(code, 1); self.assertIn("does not belong to this network", out)
            finally:
                for p in procs.values():
                    if p.poll() is None: p.send_signal(signal.SIGTERM)
                for p in procs.values():
                    try: p.wait(30)
                    except subprocess.TimeoutExpired: p.kill()
            codes = [p.returncode for p in procs.values()]
            self.assertTrue(all(c == 0 for c in codes), codes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
