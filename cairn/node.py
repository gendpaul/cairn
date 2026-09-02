"""Cairn node: a JSON HTTP API plus a served block explorer.

Run:  python -m cairn.node            (starts a dev node on http://localhost:8899)
Then open http://localhost:8899 in a browser to watch the chain grow live.

For demonstration the dev node holds the private keys of its genesis stewards and
auto-produces a block every few seconds (injecting sample transactions), so the
explorer shows a living chain without you having to drive it by hand. A real node
would only ever hold its own steward key and would receive blocks/txs from peers.
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import PEBBLES_PER_CRN, consensus, crypto
from .blockchain import Blockchain, GenesisAllocation
from . import transaction as txmod

HOST = "127.0.0.1"
PORT = 8899
BLOCK_INTERVAL_SEC = 3.0
EXPLORER_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "explorer", "index.html")


def C(n: float) -> int:
    return int(round(n * PEBBLES_PER_CRN))


class DevNetwork:
    """Holds the chain plus dev keys, and auto-produces blocks in a thread."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.keys: dict[str, dict] = {}   # addr -> {name, priv, pub}
        self.names: dict[str, str] = {}   # addr -> name
        self.nonces: dict[str, int] = {}
        self.chain = self._bootstrap()
        self._stop = False

    def _wallet(self, name: str) -> dict:
        priv, pub = crypto.generate_keypair()
        addr = crypto.address_from_public_key(pub)
        w = {"name": name, "priv": priv, "pub": pub, "addr": addr}
        self.keys[addr] = w
        self.names[addr] = name
        self.nonces[addr] = 0
        return w

    def _bootstrap(self) -> Blockchain:
        stewards = [("Aster", 3000, 2500), ("Bracken", 3000, 2500),
                    ("Cinder", 3000, 6000), ("Delta", 3000, 4000)]
        users = [("faucet-1", 20000), ("faucet-2", 20000), ("faucet-3", 20000)]
        allocs: list[GenesisAllocation] = []
        for name, bal, stake in stewards:
            w = self._wallet(name)
            allocs.append(GenesisAllocation(w["addr"], balance=C(bal), stake=C(stake), pub=w["pub"]))
        for name, bal in users:
            w = self._wallet(name)
            allocs.append(GenesisAllocation(w["addr"], balance=C(bal)))
        # Two trusted attesters (identity layer) and a newcomer who will earn
        # stewardship live, on-chain, once attested — visible in the explorer.
        self.attesters = [self._wallet("Attester-1"), self._wallet("Attester-2")]
        for at in self.attesters:
            allocs.append(GenesisAllocation(at["addr"], balance=C(200)))
        self.newcomer = self._wallet("Rowan")
        allocs.append(GenesisAllocation(self.newcomer["addr"], balance=C(9000)))
        self.onboard_stage = 0  # 0=stake, 1=attest, 2=done
        return Blockchain(allocs, trusted_attesters=[at["pub"] for at in self.attesters])

    def faucet_send(self, to: str, amount_crn: float) -> tuple[bool, str]:
        """Send test CRN from a faucet account to any address (dev convenience)."""
        if not crypto.is_valid_address(to):
            return False, "invalid address"
        src = next(a for a, n in self.names.items() if n == "faucet-1")
        w = self.keys[src]
        amount = C(amount_crn)
        fee = C(0.1)
        if self.chain.state.balance_of(src) < amount + fee:
            return False, "faucet is dry"
        tx = txmod.new_transfer(w["pub"], to, amount, fee, self.nonces[src])
        tx.sign(w["priv"])
        ok, info = self.chain.submit(tx)
        if ok:
            self.nonces[src] += 1
        return ok, info

    def _random_tx(self) -> None:
        faucets = [a for a, n in self.names.items() if n.startswith("faucet")]
        src, dst = random.sample(faucets, 2)
        amount = C(random.randint(1, 40))
        fee = C(round(random.uniform(0.1, 2.0), 2))
        w = self.keys[src]
        if self.chain.state.balance_of(src) < amount + fee:
            return
        tx = txmod.new_transfer(w["pub"], dst, amount, fee, self.nonces[src])
        tx.sign(w["priv"])
        self.chain.submit(tx)
        self.nonces[src] += 1

    def _onboard_newcomer(self) -> None:
        """Drive Rowan from staker → attested → active steward, live on-chain."""
        h = self.chain.height
        if self.onboard_stage == 0 and h >= 4:
            w = self.newcomer
            tx = txmod.new_stake(w["pub"], C(5000), C(1), self.nonces[w["addr"]])
            tx.sign(w["priv"]); self.chain.submit(tx); self.nonces[w["addr"]] += 1
            self.onboard_stage = 1
        elif self.onboard_stage == 1 and h >= 8:
            for at in self.attesters:
                tx = txmod.new_attest(at["pub"], self.newcomer["addr"], C(1), self.nonces[at["addr"]])
                tx.sign(at["priv"]); self.chain.submit(tx); self.nonces[at["addr"]] += 1
            self.onboard_stage = 2

    def mine_loop(self) -> None:
        while not self._stop:
            time.sleep(BLOCK_INTERVAL_SEC)
            with self.lock:
                for _ in range(random.randint(0, 3)):
                    self._random_tx()
                self._onboard_newcomer()
                leader = self.chain.next_leader()
                if leader and leader in self.keys:
                    try:
                        self.chain.produce_block(self.keys[leader]["priv"])
                    except Exception:
                        pass

    # ---- API views --------------------------------------------------------
    def head(self) -> dict:
        b = self.chain.tip
        return {"height": b.height, "hash": b.hash, "producer": b.producer,
                "producer_name": self.names.get(b.producer, ""),
                "tx_count": len(b.transactions), "state_root": b.state_root}

    def chain_view(self, limit: int = 25) -> list[dict]:
        out = []
        for b in self.chain.blocks[-limit:][::-1]:
            out.append({
                "height": b.height, "hash": b.hash, "prev_hash": b.prev_hash,
                "producer": b.producer, "producer_name": self.names.get(b.producer, "genesis"),
                "timestamp": b.timestamp, "tx_count": len(b.transactions),
                "reward_summary": b.reward_summary,
            })
        return out

    def stewards_view(self) -> list[dict]:
        views = self.chain.state.steward_views()
        pool = consensus.active_stewards(views, self.chain.state.params.min_stake)
        eff = consensus.effective_weights(views, self.chain.state.gov.params.max_weight_share_milli,
                                          self.chain.state.params.min_stake)
        total = sum(eff) or 1.0
        rows = []
        for v, w in zip(pool, eff):
            raw = consensus.stewardship_score(v.stake, v.blocks_produced, v.personhood_milli)
            rows.append({
                "address": v.address, "name": self.names.get(v.address, v.address[:10]),
                "stake_crn": v.stake / PEBBLES_PER_CRN, "blocks": v.blocks_produced,
                "bonus": consensus.contribution_bonus(v.blocks_produced),
                "score": round(raw, 3), "weight_pct": round(100 * w / total, 2),
            })
        rows.sort(key=lambda r: -r["weight_pct"])
        return rows

    def supply_view(self) -> dict:
        return {
            "issued_crn": self.chain.state.issued / PEBBLES_PER_CRN,
            "circulating_crn": self.chain.state.total_supply() / PEBBLES_PER_CRN,
            "max_supply_crn": consensus.MAX_SUPPLY / PEBBLES_PER_CRN,
            "height": self.chain.height,
        }


NET = DevNetwork()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, json.dumps(obj).encode(), "application/json")

    def do_GET(self):
        path = self.path.split("?")[0]
        with NET.lock:
            if path == "/" or path == "/index.html":
                try:
                    with open(EXPLORER_PATH, "rb") as f:
                        self._send(200, f.read(), "text/html; charset=utf-8")
                except FileNotFoundError:
                    self._json({"error": "explorer not found"}, 404)
                return
            if path == "/api/head":
                self._json(NET.head()); return
            if path == "/api/chain":
                self._json(NET.chain_view()); return
            if path == "/api/stewards":
                self._json(NET.stewards_view()); return
            if path == "/api/supply":
                self._json(NET.supply_view()); return
            if path.startswith("/api/balance/"):
                addr = path.rsplit("/", 1)[-1]
                a = NET.chain.state.account(addr)
                h = NET.chain.height
                self._json({"address": addr, "balance_crn": a.balance / PEBBLES_PER_CRN,
                            "spendable_crn": NET.chain.state.spendable_of(addr, h) / PEBBLES_PER_CRN,
                            "locked_crn": NET.chain.state.locked_of(addr, h) / PEBBLES_PER_CRN,
                            "stake_crn": a.stake / PEBBLES_PER_CRN, "nonce": a.nonce}); return
        self._json({"error": "not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            self._json({"error": "bad json"}, 400); return
        if self.path == "/api/tx":
            with NET.lock:
                try:
                    tx = txmod.Transaction.from_dict(data)
                    ok, info = NET.chain.submit(tx)
                    self._json({"ok": ok, "info": info}, 200 if ok else 400)
                except Exception as e:
                    self._json({"ok": False, "error": str(e)}, 400)
            return
        if self.path == "/api/faucet":
            with NET.lock:
                ok, info = NET.faucet_send(data.get("address", ""),
                                           float(data.get("amount_crn", 100)))
                self._json({"ok": ok, "info": info}, 200 if ok else 400)
            return
        self._json({"error": "not found"}, 404)


def main() -> None:
    miner = threading.Thread(target=NET.mine_loop, daemon=True)
    miner.start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Cairn dev node running at http://{HOST}:{PORT}")
    print(f"Open that URL in a browser to watch the chain grow. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        NET._stop = True
        print("\nstopped.")


if __name__ == "__main__":
    main()
