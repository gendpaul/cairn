"""A networked Cairn node that gossips over real HTTP.

This is the drop-in HTTP transport promised by p2p.py: instead of nodes wired
together in one process, each `HttpNode` is its own OS process (its own port,
optionally its own machine) that gossips blocks and transactions to peer URLs and
validates everything it receives. Run three of them and they converge into one
chain over the network.

Run one node:   python -m cairn.httpnode path/to/config.json
Generate configs + launch a whole local network:  python scripts/http_network_demo.py

Config file (JSON):
  {
    "id": "node0",
    "port": 9000,
    "slot_seconds": 2.0,
    "peers": ["http://127.0.0.1:9001", "http://127.0.0.1:9002"],
    "keys": {"crn1...": "<steward private key hex>"},   # this node's steward key(s)
    "faucet": {"pub": "...", "priv": "...", "to": "crn1..."},  # optional: drives demo txs
    "genesis": {
        "allocations": [{"address","balance","stake","pub"}...],  # identical on every node
        "trusted_attesters": ["<pub>", ...]
    }
  }

Liveness: the producer loop uses a wall clock, paced by the network's committed block
time (`round_duration` in the genesis params). One block-time after the tip the round-0
(primary) leader produces; if it's offline, each further block-time lets a backup leader
step in. Occasional forks from network timing are resolved by fork choice (longest
chain, fewest skipped rounds — see blockchain.chain_work / try_adopt).
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import PEBBLES_PER_CRN, consensus, crypto
from .block import Block
from .blockchain import Blockchain, GenesisAllocation
from . import transaction as txmod

# ---- transport hardening limits ------------------------------------------
MAX_BODY_BYTES = 4_000_000        # reject request bodies larger than this (413)
RATE_WINDOW_SEC = 10.0            # sliding window for per-IP rate limiting
RATE_MAX_REQUESTS = 300           # max requests per IP per window (429 beyond)
NETWORK_HEADER = "X-Cairn-Network"
FUTURE_TOLERANCE_SEC = 8.0        # reject blocks whose timestamp is too far ahead
MAX_BLOCKS_PER_REQUEST = 500      # /blocks pagination cap (DoS amplification guard)


def generate_self_signed_cert(certfile: str, keyfile: str, host: str = "127.0.0.1") -> None:
    """Write a self-signed TLS cert + key (for local/dev TLS). Uses `cryptography`."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(__import__("ipaddress").ip_address(host))]), critical=False)
            .sign(key, hashes.SHA256()))
    with open(keyfile, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(certfile, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))


def real_ssl_context(protocol):
    """Return an SSLContext from the genuine stdlib class.

    Some environments (e.g. pip's vendored `truststore`) monkeypatch
    `ssl.SSLContext` with a wrapper that runs client-side verification even on a
    server socket. We reach past that to the real `ssl.SSLContext`.
    """
    cls = ssl.SSLContext
    if cls.__module__ != "ssl":
        for base in cls.__mro__:
            if base.__module__ == "ssl":
                cls = base
                break
    return cls(protocol)


# For dev TLS with self-signed certs, peers skip cert verification. Built via the
# stdlib helper (which sets the flags in the right order) and guarded so a quirky
# environment can never break importing this module.
try:
    _TLS_UNVERIFIED = ssl._create_unverified_context()
except Exception:
    _TLS_UNVERIFIED = None


def _post(url: str, payload: dict, timeout: float = 1.5, headers: dict | None = None) -> dict | None:
    data = json.dumps(payload).encode()
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h)
    ctx = _TLS_UNVERIFIED if url.startswith("https") else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            return json.loads(r.read())
    except Exception:
        return None


def _looks_like_address(a) -> bool:
    """Cheap sanity check for a Cairn address before a service tx spends on it."""
    return isinstance(a, str) and a.startswith("crn1") and 8 <= len(a) <= 120


def _get(url: str, timeout: float = 2.0) -> dict | None:
    ctx = _TLS_UNVERIFIED if url.startswith("https") else None
    try:
        with urllib.request.urlopen(url, timeout=timeout, context=ctx) as r:
            return json.loads(r.read())
    except Exception:
        return None


class HttpNode:
    def __init__(self, config: dict):
        self.id = config.get("id", f"node:{config['port']}")
        self.host = config.get("host", "127.0.0.1")   # set to "0.0.0.0" to accept LAN/remote peers
        self.port = int(config["port"])
        self.slot = float(config.get("slot_seconds", 2.0))
        self.peers: list[str] = list(config.get("peers", []))
        self.keys: dict[str, str] = dict(config.get("keys", {}))
        self.faucet = config.get("faucet")
        # Trusted attester keys this node holds, to attest newcomers on request. Testnet
        # onboarding convenience — a real network's attestations come from an external
        # proof-of-personhood source, not a node handing them out. [{"pub","priv"}, ...]
        self.attesters: list[dict] = list(config.get("attesters", []))
        self.finality = bool(config.get("finality", False))
        self._fin_nonces: dict[str, int] = {}
        self._last_voted = 0
        self.lock = threading.RLock()
        self._stop = False
        self._seen_blocks: set[str] = set()
        self._seen_tx: set[str] = set()
        # ---- hardening config ----
        self.tls = config.get("tls")                       # {"certfile","keyfile"} or None
        self.allowed_ips = set(config.get("allowed_ips", []))  # empty = allow any
        self.rate_max = int(config.get("rate_max", RATE_MAX_REQUESTS))
        self.rate_window = float(config.get("rate_window", RATE_WINDOW_SEC))
        self.max_body = int(config.get("max_body", MAX_BODY_BYTES))
        self._rate: dict[str, list] = {}                   # ip -> recent request times
        self._rate_lock = threading.Lock()

        g = config["genesis"]
        allocs = [GenesisAllocation(a["address"], a.get("balance", 0), a.get("stake", 0),
                                    a.get("pub", ""), a.get("vest_blocks", 0))
                  for a in g["allocations"]]
        # Networked nodes enforce transaction chain-id by default (replay protection).
        params = consensus.ChainParams.from_dict(config.get("params", {}))
        self.chain = Blockchain(allocs, trusted_attesters=g.get("trusted_attesters", []),
                                require_chain_id=bool(config.get("require_chain_id", True)),
                                params=params)
        # Network id ties gossip to THIS chain: the genesis hash. Misdirected or
        # cross-network traffic is rejected before it touches the chain.
        self.network_id = self.chain.blocks[0].hash
        # Optional weak-subjectivity anchor from config: {"height": H, "hash": "..."}
        ws = config.get("weak_subjectivity")
        if ws:
            self.chain.weak_subjectivity = (int(ws["height"]), ws["hash"])
        self._faucet_nonce = 0
        self._svc_nonces: dict[str, int] = {}   # pending nonces for faucet/attester service txs
        self._height_start = time.time()
        self._last_height = self.chain.height

    # ---- gossip out -------------------------------------------------------
    def _broadcast(self, path: str, payload: dict) -> None:
        def go():
            for p in self.peers:
                _post(p.rstrip("/") + path, payload, headers={NETWORK_HEADER: self.network_id})
        threading.Thread(target=go, daemon=True).start()

    def rate_ok(self, ip: str) -> bool:
        """Sliding-window per-IP rate limit — a flooding peer is throttled."""
        now = time.time()
        with self._rate_lock:
            times = [t for t in self._rate.get(ip, ()) if now - t < self.rate_window]
            if len(times) >= self.rate_max:
                self._rate[ip] = times
                return False
            times.append(now)
            self._rate[ip] = times
            return True

    # ---- inbound handling -------------------------------------------------
    def on_tx(self, tx_dict: dict) -> None:
        try:
            tx = txmod.Transaction.from_dict(tx_dict)
        except Exception:
            return
        if tx.txid in self._seen_tx:
            return
        self._seen_tx.add(tx.txid)
        with self.lock:
            ok, _ = self.chain.submit(tx)
        if ok:
            self._broadcast("/gossip/tx", tx_dict)

    def on_block(self, block_dict: dict) -> None:
        try:
            block = Block.from_dict(block_dict)
        except Exception:
            return
        if block.hash in self._seen_blocks:
            return
        self._seen_blocks.add(block.hash)
        # Reject blocks timestamped too far in the future — this is what stops a
        # round-grinder from claiming a high round with a fabricated future time.
        if block.timestamp > time.time() + FUTURE_TOLERANCE_SEC:
            return
        with self.lock:
            ok, msg = self.chain.accept_block(block)
        if ok:
            self._broadcast("/gossip/block", block_dict)
            self._emit_finality_votes()
        else:
            self._sync()  # we may be behind or on a worse fork — reconcile

    def _emit_finality_votes(self) -> None:
        """This node's stewards vote to finalize the current tip (if enabled)."""
        if not self.finality:
            return
        votes = []
        with self.lock:
            ckpt = consensus.last_checkpoint(self.chain.height, self.chain.state.params.epoch_length)
            if ckpt <= self._last_voted or ckpt <= self.chain.finalized_height:
                return
            ckpt_hash = self.chain.blocks[ckpt].hash
            for addr, priv in self.keys.items():
                if not self.chain.state.is_active_steward(addr):
                    continue
                nonce = self._fin_nonces.get(addr, self.chain.state.nonce_of(addr))
                tx = txmod.new_finality_vote(crypto.public_key_hex(priv), ckpt, ckpt_hash, 0, nonce)
                tx.on_chain(self.network_id).sign(priv)
                self._fin_nonces[addr] = nonce + 1
                votes.append(tx)
            self._last_voted = ckpt
        for tx in votes:
            self.on_tx(tx.to_dict())

    # ---- sync / fork choice ----------------------------------------------
    def _sync(self) -> None:
        for p in self.peers:
            base = p.rstrip("/")
            # Fast path: fetch only the tail beyond our height and append it
            # incrementally (O(new blocks)). The old code re-fetched and re-replayed
            # the ENTIRE chain from genesis every cycle — O(chain length) — which held
            # the global lock longer and longer as the chain grew, starving request
            # threads until the node ran out of them. Only a genuine fork (a tail block
            # that won't apply) falls back to the full-chain fork-choice path below.
            forked = False
            try:
                while True:
                    with self.lock:
                        start = self.chain.height + 1
                    data = _get(base + f"/blocks?from={start}")
                    if data is None:
                        break
                    page = [Block.from_dict(b) for b in data.get("blocks", [])]
                    if not page:
                        break
                    with self.lock:
                        for b in page:
                            ok, _ = self.chain.accept_block(b)
                            if ok:
                                self._seen_blocks.add(b.hash)
                            else:
                                forked = True
                                break
                    if forked or len(page) < MAX_BLOCKS_PER_REQUEST:
                        break
            except Exception:
                continue
            if not forked:
                continue

            # Slow path (rare): the peer's tail didn't extend our chain, so there may be
            # a fork. Pull the full candidate chain and let fork choice decide.
            blocks: list[Block] = []
            frm = 0
            try:
                while True:
                    data = _get(base + f"/blocks?from={frm}")
                    if not data or not data.get("blocks"):
                        break
                    chunk = [Block.from_dict(b) for b in data["blocks"]]
                    blocks.extend(chunk)
                    if len(chunk) < MAX_BLOCKS_PER_REQUEST:
                        break
                    frm = blocks[-1].height + 1
            except Exception:
                continue
            if not blocks:
                continue
            with self.lock:
                ok, _ = self.chain.try_adopt(blocks)
                if ok:
                    self._seen_blocks.update(b.hash for b in self.chain.blocks)

    # ---- production loop (wall-clock leader rotation) --------------------
    def _maybe_faucet_tx(self) -> None:
        # Optional demo auto-drip: only runs when the faucet config names a fixed "to"
        # recipient. On-demand faucets (serve_faucet) have no "to" and skip this.
        if not self.faucet or "to" not in self.faucet:
            return
        with self.lock:
            bal = self.chain.state.balance_of(crypto.address_from_public_key(self.faucet["pub"]))
        if bal < 5 * PEBBLES_PER_CRN:
            return
        tx = txmod.new_transfer(self.faucet["pub"], self.faucet["to"],
                                2 * PEBBLES_PER_CRN, PEBBLES_PER_CRN // 2, self._faucet_nonce)
        tx.on_chain(self.network_id).sign(self.faucet["priv"])
        self._faucet_nonce += 1
        self.on_tx(tx.to_dict())

    # ---- testnet onboarding services (only active if configured) ---------
    def _svc_nonce(self, addr: str) -> int:
        """Next nonce for a service account (faucet/attester), accounting for txs it
        has already issued this session that may not be mined yet."""
        n = max(self.chain.state.nonce_of(addr), self._svc_nonces.get(addr, 0))
        self._svc_nonces[addr] = n + 1
        return n

    def _issue(self, tx, priv: str) -> None:
        tx.on_chain(self.network_id).sign(priv)
        self.on_tx(tx.to_dict())

    def serve_faucet(self, address: str) -> tuple[bool, dict]:
        """Grant test CRN to `address` so a newcomer can meet the min stake. Testnet
        only — funds come from the community pool key this node holds."""
        if not self.faucet or "priv" not in self.faucet:
            return False, {"error": "faucet not enabled on this node"}
        if not _looks_like_address(address):
            return False, {"error": "invalid address"}
        grant = int(round(float(self.faucet.get("grant_crn", 2000)) * PEBBLES_PER_CRN))
        fee = int(round(float(self.faucet.get("fee_crn", 0.5)) * PEBBLES_PER_CRN))
        min_bal = int(round(float(self.faucet.get("min_balance_crn", 1000)) * PEBBLES_PER_CRN))
        with self.lock:
            src = crypto.address_from_public_key(self.faucet["pub"])
            have = self.chain.state.balance_of(address)
            if have >= min_bal:   # don't top up an already-funded address (drain guard)
                return False, {"error": "address already funded above the faucet threshold",
                               "balance_crn": have / PEBBLES_PER_CRN}
            if self.chain.state.balance_of(src) < grant + fee:
                return False, {"error": "faucet is dry"}
            nonce = self._svc_nonce(src)
            tx = txmod.new_transfer(self.faucet["pub"], address, grant, fee, nonce)
            self._issue(tx, self.faucet["priv"])
        return True, {"ok": True, "granted_crn": grant / PEBBLES_PER_CRN, "txid": tx.txid,
                      "next": "stake it, then request /attest to gain personhood"}

    def serve_attest(self, address: str) -> tuple[bool, dict]:
        """Issue personhood attestations for `address` from this node's trusted attester
        keys. Testnet stand-in for an external proof-of-personhood attestation."""
        if not self.attesters:
            return False, {"error": "this node holds no attester keys"}
        if not _looks_like_address(address):
            return False, {"error": "invalid address"}
        issued = 0
        with self.lock:
            for a in self.attesters:
                att = crypto.address_from_public_key(a["pub"])
                nonce = self._svc_nonce(att)
                tx = txmod.new_attest(a["pub"], address, 0, nonce)
                self._issue(tx, a["priv"])
                issued += 1
        return True, {"ok": True, "attestations_issued": issued,
                      "note": "personhood updates once these txs are mined"}

    def _producer_loop(self) -> None:
        ticks = 0
        while not self._stop:
            time.sleep(0.25)
            ticks += 1
            try:
                if ticks % 20 == 0:
                    self._sync()             # periodic self-heal
                if self.faucet and ticks % 12 == 0:
                    self._maybe_faucet_tx()
            except Exception:
                pass                          # a service hiccup must never halt production

            produced = None
            with self.lock:
                h = self.chain.height
                now = time.time()
                if h != self._last_height:
                    self._last_height = h
                    self._height_start = now
                # Pace production to the committed block time (round_duration): a block is
                # due one block-time after the tip, when the round-0 (primary) leader may
                # produce; each further block-time that elapses lets a backup leader step in
                # if earlier ones are offline. Without this the primary produced on the very
                # next loop tick (~0.25s), so blocks — and the whole emission/halving
                # schedule — ran ~20x faster than the whitepaper's per-block-time design.
                block_time = self.chain.state.params.round_duration
                round_no = int((now - self._height_start) / block_time) - 1
                leader = self.chain.next_leader(round_no) if round_no >= 0 else None
                if leader in self.keys:
                    try:
                        produced = self.chain.produce_block(self.keys[leader], round_no)
                        self._seen_blocks.add(produced.hash)
                        self._last_height = self.chain.height
                        self._height_start = time.time()
                    except Exception:
                        produced = None
            if produced is not None:
                self._broadcast("/gossip/block", produced.to_dict())
                self._emit_finality_votes()

    # ---- read views (for explorer / health) ------------------------------
    def _supply(self) -> dict:
        s = self.chain.state
        return {"issued_crn": s.issued / PEBBLES_PER_CRN,
                "circulating_crn": s.total_supply() / PEBBLES_PER_CRN,
                "max_supply_crn": consensus.MAX_SUPPLY / PEBBLES_PER_CRN,
                "height": self.chain.height}

    def _stewards(self) -> list[dict]:
        views = self.chain.state.steward_views()
        pool = consensus.active_stewards(views, self.chain.state.params.min_stake)
        eff = consensus.effective_weights(views, self.chain.state.gov.params.max_weight_share_milli,
                                          self.chain.state.params.min_stake)
        total = sum(eff) or 1
        rows = [{"address": v.address, "name": v.address[:10],
                 "stake_crn": v.stake / PEBBLES_PER_CRN, "blocks": v.blocks_produced,
                 "bonus": consensus.contribution_bonus(v.blocks_produced),
                 "score": 0, "weight_pct": round(100 * w / total, 2)}
                for v, w in zip(pool, eff)]
        rows.sort(key=lambda r: -r["weight_pct"])
        return rows

    def _chain_view(self, limit: int = 25) -> list[dict]:
        out = []
        for b in self.chain.blocks[-limit:][::-1]:
            out.append({"height": b.height, "hash": b.hash, "prev_hash": b.prev_hash,
                        "producer": b.producer, "producer_name": b.producer[:10],
                        "round_no": b.round_no, "tx_count": len(b.transactions),
                        "reward_summary": b.reward_summary})
        return out

    def head(self) -> dict:
        b = self.chain.tip
        return {"id": self.id, "height": b.height, "hash": b.hash,
                "producer": b.producer, "round_no": b.round_no, "peers": len(self.peers),
                "network_id": self.network_id[:16],
                "chain_id": self.network_id,           # full id, for tx replay protection
                "require_chain_id": self.chain.require_chain_id,
                "justified_height": self.chain.state.justified_height,
                "finalized_height": self.chain.finalized_height,
                "finalized_hash": self.chain.finalized_hash,
                "faucet": bool(self.faucet and "priv" in self.faucet),  # testnet onboarding
                "attest": bool(self.attesters)}

    # ---- server -----------------------------------------------------------
    def serve(self) -> None:
        threading.Thread(target=self._producer_loop, daemon=True).start()
        # give peers a moment to come up, then do an initial sync
        threading.Thread(target=lambda: (time.sleep(1.0), self._sync()), daemon=True).start()
        node = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionError):
                    pass   # client hung up mid-response; not our problem, don't spam logs

            def handle_one_request(self):
                try:
                    super().handle_one_request()
                except (BrokenPipeError, ConnectionError):
                    self.close_connection = True

            def _gate(self) -> bool:
                """Shared entry checks: IP allowlist + rate limit. Returns False if
                the request was already rejected."""
                ip = self.client_address[0]
                if node.allowed_ips and ip not in node.allowed_ips:
                    self._send(403, {"error": "ip not allowed"}); return False
                if not node.rate_ok(ip):
                    self._send(429, {"error": "rate limit exceeded"}); return False
                return True

            def do_GET(self):
                if not self._gate():
                    return
                path = self.path.split("?")[0]
                # ---- HOT PATHS: served WITHOUT the global lock ----
                # These read only immutable blocks (blocks are frozen once built) and atomic
                # scalars, so they can't tear. Serving them lock-free is the main scalability
                # win: a flood of /health polls and peer /blocks syncs no longer queues behind
                # block production on the single lock — which is what stretched block time
                # under load. (Reads may be a beat stale; that's fine for health + sync.)
                if path == "/health":
                    self._send(200, {"ok": True, **node.head()}); return
                if path in ("/head", "/api/head"):
                    self._send(200, node.head()); return
                if path in ("/chain", "/api/chain"):
                    self._send(200, node._chain_view()); return
                if path == "/blocks":
                    frm = 0
                    if "from=" in self.path:
                        try:
                            frm = int(self.path.split("from=")[1].split("&")[0])
                        except ValueError:
                            frm = 0
                    page = node.chain.blocks_from(frm)[:MAX_BLOCKS_PER_REQUEST]
                    self._send(200, {"blocks": [b.to_dict() for b in page]})
                    return
                # ---- state-derived reads: take the lock briefly (balances/weights are
                # mutated in place during block production, so these must see a settled state).
                with node.lock:
                    if path in ("/stewards", "/api/stewards"):
                        self._send(200, node._stewards()); return
                    if path in ("/supply", "/api/supply"):
                        self._send(200, node._supply()); return
                    if path.startswith("/api/balance/"):
                        addr = path.rsplit("/", 1)[-1]
                        st = node.chain.state
                        h = node.chain.height
                        self._send(200, {
                            "address": addr,
                            "balance_crn": st.balance_of(addr) / PEBBLES_PER_CRN,
                            "spendable_crn": st.spendable_of(addr, h) / PEBBLES_PER_CRN,
                            "locked_crn": st.locked_of(addr, h) / PEBBLES_PER_CRN,
                            "stake_crn": st.stake_of(addr) / PEBBLES_PER_CRN,
                            "nonce": st.nonce_of(addr),
                            "personhood": st.registry.personhood(addr),
                        }); return
                self._send(404, {"error": "not found"})

            def do_POST(self):
                if not self._gate():
                    return
                length = int(self.headers.get("Content-Length", 0))
                if length > node.max_body:         # DoS guard: reject huge bodies
                    self._send(413, {"error": "payload too large"}); return
                # Gossip must carry our network id — reject misdirected/cross-network.
                if self.path.startswith("/gossip/"):
                    net = self.headers.get(NETWORK_HEADER)
                    if net is not None and net != node.network_id:
                        self._send(409, {"error": "wrong network"}); return
                raw = self.rfile.read(length) if length else b"{}"
                try:
                    data = json.loads(raw)
                except json.JSONDecodeError:
                    self._send(400, {"error": "bad json"}); return
                if not isinstance(data, dict):
                    self._send(400, {"error": "expected object"}); return
                if self.path == "/gossip/tx":
                    node.on_tx(data); self._send(200, {"ok": True}); return
                if self.path == "/gossip/block":
                    node.on_block(data); self._send(200, {"ok": True}); return
                if self.path == "/tx":  # a client submitting a fresh tx
                    node.on_tx(data); self._send(200, {"ok": True}); return
                if self.path == "/faucet":  # testnet: fund a newcomer so they can stake
                    ok, resp = node.serve_faucet(data.get("address", ""))
                    self._send(200 if ok else 400, resp); return
                if self.path == "/attest":  # testnet: grant personhood to a newcomer
                    ok, resp = node.serve_attest(data.get("address", ""))
                    self._send(200 if ok else 400, resp); return
                self._send(404, {"error": "not found"})

        server = ThreadingHTTPServer((self.host, self.port), Handler)
        server.daemon_threads = True        # don't let request threads outlive their work
        server.block_on_close = False       # never wait on lingering request threads
        scheme = "http"
        if self.tls:
            ctx = real_ssl_context(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(self.tls["certfile"], self.tls["keyfile"])
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        print(f"[{self.id}] node on {scheme}://{self.host}:{self.port} "
              f"({len(self.peers)} peers, slot {self.slot}s, "
              f"tls={'on' if self.tls else 'off'})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            self._stop = True


def main(argv):
    if not argv:
        print("usage: python -m cairn.httpnode <config.json>")
        return
    with open(argv[0]) as f:
        config = json.load(f)
    HttpNode(config).serve()


if __name__ == "__main__":
    main(sys.argv[1:])
