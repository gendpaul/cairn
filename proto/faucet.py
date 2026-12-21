"""
proto.faucet: a faucet for a Cairn TEST network. It hands out a fixed grant of test CRN to an address.

*** TESTNET ONLY: test CRN has NO value, and a testnet balance gives no claim to any future CRN. ***

The faucet is a separate service, not part of consensus. It holds an encrypted wallet keystore (the
faucet account, funded like any other account), reads that account from its own node's database, and
delivers each grant over the wallet's encrypted, authenticated connection (proto.wallet.submit_open).

Run:   CAIRN_FAUCET_PW=... python -m proto.faucet <config.json>

config.json (all amounts in pebbles; 1 CRN = 100,000,000 pebbles):
  {"keystore": "faucet.keystore.json",   "node_db": "node.db",
   "node": ["127.0.0.1", 7200],          "net": "cairn-testnet-x",   "node_id": null,
   "listen": ["127.0.0.1", 8780],        "allow_origin": "https://example.org",
   "grant": 10000000000, "fee": "min",   "pow_bits": 18,
   "per_address_s": 86400, "per_ip_s": 86400, "per_hour": 60, "reserve": 0,
   "state": "faucet.state.json",         "trust_proxy": false}

HTTP API (JSON):
  GET  /faucet/info       network, grant, puzzle difficulty, whether grants are available
  POST /faucet/challenge  a fresh puzzle: {"challenge": c, "bits": b}
  POST /faucet/claim      {"address": a, "challenge": c, "solution": s}

Spam guard: the requester's browser must find `solution` such that SHA-256(c ":" a ":" s) starts with
`bits` zero bits (about 2^bits hashes, a few seconds). The puzzle is bound to the address, expires,
and is accepted once. It is a cost on each request, not a way of earning CRN. Limits on top: one grant
per address and per IP address per period, a cap per hour, and a stop when the faucet runs low.

"fee": "min" (the default) pays the default minimum fee that nodes relay (proto.mempool); a number sets
the fee in pebbles. If the faucet's node requires more, grants fail with a message saying so.

"node_id": the identity the faucet's node must prove in the handshake (its address, as `cairn_node
status` shows it under "node"). Without it (null) any node answering at "node" is accepted: it receives
the signed grants and could drop them (it cannot change them). The faucet says so when it starts; set
it whenever the node is not on the same machine. Written in small letters (capitals are lowered; an
invalid address is refused at start).
"""
from __future__ import annotations
import asyncio, getpass, hashlib, hmac, ipaddress, json, os, re, sqlite3, sys, threading, time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import codec
from . import wallet
from .consensus_min import Tx, sign_tx
from .txmodel import ACCT

from .crypto_core import parse_address, AddressError   # checksummed (Bech32m) addresses
MAX_BODY = 2048
RESUBMIT_AFTER = 30.0     # s: a pending grant the chain has not taken by then is sent again
CHALLENGE_TTL = 300       # s

DEFAULTS = {"node": ["127.0.0.1", 7200], "net": None, "node_id": None, "listen": ["127.0.0.1", 8780],
            "allow_origin": None, "grant": 100 * 10**8, "fee": "min", "pow_bits": 18,
            "per_address_s": 86400, "per_ip_s": 86400, "per_hour": 60, "reserve": 0,
            "state": "faucet.state.json", "trust_proxy": False}


def leading_zero_bits(b: bytes) -> int:
    n = 0
    for x in b:
        if x == 0: n += 8; continue
        return n + 8 - x.bit_length()
    return n


def puzzle_ok(challenge: str, address: str, solution: str, bits: int) -> bool:
    if not isinstance(solution, str) or not (0 < len(solution) <= 32): return False
    return leading_zero_bits(hashlib.sha256(f"{challenge}:{address}:{solution}".encode()).digest()) >= bits


def solve(challenge: str, address: str, bits: int) -> str:
    """Reference solver (tests and command-line users); the website does the same in the browser."""
    i = 0
    while not puzzle_ok(challenge, address, str(i), bits): i += 1
    return str(i)


def requester(ip: str) -> str:
    """The unit the per-IP limit counts: one IPv4 address, or one IPv6 /64 (what one subscriber usually holds)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 6:
        if a.ipv4_mapped is not None: return str(a.ipv4_mapped)
        return str(ipaddress.ip_network(f"{a}/64", strict=False))
    return str(a)


class Refused(Exception):
    def __init__(self, status, msg, retry_after=None):
        super().__init__(msg); self.status = status; self.retry_after = retry_after


class ChainView:
    """Read-only view of the faucet node's database: just what the faucet needs."""
    def __init__(self, path):
        self.path = path
        from .node import Node
        n = Node(path, {}, wallet.reg)                   # once, for the chain id (fixed at genesis)
        try:
            self.chain_id = n.chain_id
        finally:
            n.close()

    def _q(self, sql, args=()):
        db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5)
        try:
            return db.execute(sql, args).fetchone()
        finally:
            db.close()

    def account(self, addr) -> dict:
        r = self._q("SELECT value FROM leaves WHERE key=?", (ACCT + addr.encode(),))
        return codec.decode(r[0]) if r else {"bal": 0, "nonce": 0, "stake": 0}

    def height(self) -> int:
        r = self._q("SELECT v FROM meta WHERE k='height'")
        return codec.decode(r[0]) if r else 0


class Faucet:
    def __init__(self, cfg: dict, sk: bytes, keystore: dict, chain: ChainView, clock=time.time, submit=None):
        self.cfg = dict(DEFAULTS, **cfg); self.sk = sk; self.chain = chain; self.clock = clock
        if self.cfg["fee"] == "min":                     # the default minimum fee nodes relay
            from .mempool import DEFAULT_MIN_FEE_PER_BYTE, suite_min_fee
            self.cfg["fee"] = suite_min_fee(wallet.reg, wallet.SUITE, DEFAULT_MIN_FEE_PER_BYTE)
        if type(self.cfg["fee"]) is not int or self.cfg["fee"] < 0:
            raise ValueError('faucet config: "fee" must be "min" or a whole number of pebbles')
        if self.cfg["node_id"] is not None:              # X-5: the spelling the handshake proves
            try: self.cfg["node_id"] = wallet.canonical_node_id(self.cfg["node_id"])
            except ValueError as e: raise ValueError(f'faucet config: "node_id": {e}')
        self.addr = keystore["address"]; self.pk = bytes.fromhex(keystore["pubkey"])
        self.secret = os.urandom(32)                     # challenges die with a restart, by design
        self.lock = threading.Lock()
        self.used = {}                                   # challenge -> expiry (accepted once)
        self.pending = {}                                # nonce -> [signed tx, time last sent]
        self.hour = deque()                              # times of recent grants
        self.by_addr, self.by_ip = {}, {}                # last grant time
        self._submit = submit or self._submit_tls
        self._load()

    # ---- persistence of the rate limits (a restart must not reset them) ----
    def _load(self):
        try:
            with open(self.cfg["state"]) as f: d = json.load(f)
            self.by_addr = {k: float(v) for k, v in d.get("addr", {}).items()}
            self.by_ip = {k: float(v) for k, v in d.get("ip", {}).items()}
            self.hour = deque(sorted(float(t) for t in d.get("hour", [])))
        except (OSError, ValueError, AttributeError):
            pass

    def _save(self):
        now = self.clock()
        d = {"addr": {k: v for k, v in self.by_addr.items() if now - v < self.cfg["per_address_s"]},
             "ip": {k: v for k, v in self.by_ip.items() if now - v < self.cfg["per_ip_s"]},
             "hour": [t for t in self.hour if now - t < 3600]}
        tmp = self.cfg["state"] + ".tmp"
        with open(tmp, "w") as f: json.dump(d, f)
        os.replace(tmp, self.cfg["state"])

    # ---- puzzles ----
    def challenge(self) -> dict:
        exp = int(self.clock()) + CHALLENGE_TTL; r = os.urandom(12).hex()
        mac = hmac.new(self.secret, f"{exp}.{r}".encode(), "sha256").hexdigest()[:32]
        return {"challenge": f"{exp}.{r}.{mac}", "bits": self.cfg["pow_bits"], "expires": exp}

    def _check_challenge(self, c, address, solution):
        try:
            exp, r, mac = c.split(".")
            exp = int(exp)
        except (AttributeError, ValueError):
            raise Refused(400, "malformed puzzle")
        good = hmac.new(self.secret, f"{exp}.{r}".encode(), "sha256").hexdigest()[:32]
        if not hmac.compare_digest(mac, good): raise Refused(400, "unknown puzzle (the faucet may have restarted)")
        now = self.clock()
        if exp < now: raise Refused(400, "puzzle expired: request a new one")
        if c in self.used: raise Refused(400, "puzzle already used")
        if not puzzle_ok(c, address, solution, self.cfg["pow_bits"]): raise Refused(400, "puzzle not solved")
        for k in [k for k, e in self.used.items() if e < now]: del self.used[k]
        self.used[c] = exp

    # ---- grants ----
    def _submit_tls(self, tx):
        host, port = self.cfg["node"]
        from .transport import chain_tag                   # V-105: the node must be on the faucet's chain
        return asyncio.run(wallet.submit_open(tx, host, port, self.cfg["net"], self.cfg["node_id"],
                                              chain_id=chain_tag(self.chain.chain_id)))

    def _send(self, tx):
        try:
            self._submit(tx)
        except wallet.SubmitError as e:
            raise Refused(503, f"the faucet's node is unreachable: {e}")
        except (OSError, ValueError) as e:
            raise Refused(503, f"the faucet's node is unreachable ({e.__class__.__name__})")

    def _settle_pending(self, now):
        """Forget grants the chain has taken; send again any the chain has not taken for a while."""
        on_chain = self.chain.account(self.addr)
        for n in [n for n in self.pending if n <= on_chain["nonce"]]: del self.pending[n]
        if self.pending and min(self.pending) == on_chain["nonce"] + 1 \
                and now - min(p[1] for p in self.pending.values()) > RESUBMIT_AFTER:
            for n in sorted(self.pending):
                self._send(self.pending[n][0]); self.pending[n][1] = now
        return on_chain

    def info(self) -> dict:
        with self.lock:
            acct = self.chain.account(self.addr)
            spendable = acct["bal"] - sum(p[0].amount + p[0].fee for p in self.pending.values())
            c = self.cfg
            return {"testnet": True, "network": c["net"], "grant": c["grant"], "fee": c["fee"],
                    "bits": c["pow_bits"], "per_address_s": c["per_address_s"], "per_ip_s": c["per_ip_s"],
                    "available": spendable - c["reserve"] >= c["grant"] + c["fee"],
                    "height": self.chain.height(),
                    "notice": "Test CRN has no value and gives no claim to any future CRN."}

    def claim(self, address, challenge, solution, ip) -> dict:
        try:
            suite, _h = parse_address(address)
        except AddressError as e:
            raise Refused(400, f"not a Cairn address: {e}")
        if suite != wallet.SUITE or address != address.lower():
            raise Refused(400, "not a Cairn address: use the address exactly as your wallet shows it")
        if address == self.addr: raise Refused(400, "that is the faucet's own address")
        c = self.cfg; ip = requester(ip)
        with self.lock:
            now = self.clock()
            for who, table, period in ((address, self.by_addr, c["per_address_s"]), (ip, self.by_ip, c["per_ip_s"])):
                last = table.get(who)
                if last is not None and now - last < period:
                    raise Refused(429, "already granted recently; try again later", int(period - (now - last)) + 1)
            while self.hour and now - self.hour[0] >= 3600: self.hour.popleft()
            if len(self.hour) >= c["per_hour"]:
                raise Refused(429, "the faucet's hourly limit is reached; try again later",
                              int(3600 - (now - self.hour[0])) + 1)
            self._check_challenge(challenge, address, solution)   # only after the cheap checks
            acct = self._settle_pending(now)
            spendable = acct["bal"] - sum(p[0].amount + p[0].fee for p in self.pending.values())
            if spendable - c["reserve"] < c["grant"] + c["fee"]:
                raise Refused(503, "the faucet is empty for now")
            nonce = max([acct["nonce"]] + list(self.pending)) + 1
            tx = sign_tx(wallet.reg, Tx(self.addr, address, c["grant"], nonce, c["fee"], wallet.SUITE, self.pk),
                         self.sk, self.chain.chain_id)
            self._send(tx)
            self.pending[nonce] = [tx, now]
            self.by_addr[address] = now; self.by_ip[ip] = now; self.hour.append(now)
            self._save()
            return {"ok": True, "to": address, "amount": c["grant"], "network": c["net"],
                    "notice": "Sent. It appears in your balance once a block includes it (usually seconds)."}


def make_handler(f: Faucet):
    origin = f.cfg["allow_origin"]

    class H(BaseHTTPRequestHandler):
        server_version = "cairn-faucet"; sys_version = ""
        timeout = 10                                     # V-096: s per socket read/write (no slow clients)

        def log_message(self, *a): pass                  # no access log: addresses and IPs stay out of logs

        def _reply(self, status, obj, retry_after=None):
            body = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin); self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Expose-Headers", "Retry-After")
            if retry_after: self.send_header("Retry-After", str(retry_after))
            self.end_headers(); self.wfile.write(body)

        def _ip(self):
            if f.cfg["trust_proxy"]:
                xff = self.headers.get("X-Forwarded-For", "")
                if xff: return xff.split(",")[-1].strip()
            return self.client_address[0]

        def do_OPTIONS(self):
            self.send_response(204)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST")
                self.send_header("Access-Control-Allow-Headers", "Content-Type")
                self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_GET(self):
            if self.path == "/faucet/info":
                try: return self._reply(200, f.info())
                except Exception: return self._reply(503, {"ok": False, "error": "faucet unavailable"})
            self._reply(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if not (0 <= n <= MAX_BODY): return self._reply(413, {"ok": False, "error": "request too large"})
            raw = self.rfile.read(n)
            if self.path == "/faucet/challenge":
                return self._reply(200, f.challenge())
            if self.path != "/faucet/claim": return self._reply(404, {"ok": False, "error": "not found"})
            try:
                m = json.loads(raw or b"{}")
                if not isinstance(m, dict): raise ValueError
            except ValueError:
                return self._reply(400, {"ok": False, "error": "send JSON: address, challenge, solution"})
            try:
                return self._reply(200, f.claim(m.get("address"), m.get("challenge"), m.get("solution"), self._ip()))
            except Refused as e:
                return self._reply(e.status, {"ok": False, "error": str(e)}, e.retry_after)
            except Exception:
                return self._reply(500, {"ok": False, "error": "internal error"})
    return H


class BoundedServer(ThreadingHTTPServer):
    """V-096: at most MAX_CONN requests at once; more are closed at once instead of each getting a
    thread (a few hundred idle connections used to tie up the faucet)."""
    MAX_CONN = 64
    daemon_threads = True

    def __init__(self, *a, **k):
        super().__init__(*a, **k); self._slots = threading.BoundedSemaphore(self.MAX_CONN)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request); return
        try: super().process_request(request, client_address)
        except BaseException:
            self._slots.release(); raise

    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request, client_address)
        finally: self._slots.release()


def serve(f: Faucet) -> ThreadingHTTPServer:
    host, port = f.cfg["listen"]
    return BoundedServer((host, int(port)), make_handler(f))


def main(argv):
    if len(argv) != 1: print(__doc__); sys.exit(1)
    with open(argv[0]) as fh: cfg = json.load(fh)
    ks = wallet._load(cfg["keystore"])            # address in the current (checksummed) form
    pw = os.environ.get("CAIRN_FAUCET_PW") or getpass.getpass("faucet keystore password: ")
    try:
        sk = wallet.unlock_sk(ks, pw)              # V-093: the key must match the file's public key
    except Exception:
        print("wrong password or corrupt keystore"); sys.exit(1)
    f = Faucet(cfg, sk, ks, ChainView(cfg["node_db"]))
    srv = serve(f)
    print("*** CAIRN TESTNET FAUCET: test CRN has NO value ***")
    print(f"faucet account {f.addr}; grant {f.cfg['grant']:,} peb; listening on {f.cfg['listen'][0]}:{f.cfg['listen'][1]}")
    if f.cfg["node_id"] is None:                     # X-7
        print(f"WARNING: \"node_id\" is not set: the identity of the node at {f.cfg['node'][0]}:{f.cfg['node'][1]} is "
              "NOT checked, so whatever answers there receives the grants (it cannot change them, but it could "
              "drop them). Set \"node_id\" to that node's identity (see docs/FAUCET.md)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main(sys.argv[1:])
