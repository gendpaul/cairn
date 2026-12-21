"""
proto.p2p — real TCP peer-to-peer networking (M-net), asyncio stdlib (no deps).

ISOLATED PROTOTYPE. Library choice: Python asyncio (stdlib) — no dependency, portable,
sufficient for a lean multi-node gossip network. (py-libp2p immature; ZeroMQ/Twisted add
install burden; the lean philosophy favors stdlib.) Documented in P2P_NETWORK_IMPLEMENTATION_REPORT.

Features: length-framed messages, handshake, block+tx gossip with dedup, per-peer rate
limiting + token bucket, malformed-message rejection, connection limits, automatic
reconnection to bootstrap peers (NO permanent founder bootstrap — any node can bootstrap),
and height-based catch-up. App-layer signatures (txs, blocks' txs) provide authentication.
"""
from __future__ import annotations
import asyncio, json, hashlib, time
from collections import deque
from .crypto_core import SuiteRegistry, is_consensus_suite, CONSENSUS_SUITE
from .consensus_min import Tx, Block, proposer_for, verify_tx
from .node import Node

MAX_MSG = 4 * 1024 * 1024          # 4 MiB cap -> malformed/oversized rejection
RATE_TOKENS = 200                  # msgs/sec per peer (token bucket)
MAX_PEERS = 32
MAX_INBOUND_PER_HOST = 16          # eclipse resistance: no single host may take > half the slots
                                   # (loose enough for many nodes behind one host, e.g. localhost tests)
SEEN_CAP = 100_000                 # bounded dedup cache (resource-exhaustion resistance)
PENDING_CAP = 1_000                # bounded future-block buffer


def _h(b: bytes) -> str: return hashlib.sha256(b).hexdigest()[:16]

# ---- wire serialization ----
def tx_to_dict(t: Tx):
    d = {"frm": t.frm, "to": t.to, "amount": t.amount, "nonce": t.nonce, "fee": t.fee,
         "suite": t.suite_id, "pk": t.pubkey.hex(), "sig": t.sig.hex()}
    if t.kind != "transfer":
        d["kind"] = t.kind       # omitted for transfers: RC2 block ids are unchanged
    if t.exp:
        d["exp"] = t.exp         # V-091; omitted when there is no limit (earlier encodings unchanged)
    return d
# V-064: everything decoded from a peer is type-checked here. Python treats True as 1, so a tx with
# "suite": true passed its signature check and then made every proposer's block encoding raise; a
# string where a number belongs did the same further in. Decoders accept exactly the types the
# encoders produce, lowercase hex only, and no unknown fields; anything else is a ValueError.
_TX_REQ = frozenset(("frm", "to", "amount", "nonce", "fee", "suite", "pk", "sig"))
_TX_KEYS = _TX_REQ | {"kind", "exp"}
_BLK_REQ = frozenset(("height", "parent", "proposer", "reward", "txs", "new_root", "time"))
_BLK_KEYS = _BLK_REQ | {"commit", "evidence", "late"}
U64 = (1 << 64) - 1
_HEXCH = frozenset("0123456789abcdef")

def wire_uint(x, what, hi=U64) -> int:
    if type(x) is not int or not 0 <= x <= hi:
        raise ValueError(f"{what}: expected an integer 0..{hi}")
    return x

def wire_str(x, what, maxlen=128) -> str:
    if type(x) is not str or len(x) > maxlen:
        raise ValueError(f"{what}: expected a string of at most {maxlen} characters")
    return x

def wire_hex(x, what, maxlen) -> bytes:
    if type(x) is not str or len(x) > maxlen or len(x) % 2 or not _HEXCH.issuperset(x):
        raise ValueError(f"{what}: expected lowercase hex of at most {maxlen} characters")
    return bytes.fromhex(x)

def _fields(d, req, allowed, what):
    if type(d) is not dict or not req <= d.keys() or not d.keys() <= allowed:
        raise ValueError(f"{what}: wrong fields")

def tx_from_dict(d):
    _fields(d, _TX_REQ, _TX_KEYS, "tx")
    suite = wire_uint(d["suite"], "tx suite", 0xFFFF)
    if not is_consensus_suite(suite):
        # V-099: one signature scheme (ML-DSA-44) on the chain; anything else is refused on arrival
        raise ValueError(f"tx suite: {suite} is not accepted on this chain (only ML-DSA-44, {CONSENSUS_SUITE})")
    return Tx(wire_str(d["frm"], "tx frm"), wire_str(d["to"], "tx to"), wire_uint(d["amount"], "tx amount"),
              wire_uint(d["nonce"], "tx nonce"), wire_uint(d["fee"], "tx fee"),
              suite, wire_hex(d["pk"], "tx pk", 8192),
              wire_hex(d["sig"], "tx sig", 32768), wire_str(d.get("kind", "transfer"), "tx kind", 16),
              _tx_exp(d))
def _tx_exp(d):
    if "exp" not in d: return 0
    v = wire_uint(d["exp"], "tx exp")
    if v == 0: raise ValueError("tx exp: 0 is written by leaving the field out")   # one encoding per tx
    return v
def block_to_dict(b: Block):
    d = {"height": b.height, "parent": b.parent_root.hex(), "proposer": b.proposer,
         "reward": b.reward, "txs": [tx_to_dict(t) for t in b.txs], "new_root": b.new_root.hex(),
         "time": b.time}                         # Unix seconds (proto.blocktime); covered by the block id
    if b.commit: d["commit"] = b.commit          # V-030; absent when empty
    if b.evidence: d["evidence"] = b.evidence
    if b.late: d["late"] = b.late                # RC8 (W-4); absent when empty
    return d
def block_from_dict(d):
    _fields(d, _BLK_REQ, _BLK_KEYS, "block")
    txs, commit, ev, late = d["txs"], d.get("commit") or [], d.get("evidence") or [], d.get("late") or []
    if type(txs) is not list or type(commit) is not list or type(ev) is not list or type(late) is not list:
        raise ValueError("block: txs, commit, evidence and late must be lists")
    return Block(wire_uint(d["height"], "block height"), wire_hex(d["parent"], "block parent", 128),
                 wire_str(d["proposer"], "block proposer"), wire_uint(d["reward"], "block reward"),
                 [tx_from_dict(t) for t in txs], wire_hex(d["new_root"], "block new_root", 128),
                 commit, ev, wire_uint(d["time"], "block time"), late)


class Peer:
    def __init__(self, reader, writer, addr):
        self.reader, self.writer, self.addr = reader, writer, addr
        self.tokens = RATE_TOKENS; self.last = time.monotonic(); self.bad = 0


class P2PNode:
    def __init__(self, node: Node, host: str, port: int, bootstrap: list[tuple[str, int]], is_validator=False):
        self.node = node; self.host = host; self.port = port
        self.bootstrap = bootstrap; self.is_validator = is_validator
        self.peers: dict[str, Peer] = {}
        self.seen: set[str] = set()
        self._seen_order: deque = deque()          # FIFO for bounded dedup cache
        self._inbound_hosts: dict[str, int] = {}    # host -> connection count (eclipse limit)
        self.mempool: dict[tuple, Tx] = {}
        self.pending_blocks: dict[int, Block] = {}
        self.running = True
        self.stats = {"recv": 0, "sent": 0, "dropped_dup": 0, "dropped_bad": 0, "rate_limited": 0}

    # ---- framing ----
    async def _send(self, peer: Peer, obj):
        try:
            data = json.dumps(obj).encode()
            peer.writer.write(len(data).to_bytes(4, "big") + data)
            await peer.writer.drain(); self.stats["sent"] += 1
        except Exception:
            self._drop(peer)

    async def _broadcast(self, obj, exclude=None):
        for a, p in list(self.peers.items()):
            if a != exclude: await self._send(p, obj)

    def _drop(self, peer):
        self.peers.pop(peer.addr, None)
        host = peer.addr.rsplit(":", 1)[0]
        if host in self._inbound_hosts:
            self._inbound_hosts[host] = max(0, self._inbound_hosts[host] - 1)
        try: peer.writer.close()
        except Exception: pass

    def _mark_seen(self, mid: str) -> bool:
        """Bounded dedup: True if NEW. Evicts oldest ids past SEEN_CAP (no unbounded growth)."""
        if mid in self.seen:
            return False
        self.seen.add(mid); self._seen_order.append(mid)
        if len(self._seen_order) > SEEN_CAP:
            old = self._seen_order.popleft(); self.seen.discard(old)
        return True

    def _rate_ok(self, peer: Peer) -> bool:
        now = time.monotonic(); peer.tokens = min(RATE_TOKENS, peer.tokens + (now - peer.last) * RATE_TOKENS)
        peer.last = now
        if peer.tokens < 1:
            self.stats["rate_limited"] += 1; return False
        peer.tokens -= 1; return True

    # ---- connection handling ----
    async def _handle(self, reader, writer):
        addr = "%s:%d" % writer.get_extra_info("peername")[:2]
        host = addr.rsplit(":", 1)[0]
        if len(self.peers) >= MAX_PEERS or self._inbound_hosts.get(host, 0) >= MAX_INBOUND_PER_HOST:
            writer.close(); return                        # eclipse resistance: cap peers & per-host
        peer = Peer(reader, writer, addr); self.peers[addr] = peer
        self._inbound_hosts[host] = self._inbound_hosts.get(host, 0) + 1
        await self._send(peer, {"t": "hello", "h": self.node.height(), "root": self.node.stored_root().hex()})
        try:
            while self.running:
                hdr = await reader.readexactly(4)
                n = int.from_bytes(hdr, "big")
                if n <= 0 or n > MAX_MSG:                      # malformed/oversized
                    peer.bad += 1; self.stats["dropped_bad"] += 1
                    if peer.bad > 10: break
                    continue
                raw = await reader.readexactly(n)
                if not self._rate_ok(peer): continue
                try:
                    msg = json.loads(raw)
                except Exception:
                    peer.bad += 1; self.stats["dropped_bad"] += 1
                    if peer.bad > 10: break
                    continue
                await self._on_msg(peer, raw, msg)
        except (asyncio.IncompleteReadError, ConnectionError, Exception):
            pass
        finally:
            self._drop(peer)

    async def _on_msg(self, peer, raw, msg):
        self.stats["recv"] += 1
        mid = _h(raw)
        t = msg.get("t")
        if t == "hello":
            # if peer is ahead, request catch-up blocks
            if msg.get("h", 0) > self.node.height():
                await self._send(peer, {"t": "getblocks", "from": self.node.height() + 1})
            return
        if t == "getblocks":
            # serve blocks we have from `from` (prototype: we don't store full blocks;
            # serve a snapshot instead for simplicity)
            await self._send(peer, {"t": "snapshot", "h": self.node.height(),
                                    "root": self.node.stored_root().hex(),
                                    "leaves": {k.hex(): v.hex() for k, v in self.node.snapshot().items()}})
            return
        if t == "snapshot":
            if msg["h"] > self.node.height():
                self._apply_snapshot(msg)
            return
        if not self._mark_seen(mid):
            self.stats["dropped_dup"] += 1; return
        if t == "tx":
            try:
                tx = tx_from_dict(msg["d"])
            except Exception:
                self.stats["dropped_bad"] += 1; return
            if verify_tx(self.node.reg, tx, getattr(self.node, "chain_id", None)):
                self.mempool[(tx.frm, tx.nonce)] = tx
                await self._broadcast({"t": "tx", "d": msg["d"]}, exclude=peer.addr)   # gossip
        elif t == "block":
            try:
                blk = block_from_dict(msg["d"])
            except Exception:
                self.stats["dropped_bad"] += 1; return
            await self._try_apply(blk)
            await self._broadcast({"t": "block", "d": msg["d"]}, exclude=peer.addr)    # gossip

    def _apply_snapshot(self, msg):
        snap = {bytes.fromhex(k): bytes.fromhex(v) for k, v in msg["leaves"].items()}
        from .node import Node as _N
        # load snapshot into our existing db
        cur = self.node.db.cursor(); cur.execute("BEGIN")
        for k, v in snap.items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        import proto.codec as codec
        cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (codec.encode(msg["h"]),))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (bytes.fromhex(msg["root"]),))
        self.node.db.commit()
        self.node.state = __import__("proto.txmodel", fromlist=["State"]).State()
        self.node._load()

    async def _try_apply(self, blk: Block):
        if blk.height <= self.node.height():
            return
        if blk.height == self.node.height() + 1 and blk.parent_root == self.node.stored_root():
            try:
                self.node.apply_block(blk)
                # drain applied txs from mempool
                for tx in blk.txs: self.mempool.pop((tx.frm, tx.nonce), None)
                # try pending next blocks
                nxt = self.pending_blocks.pop(self.node.height() + 1, None)
                if nxt: await self._try_apply(nxt)
            except Exception:
                pass
        elif blk.height > self.node.height() + 1:
            if len(self.pending_blocks) < PENDING_CAP:       # bounded future-block buffer
                self.pending_blocks[blk.height] = blk

    # ---- proposer loop (round-robin; full BFT finality is M-bft) ----
    async def _propose_loop(self, validators, period=0.4):
        while self.running:
            await asyncio.sleep(period)
            h = self.node.height() + 1
            if proposer_for(h, list(validators)) != self._my_val_addr(validators):
                continue
            txs = list(self.mempool.values())[:500]
            # reward is the CONSENSUS-permitted amount (V-010), never a chosen value
            blk = Block(h, self.node.stored_root(), self._my_val_addr(validators),
                        reward=self.node.policy.permitted_reward(h), txs=txs)
            try:
                self.node.apply_block(blk)
                for tx in txs: self.mempool.pop((tx.frm, tx.nonce), None)
                await self._broadcast({"t": "block", "d": block_to_dict(blk)})
            except Exception:
                pass

    def _my_val_addr(self, validators):
        return self._val_addr

    async def _reconnect_loop(self):
        while self.running:
            for (h, p) in self.bootstrap:
                a = "%s:%d" % (h, p)
                if a not in self.peers and (h, p) != (self.host, self.port):
                    try:
                        r, w = await asyncio.open_connection(h, p)
                        asyncio.create_task(self._handle(r, w))
                    except Exception:
                        pass
            await asyncio.sleep(1.0)

    async def serve(self, validators=None, val_addr=None, duration=None):
        self._val_addr = val_addr
        server = await asyncio.start_server(self._handle, self.host, self.port)
        tasks = [asyncio.create_task(self._reconnect_loop())]
        if self.is_validator and validators:
            tasks.append(asyncio.create_task(self._propose_loop(validators)))
        if duration:
            await asyncio.sleep(duration)
        else:
            await server.serve_forever()
        # explicit, prompt shutdown (do NOT await wait_closed — open peers would hang it)
        self.running = False
        for t in tasks:
            t.cancel()
        for p in list(self.peers.values()):
            try: p.writer.close()
            except Exception: pass
        server.close()
