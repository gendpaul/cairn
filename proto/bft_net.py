"""
proto.bft_net — live networked BFT finality (Phase VII §5, closes V-011).

Integrates the Tendermint-style engine (bft.Engine) into real asyncio-TCP networking:
authenticated signed proposals/prevotes/precommits, stake-weighted quorum certificates,
round changes on timeout, equivocation-evidence propagation, deterministic slashing, and a
PERSISTENT double-sign guard (survives crashes). Finalized blocks are executed on the Node
(with V-010 monetary enforcement). Measures finality latency.

Votes are signed with the 'vote' domain (binds network/version/suite), and the signed bytes
include height+round+step+block_hash, so votes cannot be confused across heights/rounds/nets.
"""
from __future__ import annotations
import asyncio, json, os, time, hashlib
from . import codec
from .crypto_core import SuiteRegistry, address
from .bft import Engine, Proposal, Vote, QC, PROPOSE, PREVOTE, PRECOMMIT, COMMIT, NIL
from .consensus_min import Block, Tx, verify_tx
from .node import Node
from .p2p import tx_from_dict, tx_to_dict, block_to_dict, block_from_dict

SUITE = 0x0001
STEP_RANK = {PREVOTE: 1, PRECOMMIT: 2}


def vote_bytes(height, rnd, step, block_hash):
    return codec.encode({"h": height, "r": rnd, "s": step, "b": block_hash or ""})

def block_id(blk: Block) -> str:
    return hashlib.sha256(codec.encode(block_to_dict(blk))).hexdigest()[:24]


class DoubleSignGuard:
    """Persist every signed (height,round,step)->block_hash; refuse to sign a conflicting one
    even after a crash/restart (prevents a restarted validator from equivocating).

    Two watermarks bound signing safety independently of the (possibly pruned) per-vote map:
      * high_water — the max height ever signed; the engine resumes above it, so any attempt to
        sign STRICTLY BELOW it is stale/replayed and is refused.
      * floor — a RESTORE watermark (default 0). After a snapshot/DB restore that did NOT carry
        this on-disk vote log, the operator calls set_floor(H) with the highest height the
        validator identity could possibly have signed. The guard then refuses to sign any height
        <= H for which it holds no explicit record, converting a silent equivocation risk into a
        safe liveness stall until the node has synced above H (V-030 / Phase IX §3)."""
    def __init__(self, path):
        self.path = path; self.signed = {}; self.high_water = 0; self.floor = 0
        if os.path.exists(path):
            for line in open(path):
                try:
                    h, r, s, b = json.loads(line); self.signed[(h, r, s)] = b
                    if h > self.high_water: self.high_water = h
                except Exception: pass
    def set_floor(self, h):
        """Re-establish anti-equivocation protection after a restore that dropped the vote log."""
        if h > self.floor: self.floor = h
    def can_sign(self, h, r, s, b) -> bool:
        prev = self.signed.get((h, r, s))
        if prev is not None:
            return prev == b                       # identical re-sign ok; conflicting refused
        if h < self.high_water:
            return False                           # stale: already signed strictly higher
        if h <= self.floor:
            return False                           # restore watermark: unknown past height -> refuse
        return True
    def record(self, h, r, s, b):
        self.signed[(h, r, s)] = b
        if h > self.high_water: self.high_water = h
        with open(self.path, "a") as f:
            f.write(json.dumps([h, r, s, b]) + "\n"); f.flush(); os.fsync(f.fileno())
    def prune(self, min_h):
        """Drop in-memory entries below min_h. Safe: high_water/floor are NEVER lowered, so a
        pruned past height can still never be re-signed with a conflicting value (can_sign refuses
        any h < high_water lacking a record). Bounds memory over a long soak.
        (The on-disk log is the durable record and is left intact.)"""
        if min_h <= 0: return
        for k in [k for k in self.signed if k[0] < min_h]:
            del self.signed[k]


class ConsensusValidator:
    def __init__(self, node: Node, me: str, pk: bytes, sk: bytes,
                 stakes: dict[str, int], host: str, port: int, bootstrap, reg=None, tls=None,
                 serve_sync: bool = True, bind_src: bool = False, block_interval: float = 0.0):
        self.node = node; self.me = me; self.pk = pk; self.sk = sk
        # Target block interval (s). 0 = propose as fast as consensus allows (the default, and what
        # every existing test uses). >0 paces ROUND-0 proposals so a height's proposal is made no
        # earlier than `block_interval` after that height started, and extends the round-0 timeout
        # by the same amount so non-proposers wait for it. Later rounds are not paced.
        self.block_interval = float(block_interval)
        self._t_height_start = 0.0; self._paced_for = None
        self._commit_t = {}                              # height -> monotonic commit time (V-045)
        # bind outbound connections to `host` as source address, so every packet a validator
        # sends is attributable to its IP (used by the kernel-level fault harness). Off by default.
        self.bind_src = bind_src
        self.tls = tls                                   # optional authenticated TLS 1.3 transport
        self.round_timeout = 4.0 if tls else 2.0         # TLS handshakes need more slack
        self.warmup = 3.0 if tls else 1.2
        self.stakes = dict(stakes); self.reg = reg or SuiteRegistry()
        self.host = host; self.port = port; self.bootstrap = bootstrap
        self.peers = {}; self.seen = set(); self.mempool = {}
        self.guard = DoubleSignGuard(node.path + ".votes")
        self.running = True
        self.engine = None; self.blocks = {}            # block_id -> Block (candidates)
        self.signed_pv = {}                              # (round, validator) -> signed prevote dict (QC evidence)
        self.signed_pc = {}                              # (round, validator) -> signed precommit dict (finality cert)
        self.finalized = {}                              # height -> (block_id, latency)
        self.fin_txs = 0                                 # count of finalized transactions
        self.slashable = []
        self.round_deadline = 0
        self.stats = {"proposals": 0, "prevotes": 0, "precommits": 0, "committed": 0,
                      "evidence": 0, "bad_sig": 0, "recv": 0, "peers": 0,
                      "synced_blocks": 0, "sync_reqs_served": 0, "sync_rejects": 0,
                      "bcast_drops": 0}
        self._t_round_start = {}
        # bounded-memory caches for long (72h) soaks + periodic agreement checkpoints
        self._seen_cap = 200_000; self._fin_window = 8_000; self._blk_window = 128
        self.ckpt_every = 2_000; self.checkpoints = []   # [height, root_hex, committed, fin_txs, supply]
        # ---- live QC-verified incremental sync + catch-up (Phase IX §1, V-015/V-031) ----
        self.serve_sync = serve_sync
        self.certstore = None
        if serve_sync:
            try:
                from .certstore import CertStore
                self.certstore = CertStore(node.path + ".certs")
            except Exception:
                self.certstore = None                    # sync-serving degrades gracefully
        self.peer_status = {}                            # addr -> last reported height
        self._max_peer_h = 0                             # best height announced by any peer
        self.syncing = False                             # catch-up in progress (informational only)
        self._last_sync_req = 0.0
        self.SYNC_LAG = 3                                # request catch-up when >= this far behind
        self.SYNC_BATCH = 200                            # max blocks per get_blocks request
        self.SYNC_MIN_INTERVAL = 0.5                     # throttle repeated requests (s)

    # ---------- framing ----------
    # Sending is DECOUPLED from receiving via a per-peer bounded outbound queue drained by a
    # dedicated writer task. The read loop never blocks on a peer's drain(), which previously
    # deadlocked under TLS (small record buffers) when every node awaited drain while none read.
    async def _writer(self, w, q):
        try:
            while self.running:
                obj = await q.get()
                d = json.dumps(obj).encode(); w.write(len(d).to_bytes(4, "big") + d); await w.drain()
                if obj.get("t") == "blocks":
                    q.sync_inflight = max(0, getattr(q, "sync_inflight", 1) - 1)
        except asyncio.CancelledError:
            raise
        except Exception:
            # A failed write means the connection is unusable. Close it so the reader side fails
            # and the peer is deregistered and redialed (previously the dead peer stayed in
            # self.peers and silently absorbed every broadcast).
            self.stats["writer_fail"] = self.stats.get("writer_fail", 0) + 1
            try: w.close()
            except Exception: pass
    async def _bcast(self, obj):
        self.stats["bcasts"] = self.stats.get("bcasts", 0) + 1
        for (w, q) in list(self.peers.values()):
            try: q.put_nowait(obj); self.stats["sent"] = self.stats.get("sent", 0) + 1
            except asyncio.QueueFull: self.stats["bcast_drops"] += 1   # bounded: drop under backpressure

    # ---------- signing ----------
    def _sign_vote(self, rnd, step, bh):
        return self.reg.sign(SUITE, "vote", self.sk, vote_bytes(self.node.height() + 1, rnd, step, bh))
    def _verify_vote(self, m) -> bool:
        pk = bytes.fromhex(m["pk"])
        if address(SUITE, pk) != m["v"]: return False
        return self.reg.verify(SUITE, "vote", pk, vote_bytes(m["h"], m["r"], m["s"], m["b"] or ""),
                               bytes.fromhex(m["sig"]))

    # ---------- height lifecycle ----------
    def _adopt_scheduled_set(self, h):
        """If the node has a scheduled validator-set transition (Node.set_validator_set), make the
        consensus engine use the set active AT height h. Previously the engine kept the genesis
        stakes forever, so a scheduled transition changed sync verification but not consensus."""
        if not self.node._meta("vset_transitions", None):
            return
        active = self.node.validator_set_at(h)
        if active != self.stakes:
            self.node.adopt_set_for(h)
            self.stakes = dict(active)
            self.stats["vset_changes"] = self.stats.get("vset_changes", 0) + 1

    def _start_height(self):
        h = self.node.height() + 1
        self._adopt_scheduled_set(h)
        self._t_height_start = time.monotonic()
        self.engine = Engine(self.me, h, self.stakes)
        self.signed_pv = {}                              # QC evidence is per-height
        self.signed_pc = {}                              # finality-cert evidence is per-height
        # bound memory: drop stale candidate blocks, timing marks, finalized window, guard, dedup
        cutoff = h - self._blk_window
        if len(self.blocks) > self._blk_window * 2:
            self.blocks = {b: blk for b, blk in self.blocks.items() if blk.height >= cutoff}
        for k in [k for k in self._t_round_start if k < cutoff]:
            del self._t_round_start[k]
        if len(self.finalized) > self._fin_window:
            for k in sorted(self.finalized)[:-self._fin_window]:
                del self.finalized[k]
        self.guard.prune(h - 256)
        if len(self.seen) > self._seen_cap:
            self.seen = set()                            # dedup is best-effort; old-height dups are height-gated
        self.engine.start_round(0)
        self._t_round_start[h] = time.perf_counter()
        self.round_deadline = time.monotonic() + self.round_timeout + self.block_interval
        self._propose_if_proposer()                      # proposer for round 0 proposes
        self._last_round = (h, 0)

    def _on_round_change(self):
        """Central round-change handling. The engine can change round from several paths
        (precommit timeout, f+1 round-skip, >2/3 NIL-precommit fast advance), each triggered by a
        vote, a proposal or a timer. Whatever the cause: restart the round timer and propose if we
        are the new round's proposer. Called before draining the outbox."""
        e = self.engine
        key = (e.height, e.round)
        if key != getattr(self, "_last_round", None):
            self._last_round = key
            self.stats["round_changes"] = self.stats.get("round_changes", 0) + 1
            self.round_deadline = time.monotonic() + self.round_timeout
            self._propose_if_proposer()

    def _propose_if_proposer(self):
        """If we are the proposer for the engine's current round and awaiting a proposal, build a
        valid (nonce-ordered) block and propose it. Shared by height start, round-change timeout,
        and round-skip (V-035) so all three propose identically."""
        e = self.engine
        if e is None or e.step != PROPOSE or e.proposer(e.round) != self.me:
            return
        if self.block_interval > 0 and e.round == 0:
            wait = self._t_height_start + self.block_interval - time.monotonic()
            if wait > 0:
                if self._paced_for != e.height:
                    self._paced_for = e.height
                    asyncio.get_running_loop().call_later(wait, self._paced_propose, e.height)
                return
        blk = Block(e.height, self.node.stored_root(), self.me,
                    reward=self.node.policy.permitted_reward(e.height), txs=self._select_txs())
        bid = block_id(blk); self.blocks[bid] = blk
        e.propose(bid)

    def _paced_propose(self, h):
        e = self.engine
        if e is None or e.height != h or e.round != 0 or e.step != PROPOSE:
            return                                       # height/round moved on meanwhile
        self._propose_if_proposer()
        asyncio.ensure_future(self._pump_engine())

    async def _pump_engine(self):
        """Drain engine.outbox: sign + gossip proposals/votes; apply decision."""
        if not self.engine: return
        self._on_round_change()
        for m in self.engine.outbox:
            if isinstance(m, Proposal):
                blk = self.blocks.get(m.block_hash)
                if blk is not None:
                    self.stats["proposals"] += 1
                    msg = {"t": "prop", "r": m.round, "bid": m.block_hash,
                           "blk": block_to_dict(blk), "v": self.me, "vr": m.valid_round}
                    if m.valid_round >= 0 and m.qc is not None:
                        # attach the SIGNED prevotes backing the QC so receivers verify it (V-022)
                        sigs = [self.signed_pv[(m.qc.round, v, m.qc.block_hash)] for v in m.qc.voters
                                if (m.qc.round, v, m.qc.block_hash) in self.signed_pv]
                        msg["qc"] = {"h": m.qc.height, "r": m.qc.round, "bh": m.qc.block_hash,
                                     "vset": m.qc.vset, "voters": list(m.qc.voters)}
                        msg["qc_sigs"] = sigs
                    await self._bcast(msg)
            else:  # Vote
                await self._emit_vote(m)
        self.engine.outbox.clear()
        if self.engine.decision:
            await self._commit(self.engine.decision)

    async def _emit_vote(self, v: Vote):
        bh = v.block_hash
        if not self.guard.can_sign(self.engine.height, v.round, v.step, bh or ""):
            return                                         # refuse to equivocate (restart-safe)
        self.guard.record(self.engine.height, v.round, v.step, bh or "")
        sig = self._sign_vote(v.round, v.step, bh)
        self.stats["prevotes" if v.step == PREVOTE else "precommits"] += 1
        vm = {"t": "vote", "h": self.engine.height, "r": v.round, "s": v.step,
              "b": bh, "v": self.me, "pk": self.pk.hex(), "sig": sig.hex()}
        if v.step == PREVOTE and bh:
            self.signed_pv[(v.round, self.me, bh)] = vm   # retain own signed prevote for QC evidence
        elif v.step == PRECOMMIT and bh:
            self.signed_pc[(v.round, self.me, bh)] = vm   # retain own signed precommit for finality cert
        await self._bcast(vm)

    def _select_txs(self, limit=200):
        """Select a nonce-contiguous, validly-ordered batch per sender starting at each
        sender's current on-chain nonce+1. Guarantees the proposed block applies cleanly
        (no nonce gaps), so consensus never finalizes an inexecutable block."""
        by_sender = {}
        for tx in self.mempool.values():
            by_sender.setdefault(tx.frm, []).append(tx)
        out = []
        for frm, txs in by_sender.items():
            txs.sort(key=lambda t: t.nonce)
            want = self.node.state.nonce(frm) + 1
            for tx in txs:
                if tx.nonce != want: break                 # stop at the first gap
                out.append(tx); want += 1
                if len(out) >= limit: return out[:limit]
        return out[:limit]

    def _finality_cert(self, bid) -> list:
        """The precommits for `bid` from a round that actually reached > 2/3 of stake (V-042). The
        any-round commit rule means that round need not be engine.round. Empty if none did."""
        total = sum(self.stakes.values())
        for rnd in sorted({r for (r, _v, b) in self.signed_pc if b == bid}):
            votes = [m for (r, _v, b), m in self.signed_pc.items() if r == rnd and b == bid]
            if sum(self.stakes.get(m["v"], 0) for m in votes) * 3 > total * 2:
                return votes
        return []

    async def _commit(self, bid):
        if self.node.height() + 1 != self.engine.height: return
        blk = self.blocks.get(bid)
        if blk is None: return
        # snapshot the block in its PRE-APPLY form (new_root empty) so it re-hashes to `bid`:
        # block_id covers new_root, and apply_block fills new_root in place. The syncing peer
        # recomputes new_root itself, so the served block must match the hashed proposal.
        blk_dict = block_to_dict(blk) if self.certstore is not None else None
        try:
            self.node.apply_block(blk)                     # V-010 enforcement runs here
            self.node.record_final(blk.height, blk.new_root)
            self._commit_t[blk.height] = time.monotonic()  # V-045 lag-serve grace
            if len(self._commit_t) > 512:
                for k in sorted(self._commit_t)[:-256]: del self._commit_t[k]
            lat =time.perf_counter() - self._t_round_start.get(blk.height, time.perf_counter())
            self.finalized[blk.height] = (bid, lat)
            self.stats["committed"] += 1; self.fin_txs += len(blk.txs)
            for tx in blk.txs: self.mempool.pop((tx.frm, tx.nonce), None)
            # persist (block, finality certificate) so a lagging/restarted peer can QC-verify-sync
            if self.certstore is not None:
                cert = self._finality_cert(bid)
                if not cert:
                    # V-043: never persist (and later SERVE) a certificate we know is below quorum;
                    # a syncing peer would reject it anyway. Leave the height absent so peers sync it
                    # from a node that holds a complete certificate.
                    self.stats["cert_incomplete"] = self.stats.get("cert_incomplete", 0) + 1
                else:
                    try: self.certstore.put(blk.height, bid, blk_dict, cert)
                    except Exception: pass
            if blk.height % self.ckpt_every == 0:        # periodic bounded agreement checkpoint
                self.checkpoints.append([blk.height, blk.new_root.hex(),
                                         self.stats["committed"], self.fin_txs, self.node.state.supply()])
        except Exception as e:
            # a finalized block that cannot be applied is a halt condition, not a no-op:
            # surface it instead of silently stalling at this height.
            self.stats["apply_fail"] = self.stats.get("apply_fail", 0) + 1
            if os.environ.get("CAIRN_DEBUG"):
                print(f"[{self.me[:8]}] COMMIT APPLY FAILED h={self.engine.height}: {e!r}", flush=True)
            return
        self._start_height()                               # advance
        await self._pump_engine()

    # ---------- message handling ----------
    # ---------- connection liveness (V-037) ----------
    CONNECT_TIMEOUT = 3.0     # s: a silent (powered-off / blackholed) peer must not hang a dial
    IDLE_TIMEOUT = 10.0       # s: no bytes from a peer for this long -> connection presumed dead
    DIAL_BACKOFF_MAX = 8.0    # s: per-peer exponential backoff cap (with jitter)

    @staticmethod
    def _set_keepalive(writer):
        """Kernel-level dead-peer detection as defence in depth (Linux: ~5 s idle + 3 x 2 s probes)."""
        import socket as _s
        sock = writer.get_extra_info("socket")
        if sock is None: return
        try:
            sock.setsockopt(_s.SOL_SOCKET, _s.SO_KEEPALIVE, 1)
            for opt, val in (("TCP_KEEPIDLE", 5), ("TCP_KEEPINTVL", 2), ("TCP_KEEPCNT", 3)):
                if hasattr(_s, opt): sock.setsockopt(_s.IPPROTO_TCP, getattr(_s, opt), val)
        except OSError:
            pass

    async def _handle(self, reader, writer):
        addr = "%s:%d" % writer.get_extra_info("peername")[:2]
        q = asyncio.Queue(maxsize=2000)
        # per-connection sync state (V-038/V-039): claimed height, in-flight sync replies, rate limits
        q.status_h = 0; q.sync_inflight = 0; q.last_lag_serve = (None, 0.0)
        self.peers[addr] = (writer, q); self.stats["peers"] = max(self.stats["peers"], len(self.peers))
        self._set_keepalive(writer)
        wtask = asyncio.create_task(self._writer(writer, q))     # dedicated outbound writer
        try:
            while self.running:
                # read with an idle timeout: a half-open connection (peer host gone, no FIN/RST)
                # otherwise blocks here forever while still counting as a live peer.
                hdr = await asyncio.wait_for(reader.readexactly(4), self.IDLE_TIMEOUT)
                n = int.from_bytes(hdr, "big")
                if n <= 0 or n > 8_000_000: break
                raw = await asyncio.wait_for(reader.readexactly(n), self.IDLE_TIMEOUT)
                try: m = json.loads(raw)
                except Exception: continue
                await self._on_msg(raw, m, q)
        except asyncio.TimeoutError:
            self.stats["idle_closes"] = self.stats.get("idle_closes", 0) + 1
        except Exception:
            pass
        finally:
            self.peers.pop(addr, None); wtask.cancel()
            try: writer.close()
            except Exception: pass

    async def _on_msg(self, raw, m, q=None):
        t = m.get("t")
        # sync-control messages are point-to-point and NOT deduped/gossiped (they carry per-peer
        # state and large payloads); handle them before the gossip dedup gate.
        if t in ("status", "get_blocks", "blocks"):
            await self._on_sync(m, q); return
        mid = hashlib.sha256(raw).hexdigest()[:16]
        if mid in self.seen: return
        self.seen.add(mid)
        self.stats["recv"] += 1
        if t == "tx":
            tx = tx_from_dict(m["d"])
            if verify_tx(self.reg, tx): self.mempool[(tx.frm, tx.nonce)] = tx
            await self._bcast(m); return
        if t == "prop":
            blk = block_from_dict(m["blk"]); self.blocks[m["bid"]] = blk
            if self.engine and blk.height != self.engine.height:
                k = "drop_prop_future" if blk.height > self.engine.height else "drop_prop_past"
                self.stats[k] = self.stats.get(k, 0) + 1          # V-035 instrumentation
            if self.engine and blk.height == self.engine.height:
                vr = m.get("vr", -1); qc = None; sig_ok = None
                if vr >= 0 and "qc" in m:
                    q = m["qc"]
                    qc = QC(q["h"], q["r"], q["bh"], q["vset"], tuple(q["voters"]))
                    # independently verify the signed prevotes backing the QC (V-022)
                    verified = set()
                    for sv in m.get("qc_sigs", []):
                        if (sv.get("v") in self.stakes and sv.get("s") == PREVOTE
                                and sv.get("h") == qc.height and sv.get("r") == qc.round
                                and sv.get("b") == qc.block_hash and self._verify_vote(sv)):
                            verified.add(sv["v"])
                    sig_ok = lambda v, _vs=verified: v in _vs
                self.engine.on_proposal(Proposal(blk.height, m["r"], m["bid"], m["v"], vr, qc), sig_ok)
                await self._pump_engine()
            await self._bcast(m); return
        if t == "vote":
            if m["v"] not in self.stakes: return
            if not self._verify_vote(m):
                self.stats["bad_sig"] += 1; return         # authenticated votes only
            if self.engine and m["h"] != self.engine.height:
                k = "drop_vote_future" if m["h"] > self.engine.height else "drop_vote_past"
                self.stats[k] = self.stats.get(k, 0) + 1          # V-035 instrumentation
                if m["h"] < self.engine.height:
                    self._serve_lagging(q, m["h"])                # V-038: sender is stuck behind us
            if self.engine and m["h"] == self.engine.height:
                if m["s"] == PREVOTE and m["b"]:
                    # V-042: key by (round, validator, BLOCK). Keyed by (round, validator), an
                    # equivocator's second vote overwrote the first, silently stripping a vote
                    # that had counted toward a quorum from the stored evidence.
                    self.signed_pv[(m["r"], m["v"], m["b"])] = m   # retain signed prevote for QC evidence
                elif m["s"] == PRECOMMIT and m["b"]:
                    self.signed_pc[(m["r"], m["v"], m["b"])] = m   # retain signed precommit for finality cert
                before = list(self.engine.equivocations)
                r0 = self.engine.round
                self.engine.on_vote(Vote(m["h"], m["r"], m["s"], m["b"], m["v"]))
                if self.engine.round != r0:
                    # the engine round-skipped (f+1 rule) to re-synchronize with peers:
                    # reset the local round deadline and propose if we are the new proposer.
                    self.stats["round_skips"] = self.stats.get("round_skips", 0) + 1
                    self.round_deadline = time.monotonic() + self.round_timeout
                    self._propose_if_proposer()
                if len(self.engine.equivocations) > len(before):
                    self.slashable.append(self.engine.equivocations[-1]); self.stats["evidence"] += 1
                await self._pump_engine()
            await self._bcast(m); return

    # ---------- live QC-verified sync + catch-up (V-015/V-031) ----------
    async def _on_sync(self, m, q):
        t = m["t"]
        if t == "status":
            # V-039: a peer's claimed height is held PER CONNECTION and forgotten when it disconnects
            # (previously one unauthenticated claim raised a global maximum forever).
            if q is not None: q.status_h = int(m.get("h", 0))
            return
        if t == "get_blocks":
            # SERVE a contiguous range of (block, finality-cert) from our durable cert store.
            if self.certstore is None or q is None: return
            a = int(m.get("frm", 0)); b = int(m.get("to", 0))
            if a <= 0 or b < a: return
            b = min(b, a + self.SYNC_BATCH - 1)
            self._serve_range(q, a, b, "sync_reqs_served")
            return
        if t == "blocks":
            # APPLY a range, independently QC-verifying every certificate before trusting a block.
            items = m.get("items", [])
            if not items: return
            from . import finality
            applied = finality.sync_from_dicts(self.node, items, self.reg)
            if applied > 0:
                self.stats["synced_blocks"] += applied
                if self.certstore is not None:
                    # V-040: persist what we synced, so a recovered node can serve that history too
                    for it in items[:applied]:
                        try:
                            blk = block_from_dict(it["blk"])
                            # recompute: the cert was verified against block_id(blk), not the
                            # sender-supplied "bid" field, which is never trusted
                            self.certstore.put(blk.height, block_id(blk), it["blk"], it["cert"])
                        except Exception: pass
                self._start_height()                     # rebuild the engine at the new height
                await self._pump_engine()
            else:
                self.stats["sync_rejects"] += 1          # non-contiguous or unverifiable cert
            return

    MAX_SYNC_BYTES = 4_000_000   # per sync reply; well under the 8 MB frame limit (V-039)
    LAG_GRACE = 1.5              # s after our commit before a past-height vote counts as "stuck" (V-045)

    def _serve_range(self, q, a, b, stat):
        """Queue at most ONE outstanding sync reply per connection, capped in bytes. A peer that
        keeps requesting without reading can therefore pin at most ~MAX_SYNC_BYTES of our memory
        (previously up to 2000 queued replies of ~7.7 MB each), and a reply can never exceed the
        receiver's frame limit whatever the validator-set size."""
        if getattr(q, "sync_inflight", 0) >= 1:
            self.stats["sync_throttled"] = self.stats.get("sync_throttled", 0) + 1; return
        rows = self.certstore.get_range(a, b, max_bytes=self.MAX_SYNC_BYTES)
        if not rows: return
        try:
            q.put_nowait({"t": "blocks", "items": rows})
            q.sync_inflight = getattr(q, "sync_inflight", 0) + 1
            self.stats[stat] = self.stats.get(stat, 0) + 1
        except asyncio.QueueFull:
            pass

    def _serve_lagging(self, q, h):
        """V-038: a peer still voting at a height we have already committed is stuck there (e.g. a
        partition cut it off between precommit quorum and delivery, so it never saw the commit). Hand
        it the finality certificate(s) it is missing, as Tendermint does with its last commit. Rate
        limited per connection and height. Gaps >= SYNC_LAG are also covered by the sync loop."""
        if self.certstore is None or q is None: return
        # V-045: a late vote is normal (the slowest validator's precommit lands after quorum) and
        # votes are RELAYED, so the connection it arrived on is usually not the voter and not stuck.
        # Serving on every past-height vote re-sent a full block + certificate ~1.5x/s per node in
        # the 72h soak. Serve only a peer that has NOT reported this height, and only once the grace
        # period after our own commit has passed: a genuinely stuck peer keeps voting at h every
        # round timeout, so it is still served, one grace period later.
        if getattr(q, "status_h", 0) >= h:
            self.stats["lag_skip_has"] = self.stats.get("lag_skip_has", 0) + 1; return
        t_c = self._commit_t.get(h)
        if t_c is not None and time.monotonic() - t_c < self.LAG_GRACE:
            self.stats["lag_skip_grace"] = self.stats.get("lag_skip_grace", 0) + 1; return
        now = time.monotonic(); last_h, last_t = getattr(q, "last_lag_serve", (None, 0.0))
        if last_h == h and now - last_t < 1.0: return
        q.last_lag_serve = (h, now)
        self._serve_range(q, h, min(h + self.SYNC_BATCH - 1, self.node.height()), "lag_serves")

    def _best_peer_h(self) -> int:
        return max((getattr(q, "status_h", 0) for (_w, q) in list(self.peers.values())), default=0)

    async def _sync_loop(self):
        """Announce our height; when we fall >= SYNC_LAG behind the best peer, request a verified
        block range to catch up. Catch-up applies ONLY certificate-verified blocks (never trusts a
        serving peer), so recovery after extended downtime cannot fork or inflate supply."""
        while self.running:
            await asyncio.sleep(1.0)
            try:
                await self._bcast({"t": "status", "h": self.node.height()})
                self._max_peer_h = self._best_peer_h()
                gap = self._max_peer_h - self.node.height()
                if gap >= self.SYNC_LAG:
                    now = time.monotonic()
                    if now - self._last_sync_req >= self.SYNC_MIN_INTERVAL:
                        self._last_sync_req = now; self.syncing = True
                        a = self.node.height() + 1
                        b = min(self._max_peer_h, a + self.SYNC_BATCH - 1)
                        await self._bcast({"t": "get_blocks", "frm": a, "to": b})
                else:
                    self.syncing = False
            except Exception:
                pass

    async def _timeout_loop(self):
        while self.running:
            await asyncio.sleep(0.2)
            if self.engine and time.monotonic() > self.round_deadline and not self.engine.decision:
                # advance the engine's step/round on timeout
                if self.engine.step == PROPOSE: self.engine.on_timeout(PROPOSE)
                elif self.engine.step == PREVOTE: self.engine.on_timeout(PREVOTE)
                else:
                    self.engine.on_timeout(PRECOMMIT)       # round change
                    self._propose_if_proposer()
                self.round_deadline = time.monotonic() + self.round_timeout
                await self._pump_engine()

    async def _diag_loop(self):
        """Env-gated (CAIRN_DIAG) liveness tracer: append per-interval consensus state to
        <datadir>.diag so a stall can be diagnosed post-hoc (height/round/step/locked/peers/recv).
        No effect unless CAIRN_DIAG is set."""
        path = self.node.path + ".diag"
        last_recv = 0
        while self.running:
            await asyncio.sleep(0.5)
            e = self.engine
            rec = {"t": round(time.monotonic(), 2), "me": self.me[:8],
                   "h": self.node.height(), "er": (e.round if e else -1),
                   "estep": (e.step if e else "?"), "ehh": (e.height if e else -1),
                   "locked_r": (e.locked_round if e else -1),
                   "lockedval": (str(e.locked_value)[:8] if e and e.locked_value else None),
                   "decided": bool(e.decision) if e else False,
                   "peers": len(self.peers), "max_peer_h": self._max_peer_h,
                   "qdepth": sum(q.qsize() for (_w, q) in self.peers.values()),
                   "drops": self.stats["bcast_drops"],
                   "bcasts": self.stats.get("bcasts", 0), "sent": self.stats.get("sent", 0),
                   "paddrs": ",".join(sorted(a.rsplit(".", 1)[-1] for a in self.peers)),
                   "recv": self.stats["recv"], "d_recv": self.stats["recv"] - last_recv,
                   "prop": self.stats["proposals"], "pv": self.stats["prevotes"],
                   "pc": self.stats["precommits"], "committed": self.stats["committed"],
                   "dvf": self.stats.get("drop_vote_future", 0),
                   "dvp": self.stats.get("drop_vote_past", 0),
                   "dpf": self.stats.get("drop_prop_future", 0),
                   "rskip": self.stats.get("round_skips", 0)}
            if e:
                # per-round tallies at the current height: r -> "pv:<n>[<k> distinct vals] pc:<n>"
                tal = {}
                for r in sorted(set(e.prevotes) | set(e.precommits)):
                    pv = e.prevotes.get(r, {}); pc = e.precommits.get(r, {})
                    pvv = {}; pcv = {}
                    for _v, val in pv.items(): pvv[str(val)[:6]] = pvv.get(str(val)[:6], 0) + 1
                    for _v, val in pc.items(): pcv[str(val)[:6]] = pcv.get(str(val)[:6], 0) + 1
                    tal[r] = {"pv": pvv, "pc": pcv}
                rec["tally"] = tal
                rec["props"] = sorted(e.proposals)
                rec["has_blk"] = sum(1 for b in self.blocks.values() if b.height == e.height)
            last_recv = self.stats["recv"]
            try:
                with open(path, "a") as f: f.write(json.dumps(rec) + "\n")
            except Exception: pass

    def _src_kw(self):
        return {"local_addr": (self.host, 0)} if self.bind_src else {}

    async def _reconnect(self):
        """One independent dialer per bootstrap peer (V-037). Previously a single loop dialed peers
        SERIALLY with no connect timeout, so one silent peer (powered-off host: SYNs never
        answered) blocked reconnection to every peer after it for ~2 minutes, network-wide."""
        dialers = [asyncio.create_task(self._dial_loop(h, p)) for (h, p) in self.bootstrap
                   if (h, p) != (self.host, self.port)]
        try:
            await asyncio.gather(*dialers)
        finally:
            for t in dialers: t.cancel()

    async def _dial_loop(self, h, p):
        import random
        a = "%s:%d" % (h, p)
        backoff = 0.5
        while self.running:
            if a in self.peers:
                backoff = 0.5
                await asyncio.sleep(1.0); continue
            try:
                if self.tls:
                    from . import transport as T
                    peer_cert = self.tls["peer_certs"].get((h, p))
                    if peer_cert is None: return                 # unknown peer -> never connect
                    cctx = T.client_context(self.tls["cert"], self.tls["key"], peer_cert, self.tls["network"])
                    coro = asyncio.open_connection(h, p, ssl=cctx, server_hostname="cairn",
                                                   ssl_handshake_timeout=T.HANDSHAKE_TIMEOUT, **self._src_kw())
                    limit = self.CONNECT_TIMEOUT + T.HANDSHAKE_TIMEOUT
                else:
                    coro = asyncio.open_connection(h, p, **self._src_kw())
                    limit = self.CONNECT_TIMEOUT
                r, w = await asyncio.wait_for(coro, limit)
                asyncio.create_task(self._handle(r, w))
                backoff = 0.5
                await asyncio.sleep(1.0)                          # let _handle register the peer
            except Exception as e:
                self.stats["dial_fail"] = self.stats.get("dial_fail", 0) + 1
                if os.environ.get("CAIRN_DEBUG"):
                    import sys; print(f"[conn-err {h}:{p}] {type(e).__name__}: {e}", file=sys.stderr)
                await asyncio.sleep(backoff * (0.5 + random.random()))   # jittered: no reconnect storms
                backoff = min(backoff * 2, self.DIAL_BACKOFF_MAX)

    async def serve(self, duration):
        if self.tls:
            from . import transport as T
            sctx = T.server_context(self.tls["cert"], self.tls["key"],
                                    self.tls["all_peer_certs"], self.tls["network"])
            server = await asyncio.start_server(self._handle, self.host, self.port,
                                                ssl=sctx, ssl_handshake_timeout=T.HANDSHAKE_TIMEOUT)
        else:
            server = await asyncio.start_server(self._handle, self.host, self.port)
        await asyncio.sleep(self.warmup)                    # let peers connect (longer for TLS)
        self._start_height(); await self._pump_engine()
        tasks = [asyncio.create_task(self._reconnect()), asyncio.create_task(self._timeout_loop()),
                 asyncio.create_task(self._sync_loop())]
        if os.environ.get("CAIRN_DIAG"):
            tasks.append(asyncio.create_task(self._diag_loop()))
        await asyncio.sleep(duration)
        self.running = False
        for t in tasks: t.cancel()
        for (w, q) in list(self.peers.values()):
            try: w.close()
            except Exception: pass
        server.close()
