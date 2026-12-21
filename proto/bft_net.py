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
import asyncio, json, os, random, re, sqlite3, sys, threading, time, hashlib, zlib
from collections import OrderedDict
from collections.abc import Mapping
from . import codec
from .crypto_core import SuiteRegistry, address
from .bft import Engine, Proposal, Vote, QC, PROPOSE, PREVOTE, PRECOMMIT, COMMIT, NIL
from .consensus_min import Block, Tx, verify_tx, overlay, apply_tx
from .node import Node
from .p2p import tx_from_dict, tx_to_dict, block_to_dict, block_from_dict
from .mempool import Mempool
from . import admission as adm
from . import peerbook as PB
from . import pqkex as PQ
from .evidence import wire_vote_ok, wire_prop_ok
from .checkpoints import CheckpointConflict
from .blocktime import BlockFromFuture, recent_times as bt_recent
from .certstore import minimal_quorum
from .evidence import (SUITE, vote_bytes, proposal_bytes, qc_digest, block_id, verify_sig, strict_vote,
                       make_evidence, MAX_EVIDENCE_PER_BLOCK, signer)

STEP_RANK = {PREVOTE: 1, PRECOMMIT: 2}

# Software version announced in the connection greeting (RC3.1). Informational only: it is self-reported
# (since V-105 the peer signs it, as part of its whole greeting, so nobody between the peers can alter
# it, but the peer can still claim anything), so nothing may ever be decided by it. It lets an operator
# see how far a rolling upgrade has got. Greeting version 3 checks every field (proto.transport
# check_hello): "sw" must be printable ASCII of at most SW_MAX characters or absent.
SOFTWARE_VERSION = "cairn-rc7"
SW_MAX = 32


def clean_sw(v) -> str:
    """A peer's announced version, as shown to an operator: printable ASCII, at most SW_MAX characters;
    anything else (absent, wrong type, too long, control characters) becomes ""."""
    if not isinstance(v, str) or not (0 < len(v) <= SW_MAX) or not all(" " < c <= "~" for c in v):
        return ""
    return v


# Sync replies may travel compressed: the requester asks with "z": 1 and the server answers with a
# frame that starts with ZFRAME (a JSON frame never starts with a NUL byte) followed by zlib data.
# Peers that never ask never receive one. Signatures and keys are hex text, which compresses to
# about 44% at level 3 (measured on real replies, 2026-12-18).
ZFRAME = b"\x00z1"
ZLEVEL = 3
FRAME_MAX = 8_000_000        # largest frame accepted, on the wire and after decompression


class _Seen:
    """V-076: message ids seen recently, in two generations of at most `cap` each. The old plain set
    grew without limit between heights (junk frames each added an id) and was then emptied at once,
    which let every recent message be replayed as new."""
    def __init__(self, cap):
        self.cap = cap; self.cur = set(); self.old = set()
    def __contains__(self, k): return k in self.cur or k in self.old
    def add(self, k):
        self.cur.add(k)
        if len(self.cur) >= self.cap: self.old, self.cur = self.cur, set()
    def discard(self, k): self.cur.discard(k); self.old.discard(k)
    def __len__(self): return len(self.cur) + len(self.old)


def _content_key(t, m):
    """What makes a vote or proposal the same message, whatever its spacing or field order."""
    try:
        if t == "vote":
            parts = [t, m["h"], m["r"], m["s"], m["b"], m["v"], m["sig"], m.get("again")]
        else:
            parts = [t, m["r"], m["bid"], m["v"], m.get("vr", -1), m["sig"], m.get("qc"),
                     sorted(sv.get("sig", "") for sv in m.get("qc_sigs", []))]   # the QC is unsigned (V-079)
        return "c" + hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()[:30]
    except (KeyError, TypeError, ValueError):
        return None


def _loopback(ip: str) -> bool:
    return ip.startswith("127.") or ip in ("::1", "localhost")


def _hs_keys(ip: str):
    """X-2: the groups an unfinished inbound handshake counts against: (host, subnet). IPv4: the
    address and its /24. IPv6: the /64 (what one subscriber usually holds, so one host cannot take
    a slot per address) and the /48. An IPv4-mapped IPv6 address counts as the IPv4 address."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ("h:" + str(ip), "n:" + str(ip))
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped
    p = a.packed
    if a.version == 4:
        return ("h:" + str(a), "n:%d.%d.%d" % (p[0], p[1], p[2]))
    return ("h:" + p[:8].hex(), "n:" + p[:6].hex())


def decode_frame(raw: bytes):
    """(message, decoded size). A compressed frame must decompress, completely and within FRAME_MAX,
    to a sync reply ("blocks"); anything else is refused (no compressed votes or proposals, whose
    raw bytes are relayed to other peers as received)."""
    if raw[:1] != b"\x00":
        return json.loads(raw), len(raw)
    if raw[:len(ZFRAME)] != ZFRAME:
        raise ValueError("unknown frame encoding")
    d = zlib.decompressobj()
    out = d.decompress(raw[len(ZFRAME):], FRAME_MAX + 1)
    if len(out) > FRAME_MAX or d.unconsumed_tail or d.unused_data or not d.eof:
        raise ValueError("compressed frame too large, truncated or padded")
    m = json.loads(out)
    if not isinstance(m, dict) or m.get("t") != "blocks":
        raise ValueError("only sync replies may be compressed")
    return m, len(out)


class RawFrame(Mapping):
    """A wire message whose JSON encoding already exists (a relayed message's received bytes, or a
    sync reply spliced from stored JSON). The writer sends `raw` unchanged; the message is decoded
    lazily only if something reads its fields. Avoids a decode + re-encode per relay / per reply."""
    __slots__ = ("t", "raw", "_d")
    def __init__(self, t, raw: bytes):
        self.t = t; self.raw = raw; self._d = None
    def _dec(self):
        if self._d is None: self._d = decode_frame(self.raw)[0]
        return self._d
    def __getitem__(self, k): return self.t if k == "t" else self._dec()[k]
    def get(self, k, default=None): return self.t if k == "t" else self._dec().get(k, default)
    def __iter__(self): return iter(self._dec())
    def __len__(self): return len(self._dec())


def build_blocks_frame(db, a: int, b: int, max_bytes: int, rid=None, lookup=None):
    """Build a `blocks` sync reply for heights a..b from the cert store (V-046), with the same JSON
    bytes the store's old format held (certstore.wire_json: the wire format is unchanged). Contiguous
    from `a`, stops at the first gap, at most `max_bytes` (always at least one block). `lookup`: the
    connection's certstore.Interned cache. Returns (RawFrame | None, n_blocks)."""
    from .certstore import Interned, wire_json
    lookup = lookup or Interned(db)
    parts = []; size = 0; expect = int(a)
    for h, bid, blk, cert in db.execute(
            "SELECT height, bid, blk, cert FROM certs WHERE height BETWEEN ? AND ? ORDER BY height",
            (int(a), int(b))):
        if h != expect:
            break
        piece = b'{"height": %d, "bid": "%s", "blk": %s, "cert": %s}' % (
            h, bid.encode(), wire_json(blk, lookup), wire_json(cert, lookup))
        if parts and size + len(piece) > max_bytes:
            break
        parts.append(piece); size += len(piece) + 2; expect += 1
    if not parts:
        return None, 0
    head = b'{"t": "blocks", ' + (b'"rid": %d, ' % int(rid) if rid is not None else b"") + b'"items": ['
    return RawFrame("blocks", head + b", ".join(parts) + b"]}"), len(parts)


class DoubleSignGuard:
    """Persist every signed (height,round,step)->block_hash; refuse to sign a conflicting one
    even after a crash/restart (prevents a restarted validator from equivocating). Since RC8 (U-11)
    proposals are recorded too, as step "propose"; older releases read such a line as an unknown step
    and ignore it, so the file keeps one form across releases.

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
        self.pending = set()                     # reserved, not yet durable (V-050)
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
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
    def reserve(self, h, r, s, b):
        """V-050: claim (h, r, s) in memory at once, so nothing conflicting can be queued while the
        record is being made durable on the I/O thread. The vote is released only after that."""
        self.signed[(h, r, s)] = b
        if h > self.high_water: self.high_water = h
        self.pending.add((h, r, s))
    def line(self, h, r, s, b): return json.dumps([h, r, s, b]) + "\n"
    def durable(self, h, r, s): self.pending.discard((h, r, s))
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

    def highest_round(self, h) -> int:
        """The highest round at which anything (vote or proposal) was signed at height h, or -1."""
        return max((r for (gh, r, _s) in self.signed if gh == h and type(r) is int), default=-1)


class LockJournal:
    """U-2 (RC8): what Tendermint's write-ahead log gives back after a restart, for the one thing the
    vote log cannot rebuild: the evidence that lets a lock be released.

    A validator that sees more than 2/3 of the stake prevote a block in a round takes that block as
    its "valid value" (and, if it is still in the prevote step, locks on it and precommits it). Its
    next proposal must re-propose that block with the signed prevotes as proof (V-022/V-079); peers
    locked on an older value are released only by such a proof. The vote log (chain.db.votes) keeps
    the lock (V-065) but not the block or the prevotes, so before RC8 a restart of validators holding
    more than 1/3 while locked on an unfinalized block halted that height for good.

    The file is chain.db.pol, beside the vote log. Each record is one JSON line {"h", "r", "b", "blk",
    "pv"}: height, round, block id, the block
    (or null if we never received it) and the >2/3 signed prevotes for it at that round. It is made
    durable BEFORE the precommit for that block is signed (ConsensusValidator._emit_vote), so every
    lock on disk has its proof on disk. Only the current height matters: when a new height starts,
    a file that holds nothing for it is emptied. A torn last line is ignored. Restored records are
    checked like any received certificate (signatures, validator set, > 2/3), so a damaged or
    edited file can cost liveness, never safety: the locking rules themselves are unchanged."""
    def __init__(self, path):
        self.path = path
        self.done = set()                            # (h, r, b) already durable (or restored)
        self.writer = None                           # a durable.VoteLogWriter while serving

    _H = re.compile(r'\{"h":(\d+),')

    @classmethod
    def _height(cls, line):
        """A record's height from the start of its line (records are written with "h" first), without
        parsing the block it carries; None if unreadable."""
        m = cls._H.match(line)
        return int(m.group(1)) if m else None

    def load(self, h) -> list:
        out = []
        try:
            with open(self.path) as f:
                for line in f:
                    if self._height(line) != h: continue
                    try:
                        rec = json.loads(line)
                        if isinstance(rec, dict) and rec.get("h") == h: out.append(rec)
                    except Exception: pass                   # e.g. a torn last line
        except FileNotFoundError:
            pass
        return out

    def reset(self, h):
        """At the start of height h: empty the file if it holds nothing for h or later. Not forced to
        disk: a record of a lower height that survives a crash is ignored by load()."""
        try:
            if os.path.getsize(self.path) == 0: return
        except OSError:
            return
        with open(self.path) as f:
            for line in f:
                lh = self._height(line)
                if lh is not None and lh >= h: return
        if self.writer is not None: self.writer.submit_truncate()
        else: open(self.path, "w").close()
        self.done = {k for k in self.done if k[0] >= h}

    @staticmethod
    def line(rec) -> str: return json.dumps(rec, separators=(",", ":")) + "\n"

    def write_sync(self, rec):
        with open(self.path, "a") as f:
            f.write(self.line(rec)); f.flush(); os.fsync(f.fileno())


class ConsensusValidator:
    def __init__(self, node: Node, me: str, pk: bytes, sk: bytes,
                 stakes: dict[str, int], host: str, port: int, bootstrap, reg=None, tls=None,
                 serve_sync: bool = True, bind_src: bool = False, block_interval: float = 0.0,
                 disk_guard=None, cert_retain: int | None = None,
                 history_depth: int | None = None, sync_budget_bps: int | None = None,
                 min_fee_per_byte: int = 0, checkpoints: dict | None = None,
                 ws_window: int | None = None, ws_mode: str | None = None, ws_window_s: int | None = None,
                 test_transport: bool = False):
        self.node = node; self.me = me; self.pk = pk; self.sk = sk
        # X-6 (RC8): pinned (classical TLS only) and plaintext transport are for test networks. On a
        # chain with a chain id (every chain with on-chain admission) they are refused unless the node
        # and every peer it dials are on this machine (loopback), or the caller passes
        # test_transport=True (test harnesses that use other addresses). cairn_node uses open mode only.
        if not (tls and tls.get("mode") == "open") and not test_transport:
            from .transport import chain_tag
            if chain_tag(getattr(node, "chain_id", None)) and not (
                    _loopback(str(host)) and all(_loopback(str(h)) for (h, _p) in (bootstrap or ()))):
                raise ValueError("only open-mode transport (TLS 1.3 + the post-quantum greeting) may be used on a "
                                 "chain with a chain id; pinned and plaintext transport are for test networks "
                                 "(pass test_transport=True in a test harness)")
        # V-094: `me` is the validator ACCOUNT this node acts for; `ident` is the address of the key it
        # holds (its network identity). They differ when the account registered a separate consensus
        # key: the node then signs with that key only, and never holds the account (funds) key.
        self.ident = address(SUITE, pk)
        # V-080 trusted checkpoints {height: block id} (node policy, enforced by Node.check_block and
        # finality.incremental_sync) and the weak-subjectivity guard: `ws_window` blocks (the unbonding
        # delay), `ws_mode` "refuse" (sync stops at the window's edge) or "warn" (sync on, flagged);
        # None = no guard (every existing caller and test). V-106: `ws_window_s`, the same window in
        # seconds (proto.checkpoints.ws_window_seconds), adds a check by this node's own clock of the
        # newest trusted block's time, which peers cannot falsify (None: tip check only).
        if checkpoints is not None: node.set_checkpoints(checkpoints)
        if ws_mode not in (None, "refuse", "warn"): raise ValueError("ws_mode must be 'refuse' or 'warn'")
        self.ws_window = ws_window if ws_mode else None; self.ws_mode = ws_mode if ws_window else None
        self.ws = None                                   # None (not decided) / "ok" / "stale"
        self._ws_anchor = max([node.height()] + [h for h in getattr(node, "checkpoints", {})])
        self._ws_t0 = None; self._ws_tip = 0; self._ws_said = 0.0; self._ws_hold = None
        self._ws_tip_ok = False; self._ws_why = None                  # V-106: "tip" or "clock" when stale
        self.ws_window_s = ws_window_s if (self.ws_window is not None and ws_window_s) else None
        # V-106 clock check: None (off, or a chain without block times) / "pending" / "ok" / "stale"
        self._ws_clock = "pending" if self.ws_window_s is not None and node.block_time() is not None else None
        self._ws_anchor_time = None                                   # time of the anchor block, once known
        # V-044 storage protection: optional DiskGuard (proto.diskguard). On a CRITICAL level or any
        # storage write failure the validator stops signing and shuts down gracefully, leaving a
        # durable halt marker; diskguard.preflight decides when it may restart.
        self.disk_guard = disk_guard; self.halted = None; self._stop_evt = asyncio.Event()
        self.disk = None                                 # last DiskGuard sample
        # keep only the last `cert_retain` heights of (block, certificate) history (None = all)
        self.cert_retain = cert_retain
        # Target block interval (s). 0 = propose as fast as consensus allows (the default, and what
        # every existing test uses). >0 paces ROUND-0 proposals so a height's proposal is made no
        # earlier than `block_interval` after that height started, and extends the round-0 timeout
        # by the same amount so non-proposers wait for it. Later rounds are not paced.
        self.block_interval = float(block_interval)
        self._t_height_start = 0.0; self._paced_for = None; self._grace_for = None
        self._commit_t = {}                              # height -> monotonic commit time (V-045)
        # bind outbound connections to `host` as source address, so every packet a validator
        # sends is attributable to its IP (used by the kernel-level fault harness). Off by default.
        self.bind_src = bind_src
        self.tls = tls                                   # optional authenticated TLS 1.3 transport
        self.round_timeout = 4.0 if tls else 2.0         # TLS handshakes need more slack
        self.warmup = 3.0 if tls else 1.2
        self.stakes = dict(stakes); self.reg = reg or SuiteRegistry()
        self.host = host; self.port = port; self.bootstrap = bootstrap
        self.peers = {}; self.seen = _Seen(100_000); self.mempool = Mempool()   # V-060/V-061: bounded, checked
        if type(min_fee_per_byte) is not int or min_fee_per_byte < 0:
            raise ValueError("min_fee_per_byte must be a whole number of pebbles, 0 or more")
        self.mempool.min_fee_per_byte = min_fee_per_byte          # node policy (proto.mempool)
        self.guard = DoubleSignGuard(node.path + ".votes")
        self.lockj = LockJournal(node.path + ".pol")    # U-2: the proof behind a lock (RC8)
        self.refused = None                              # U-4: the last finalized block this node refused
        self._refused_said = (None, 0.0)                 # (height, time) of the last such log line
        self._votelog = None                             # V-050 I/O thread, started by serve()
        self._shut = False                               # serve() has ended: sign nothing more
        self._pump_lock = None                           # serializes engine-output handling (V-050)
        self.running = True
        self.engine = None; self.blocks = {}            # block_id -> Block (candidates)
        self.signed_pv = {}                              # (round, validator) -> signed prevote dict (QC evidence)
        self.signed_pc = {}                              # (round, validator) -> signed precommit dict (finality cert)
        self.finalized = {}                              # height -> (block_id, latency)
        self.fin_txs = 0                                 # count of finalized transactions
        self.slashable = []
        # V-030 accountability. `_votes`: every distinct vote of the last VOTE_KEEP heights (late votes
        # included), for commit records and double-sign detection. `_evpool`: offender -> evidence not
        # yet in a block (one per offender: the first one included tombstones the key; RC8 S-2: the
        # one that stays includable longest), persisted across restarts. `_evseen`: height -> {offender:
        # evidence} built from the retained votes, kept as long as they are, to rebuild the pool.
        self.chain = getattr(node, "chain_id", None)
        self._votes = {}; self._vsets = {}; self._vkeys = {}; self._vids = set(); self._evseen = {}
        lag = node.admission.commit_lag if node.admission is not None else 0
        late = node.admission.late_blocks if node.admission is not None else 0
        self._vote_full = 8 + lag    # heights of votes retained whole, for evidence and commit records
        self.VOTE_KEEP = 8 + lag + late  # RC8 (W-4): and commit targets' precommits for late inclusion
        self._chain_halt_logged = False
        self._lag_window = (0.0, 0)  # V-074: (start, lag serves) of the current one-second window
        self._evpath = node.path + ".evidence"; self._evpool = self._load_evidence()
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
        self.SYNC_BATCH = 1000                           # max blocks per get_blocks request (bytes cap governs)
        self.SYNC_MIN_INTERVAL = 0.5                     # (legacy) throttle repeated requests (s)
        # ---- V-046 synchronization scalability ----
        # serving side: a GLOBAL byte budget (token bucket) shared by all peers, a per-peer share of
        # it, a bounded number of pending serve jobs, and a dedicated sync-worker thread that builds
        # replies from stored JSON off the event loop. Requests beyond the budget get a small `busy`
        # reply (backpressure) so the requester moves to another peer instead of waiting.
        self.history_depth = history_depth               # None = serve all history; K = only the last K heights
        self.sync_budget_bps = int(sync_budget_bps or self.SYNC_BUDGET_BPS)
        self._sync_tokens = float(self.sync_budget_bps); self._sync_t = time.monotonic()
        self._sync_pending = 0; self._sync_pool = None; self._tl = threading.local()
        # requesting side: up to SYNC_PARALLEL targeted requests, each to a different peer for a
        # different range, matched by request id; adaptive reply size, timeout + rotation, busy
        # back-off. Replies that arrive ahead of their turn wait (bounded) in _ahead.
        self._reqs = {}; self._req_seq = 0               # rid -> {rid, q, addr, t, frm, to}
        self._todo = []                                  # [frm, to] ranges to (re)request, lowest first
        self._next_frm = 0                               # first height not yet in a request or in _ahead
        self._ahead = {}; self._ahead_bytes = 0          # frm -> (items, req, bytes)
        self._blk_est = 0.0                              # bytes per block in replies (0: not known yet)
        self._draining = False
        self._sync_mb = self.SYNC_REPLY_INIT
        self._peer_busy = {}                             # addr -> monotonic time until which we skip it
        self._lo_cache = (float("-inf"), 1)              # never fresh at start (monotonic may be < 10 s after boot)
        self._cache = OrderedDict(); self._cache_bytes = 0   # V-047: recent gossip, served on "want"
        self._wanted = {}                                # V-047: id -> [asked at, peer, other announcers]
        self._want_n = {}                                # V-047: id(peer) -> outstanding requests to it
        self._holes = set()                              # V-051: committed heights with no stored certificate
        self._fill = None; self._fill_t = 0.0            # outstanding hole-fill request; last attempt
        self._hs_pending = 0; self._hs_out = 0; self._hs_ip = {}; self._banned = {}; self._my_fp = None
        self._hs_tab = {}                                # X-2: unfinished inbound handshakes (see _hs_enter)
        self._dialing = set()                            # X-1: addresses with a dial or handshake in progress
        self._wrong_id_said = set()                      # X-1: (address, identity) already reported
        # U-6: the greeting version this node sends, and the versions it accepts from a peer (a release
        # in a transport transition may accept two; proto.transport.ACCEPTED_VERSIONS)
        from . import transport as _T
        self.auth_version = _T.AUTH_VERSION; self.accepted_versions = frozenset(_T.ACCEPTED_VERSIONS)
        self.pq_limits = {}                              # V-027: frame / byte limits per key (tests lower them)
        self._banned_ip = {}                                      # V-076
        # V-014 discovery (open mode): address table, our signed record, discovered outbound dials
        self.book = None; self._my_rec = None; self._my_rec_t = 0.0
        self.software = SOFTWARE_VERSION                 # announced in the greeting (RC3.1)
        self._outd = {}                                  # addr -> identity it must prove
        self._dials = set()
        self._getaddr_t = float("-inf"); self._addr_cache = None
        # V-014 stale-tip alarm (every mode): no new block for stale_tip_s (None = derived)
        self.stale = False; self.stale_tip_s = None; self._adv_h = -1; self._adv_t = time.monotonic()

    # ---------- framing ----------
    # Sending is DECOUPLED from receiving via a per-peer bounded outbound queue drained by a
    # dedicated writer task. The read loop never blocks on a peer's drain(), which previously
    # deadlocked under TLS (small record buffers) when every node awaited drain while none read.
    #
    # V-046 consensus-priority scheduling: each peer has TWO outbound queues. `q` carries consensus
    # traffic (proposals, votes, txs, status, small control) and is always drained first; `q.sq`
    # (tiny, bounded) carries sync-history replies. A history reply therefore never sits in front of
    # a vote, and because replies are byte-capped (adaptive, <= MAX_SYNC_BYTES), a vote waits at
    # most for one in-progress reply frame. RawFrame payloads are written as-is (no re-encoding).
    async def _writer(self, w, q):
        sq = getattr(q, "sq", None); wake = getattr(q, "wake", None); chan = getattr(q, "chan", None)
        try:
            while self.running:
                if not q.empty():
                    obj = q.get_nowait()
                elif sq is not None and not sq.empty():
                    obj = sq.get_nowait()
                elif wake is not None:
                    wake.clear()
                    if q.empty() and (sq is None or sq.empty()):
                        await wake.wait()
                    continue
                else:
                    obj = await q.get()
                if isinstance(obj, RawFrame):
                    d = obj.raw; t = obj.t
                else:
                    d = json.dumps(obj).encode(); t = obj.get("t")
                # V-027: open-mode connections seal every frame (ChaCha20-Poly1305, keys from ML-KEM-768)
                w.write(chan.seal(d) if chan is not None else len(d).to_bytes(4, "big") + d)
                # V-077: a peer that stops reading is dropped. Without a limit it stayed connected for
                # ever, holding its slot and up to 2,000 queued frames. 60 s for one frame of at most
                # 8 MB: about 130 KB/s, far below any link a node can usefully run on.
                await asyncio.wait_for(w.drain(), self.WRITE_TIMEOUT)
                # instrumentation (V-046): outbound bytes split into sync history vs everything else
                k = "bytes_out_sync" if t == "blocks" else "bytes_out_cons"
                self.stats[k] = self.stats.get(k, 0) + len(d) + 4
                if t == "blocks":
                    q.sync_inflight = max(0, getattr(q, "sync_inflight", 1) - 1)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            if isinstance(e, PQ.LimitReached):           # V-027: this key has sealed enough; a redial rekeys
                self.stats["pq_limit_close"] = self.stats.get("pq_limit_close", 0) + 1
            # A failed write means the connection is unusable. Close it so the reader side fails
            # and the peer is deregistered and redialed (previously the dead peer stayed in
            # self.peers and silently absorbed every broadcast).
            self.stats["writer_fail"] = self.stats.get("writer_fail", 0) + 1
            try: w.close()
            except Exception: pass
    @staticmethod
    def _enqueue(q, obj, sync=False):
        """Put obj on a peer's consensus queue (default) or sync queue; wake its writer.
        Raises asyncio.QueueFull when the chosen bounded queue is full."""
        target = getattr(q, "sq", None) if sync else None
        (target if target is not None else q).put_nowait(obj)
        wake = getattr(q, "wake", None)
        if wake is not None: wake.set()

    # ---------- V-047 bounded gossip ----------
    GOSSIP_INV = True            # False: the old flood (every message, in full, to every peer)
    GOSSIP_TYPES = ("prop", "vote", "tx", "evid")
    FULL_PUSH = 8                # own messages go in full to all validators and to this many full nodes
    CACHE_BYTES = 64_000_000     # recent gossip kept to answer "want"
    HAS_CAP = 4096               # per-peer memory of what that peer already has
    INV_MAX_IDS = 256            # per inv/want message
    WANT_TIMEOUT = 0.5           # s before asking another announcer
    WANTED_CAP = 8192
    PEER_WANT_CAP = 512          # outstanding requests to any one peer: one peer cannot fill the table

    @staticmethod
    def _mid(raw: bytes) -> str:
        return hashlib.sha256(raw).hexdigest()[:16]

    def _mark_has(self, q, mid):
        h = getattr(q, "has", None)
        if h is None: h = q.has = OrderedDict()
        h[mid] = None
        if len(h) > self.HAS_CAP: h.popitem(last=False)

    def _cache_put(self, mid, frame):
        if mid in self._cache: return
        self._cache[mid] = frame; self._cache_bytes += len(frame.raw)
        while self._cache_bytes > self.CACHE_BYTES and self._cache:
            _k, f = self._cache.popitem(last=False); self._cache_bytes -= len(f.raw)

    def _gossip_ok(self, q, t, floor, tx_sink):
        if floor is not None and getattr(q, "status_seen", False) and getattr(q, "status_h", 0) < floor:
            self.stats["gossip_skip_syncing"] = self.stats.get("gossip_skip_syncing", 0) + 1
            return False
        if tx_sink and getattr(q, "role", None) == "f":
            self.stats["gossip_skip_tx_full"] = self.stats.get("gossip_skip_tx_full", 0) + 1
            return False
        return True

    def _send(self, q, obj, stat):
        try: self._enqueue(q, obj); self.stats[stat] = self.stats.get(stat, 0) + 1; return True
        except asyncio.QueueFull: self.stats["bcast_drops"] += 1; return False

    async def _relay(self, t, raw: bytes, src, mid):
        """V-047: pass on a message received from `src`. Peers get a short announcement ("inv") and
        ask for the message only if they lack it ("want"), so each peer receives each message in full
        about once, instead of once from every neighbour."""
        if not self.GOSSIP_INV:
            await self._bcast(RawFrame(t, raw), exclude=src, _legacy=True); return
        self._cache_put(mid, RawFrame(t, raw))
        floor = self.node.height() - self.SYNC_GOSSIP_SKIP if t in ("prop", "vote", "tx") else None
        tx_sink = t == "tx" and self.me in self.stakes
        for (_w, q) in list(self.peers.values()):
            if q is src or mid in getattr(q, "has", ()): continue
            if not self._gossip_ok(q, t, floor, tx_sink): continue
            if self._send(q, {"t": "inv", "ids": [mid]}, "inv_sent"): self._mark_has(q, mid)

    def _want_set(self, mid, q, now, alts):
        self._wanted[mid] = [now, q, alts]; self._want_n[id(q)] = self._want_n.get(id(q), 0) + 1

    def _want_drop(self, mid):
        w = self._wanted.pop(mid, None)
        if w is not None:
            k = id(w[1]); n = self._want_n.get(k, 1) - 1
            if n > 0: self._want_n[k] = n
            else: self._want_n.pop(k, None)

    def _is_val(self, q):
        return self._val_ident(getattr(q, "ident", None))

    async def _on_inv(self, m, q):
        ids = [i for i in (m.get("ids") or [])[:self.INV_MAX_IDS] if isinstance(i, str) and len(i) == 16]
        want = []; now = time.monotonic()
        for mid in ids:
            if q is not None: self._mark_has(q, mid)
            if mid in self.seen: continue
            w = self._wanted.get(mid)
            if w is not None:
                if q is not None and q is not w[1] and q not in w[2]:
                    if len(w[2]) < 8: w[2].append(q)
                    elif self._is_val(q):
                        # V-075: eight fake announcers first used to crowd out every honest one, and
                        # the message was then never fetched. A validator takes a non-validator's place.
                        i = next((i for i, a in enumerate(w[2]) if not self._is_val(a)), None)
                        if i is not None: w[2][i] = q
                continue
            if len(self._wanted) >= self.WANTED_CAP or self._want_n.get(id(q), 0) >= self.PEER_WANT_CAP:
                self.stats["want_cap"] = self.stats.get("want_cap", 0) + 1; break
            self._want_set(mid, q, now, []); want.append(mid)
        if want and q is not None:
            self._send(q, {"t": "want", "ids": want}, "want_sent")

    async def _on_want(self, m, q):
        if q is None: return
        for mid in (m.get("ids") or [])[:self.INV_MAX_IDS]:
            f = self._cache.get(mid) if isinstance(mid, str) else None
            if f is None:
                self.stats["want_miss"] = self.stats.get("want_miss", 0) + 1; continue
            if mid in getattr(q, "served", ()):
                continue                                 # at most once per peer per message
            if self._send(q, f, "want_served"):
                s = getattr(q, "served", None)
                if s is None: s = q.served = OrderedDict()
                s[mid] = None
                if len(s) > self.HAS_CAP: s.popitem(last=False)

    def _retry_wants(self, now):
        live = {id(q) for (_w, q) in list(self.peers.values())}
        for mid, w in list(self._wanted.items()):
            if mid in self.seen: self._want_drop(mid); continue
            if now - w[0] < self.WANT_TIMEOUT: continue
            alts = [a for a in w[2] if id(a) in live and self._want_n.get(id(a), 0) < self.PEER_WANT_CAP]
            alts.sort(key=lambda a: not self._is_val(a))           # V-075: validators first
            self._want_drop(mid)
            if not alts:
                self.stats["want_expired"] = self.stats.get("want_expired", 0) + 1; continue
            q = alts.pop(0); self._want_set(mid, q, now, alts)
            self._send(q, {"t": "want", "ids": [mid]}, "want_retry")

    async def _bcast(self, obj, exclude=None, _legacy=False):
        """Gossip to peers. V-046: never echo a relayed message back to the connection it came from,
        and do not push live consensus traffic (proposals, votes, transactions) to a peer that is
        deep in history sync — it would discard them as future-height messages anyway.
        V-047: our OWN gossip goes in full to every validator and to at most FULL_PUSH full nodes;
        the other full nodes get an announcement and ask for it if they need it."""
        self.stats["bcasts"] = self.stats.get("bcasts", 0) + 1
        t = obj.get("t")
        if self.GOSSIP_INV and not _legacy and t in self.GOSSIP_TYPES:
            frame = obj if isinstance(obj, RawFrame) else RawFrame(t, json.dumps(obj).encode())
            mid = self._mid(frame.raw); self.seen.add(mid); self._cache_put(mid, frame)
            floor = self.node.height() - self.SYNC_GOSSIP_SKIP if t in ("prop", "vote", "tx") else None
            tx_sink = t == "tx" and self.me in self.stakes
            fulls = []
            for (_w, q) in list(self.peers.values()):
                if q is exclude or not self._gossip_ok(q, t, floor, tx_sink): continue
                if getattr(q, "role", None) == "f": fulls.append(q); continue
                if self._send(q, frame, "sent"): self._mark_has(q, mid)
            random.shuffle(fulls)
            for i, q in enumerate(fulls):
                if i < self.FULL_PUSH: ok = self._send(q, frame, "sent")
                else: ok = self._send(q, {"t": "inv", "ids": [mid]}, "inv_sent")
                if ok: self._mark_has(q, mid)
            return
        floor = self.node.height() - self.SYNC_GOSSIP_SKIP if t in ("prop", "vote", "tx") else None
        # V-047 (partial): only validators use mempool transactions (only they propose). A validator
        # is therefore a SINK for transactions: it does not push them on to full nodes, which would
        # only relay them back. Full nodes still relay to everyone, so a wallet's transaction
        # submitted to any full node still reaches the validators.
        tx_sink = t == "tx" and self.me in self.stakes
        for (w, q) in list(self.peers.values()):
            if q is exclude:
                continue
            if floor is not None and getattr(q, "status_seen", False) and getattr(q, "status_h", 0) < floor:
                self.stats["gossip_skip_syncing"] = self.stats.get("gossip_skip_syncing", 0) + 1
                continue
            if tx_sink and getattr(q, "role", None) == "f":
                self.stats["gossip_skip_tx_full"] = self.stats.get("gossip_skip_tx_full", 0) + 1
                continue
            try: self._enqueue(q, obj); self.stats["sent"] = self.stats.get("sent", 0) + 1
            except asyncio.QueueFull: self.stats["bcast_drops"] += 1   # bounded: drop under backpressure

    # ---------- signing ----------
    VOTES_PER_VALIDATOR = 64     # per height: bounds memory against a validator signing many rounds
    LAG_SERVE_EVERY = 2.0        # V-074: s between lag pushes to one connection
    LAG_SERVES_PER_S = 4         # V-074: lag pushes per second, whole node
    MSG_RATE = 2000.0            # V-076: messages/s from one non-validator connection
    MSG_BURST = 10_000
    WRITE_TIMEOUT = 60.0         # V-077: s a single frame may take to leave our send buffer
    ROUND_AHEAD = 64             # V-072: votes/proposals at most this many rounds ahead of ours
    FUTURE_VOTE_HEIGHTS = 4      # V-072: votes at most this many heights beyond our next one
    NEXT_HEIGHT_BLOCKS = 8       # V-072: proposals held for the next height

    def _sign_vote(self, rnd, step, bh, height=None):
        h = self.node.height() + 1 if height is None else height
        return self.reg.sign(SUITE, "vote", self.sk, vote_bytes(h, rnd, step, bh, self.chain,
                                                                 self._signer(self.me, h)[1]))
    def _verify_vote(self, m) -> bool:
        if m["b"] == "" or m["s"] not in STEP_RANK: return False     # NIL is null on the wire, only
        want, sv = self._signer(m["v"], m["h"])
        return verify_sig(self.reg, want, m["pk"],
                          vote_bytes(m["h"], m["r"], m["s"], m["b"], self.chain, sv), m["sig"])

    # ---------- consensus keys (V-094) ----------
    def _keys_at(self, h) -> dict:
        """The consensus keys in force at height h (cached per height; reset with _vsets)."""
        if self.node.admission is None or not isinstance(h, int): return {}
        if h not in self._vkeys:
            f = getattr(self.node, "consensus_keys_at", None)
            keys = f(h) if f is not None else {}
            if not self._key_known(h): return keys       # a later block may still change it: no cache
            self._vkeys[h] = keys
        return self._vkeys[h]

    def _signer(self, v, h):
        """(address v's signing key must have at height h, validator named in the preimage or None)."""
        return signer(self._keys_at(h), v)

    def _can_sign(self, h) -> bool:
        """Our key is the one the chain expects for our account at height h. False before a newly
        registered consensus key takes effect (and after the account moved to another key): the node
        then stays silent instead of sending votes every peer must refuse."""
        return self._signer(self.me, h)[0] == self.ident

    def _key_known(self, h) -> bool:
        """The keys in force at h follow from our committed state (h <= next height). A signature
        for a later height that fails may only mean we have not seen its key change yet."""
        return not isinstance(h, int) or h <= self.node.height() + 1

    def _val_ident(self, ident) -> bool:
        """Is `ident` (a peer's network identity) a validator's key: its account or its consensus key?"""
        return ident in self.stakes or ident in self._vids

    def _known_validator(self, v, h) -> bool:
        """Is v a validator now, or in the set in force at the (recent) height h? Votes and proposals
        around a set change may come from a validator that just left or is just joining."""
        if v in self.stakes: return True
        cur = self.node.height()
        if self.node.admission is None or not isinstance(h, int) or abs(h - cur) > self.VOTE_KEEP:
            return False
        if h not in self._vsets: self._vsets[h] = self.node.validator_set_at(h)
        return v in self._vsets[h]

    # ---------- accountability (V-030) ----------
    def _note_vote(self, m):
        """Retain a verified vote; return new evidence if it conflicts with one we hold."""
        if self.node.admission is None: return None
        h = m["h"]; cur = self.node.height() + 1
        if not cur - self.VOTE_KEEP < h <= cur: return None
        d = self._votes.setdefault(h, {}); k = (m["v"], m["r"], m["s"])
        old = d.get(k)
        if old is None:
            if sum(1 for x in d if x[0] == m["v"]) < self.VOTES_PER_VALIDATOR: d[k] = m
            return None
        if old["b"] == m["b"]: return None
        ev = make_evidence(old, m)
        self._evseen.setdefault(h, {}).setdefault(m["v"], ev)        # S-2: to rebuild the pool from
        return ev

    # RC8 (S-2): a pooled item gives way to evidence of the same validator whose infraction height is at
    # least evidence_max_age / EVID_NEWER later. Evidence is accepted for a suffix of infraction heights,
    # so the later one stays includable at least as long. The step bounds how often one validator's
    # items can replace each other (and be relayed): at most EVID_NEWER times per evidence window,
    # and only until one of them is included and tombstones the key.
    EVID_NEWER = 8
    EVID_REANNOUNCE = 10         # S-8: heights between re-announcements of pooled evidence to every peer

    def _ev_newer(self, ev, old) -> bool:
        try: h, oh = ev["a"]["h"], old["a"]["h"]
        except Exception: return False
        step = max(1, self.node.admission.evidence_max_age // self.EVID_NEWER)
        return type(h) is int and type(oh) is int and h >= oh + step

    def _pool_evidence(self, ev, q=None) -> bool:
        """Validate evidence against our state and keep it. True if it is new to us (so: relay it):
        nothing pooled yet for its validator, or it is newer than what is (_ev_newer). An older or
        equal item never displaces a pooled one (review S-2: an expiring decoy used to hold the only
        slot, and the real evidence was dropped)."""
        if self.node.admission is None: return False
        try: v, h = ev["a"]["v"], ev["a"]["h"]
        except Exception: v = h = None
        old = self._evpool.get(v) if isinstance(v, str) else None
        if old is not None and not self._ev_newer(ev, old): return False
        at = max(self.node.height(), h if isinstance(h, int) and h <= self.node.height() + 1 else 0) + 1
        err = adm.evidence_error(self.reg, self.node.state, ev, at, self.node.admission)
        if err:
            self.stats["ev_rejected"] = self.stats.get("ev_rejected", 0) + 1
            if "signature" in err: self._penalize(q, 25, "bad_evidence")    # never true of an honest relay
            return False
        self._evpool[v] = ev; self._save_evidence()
        self.stats["ev_pooled"] = self.stats.get("ev_pooled", 0) + 1
        if old is not None: self.stats["ev_replaced"] = self.stats.get("ev_replaced", 0) + 1
        return True

    def _rebuild_evidence(self) -> int:
        """S-2: re-pool evidence built from the retained votes for any validator that has nothing in
        the pool (after a prune, a restart or a dropped item), newest infraction first."""
        n = 0
        for h in sorted(self._evseen, reverse=True):
            for v, ev in sorted(self._evseen[h].items()):
                if v not in self._evpool and not adm.jail_info(self.node.state, v)[1] and self._pool_evidence(ev):
                    n += 1
        if n: self.stats["ev_rebuilt"] = self.stats.get("ev_rebuilt", 0) + n
        return n

    def _announce_evidence(self, h, everyone=False):
        """S-8: send pooled evidence to peers that may lack it: to every peer every EVID_REANNOUNCE
        heights (or when `everyone`), else only to connections that have not had it yet. The message
        carries the height ("at"), so its bytes are new and a peer whose pool lost the item takes it
        again; a peer that holds it already drops it without relaying it (_pool_evidence)."""
        if not self._evpool or not self.peers: return
        everyone = everyone or h % self.EVID_REANNOUNCE == 0
        items = [self._evpool[v] for v in sorted(self._evpool)][:2 * MAX_EVIDENCE_PER_BLOCK]
        for (_w, q) in list(self.peers.values()):
            if not everyone and getattr(q, "ev_told", False): continue
            q.ev_told = True
            for ev in items: self._send(q, {"t": "evid", "e": ev, "at": h}, "ev_announced")

    def _drop_invalid_evidence(self, height):
        """S-8: drop only the pooled items that cannot be included at `height` on their own."""
        drop = [v for v, e in self._evpool.items()
                if adm.evidence_error(self.reg, self.node.state, e, height, self.node.admission) is not None]
        if drop:
            for v in drop: del self._evpool[v]
            self._save_evidence()

    def _load_evidence(self) -> dict:
        try:
            with open(self._evpath) as f: return {e["a"]["v"]: e for e in json.load(f)}
        except Exception: return {}

    def _save_evidence(self):
        try:
            with open(self._evpath + ".tmp", "w") as f: json.dump(list(self._evpool.values()), f)
            os.replace(self._evpath + ".tmp", self._evpath)
        except Exception: self.stats["ev_save_fail"] = self.stats.get("ev_save_fail", 0) + 1

    def _prune_evidence(self):
        """After a block: drop evidence that can no longer be included (punished or expired)."""
        p = self.node.admission; h = self.node.height() + 1
        drop = [v for v, e in self._evpool.items()      # V-104: the age rule counts time as well
                if not adm.evidence_fresh(self.node.state, e["a"]["h"], h, p)
                or adm.jail_info(self.node.state, v)[1]]
        if drop:
            for v in drop: del self._evpool[v]
            self._save_evidence()

    def _select_evidence(self, height) -> list:
        out = []
        for v in sorted(self._evpool):
            if len(out) >= MAX_EVIDENCE_PER_BLOCK: break
            if adm.evidence_error(self.reg, self.node.state, self._evpool[v], height, self.node.admission) is None:
                out.append(self._evpool[v])
        return out

    def _late_votes(self, height) -> list:
        """RC8 (W-4): the precommits we hold that open commit records (adm.late_pending) still count
        absent, for the block at `height` (each the lowest round we hold; never more than are open). So a
        proposer that left an online validator's precommit out of its record cannot get it jailed: the
        next honest proposer adds it."""
        p = self.node.admission
        if p is None or not p.late_blocks: return []
        out = []
        for _rh, t, bid, absent in adm.late_pending(self.node.state):
            held = self._votes.get(t, {})
            for v, _k, _w in absent:
                best = min((m for (x, _r, s), m in held.items() if x == v and s == PRECOMMIT and m.get("b") == bid
                            and wire_vote_ok(m)), key=lambda m: m["r"], default=None)
                if best is not None: out.append(strict_vote(best))
        return sorted(out, key=lambda m: (m["h"], m["v"]))

    def _chain_halted(self):
        """RC8 (W-1): [height, reason] once the chain has halted (no member of the set is eligible)."""
        return adm.halted(self.node.state) if self.node.admission is not None else None

    def _commit_record(self, height):
        """The commit record the block at `height` must carry: [] if none, None if we cannot supply
        it. Prefers the round with a quorum and every vote we hold for it, late ones included, so slow
        validators are credited. Falls back to the stored certificate (after a restart or sync)."""
        t = adm.commit_target(height, self.node.admission)
        if not t: return []
        bid = next((b for x, b in adm._get(self.node.state, adm.K_BIDS, []) if x == t), None)
        vset = self.node.validator_set_at(t); rounds = {}
        votes = list(self._votes.get(t, {}).values())
        if self.certstore is not None:
            row = self.certstore.get(t)
            if row and row["bid"] == bid: votes += row["cert"]
        for m in votes:
            if not wire_vote_ok(m): continue             # V-070: never let one bad entry break this
            if m["s"] == PRECOMMIT and m["b"] == bid and m["v"] in vset:
                rounds.setdefault(m["r"], {}).setdefault(m["v"], strict_vote(m))
        best = max(rounds.values(), key=lambda d: sum(vset[v] for v in d), default={})
        if sum(vset[v] for v in best) * 3 <= sum(vset.values()) * 2: return None
        return [best[v] for v in sorted(best)]

    async def _resend_commit_votes(self):
        """Restart recovery. If a block needs a commit record that no running node holds any more (all
        of them lost power, and with it the unsynced certificate store), no valid block can be
        proposed. Every validator's own precommit IS durable, in its signing log, so when a round fails
        at such a height each validator signs that same vote again and gossips it."""
        e = self.engine
        if self.node.admission is None or self.halted or e is None or self._chain_halted(): return
        t = adm.commit_target(e.height, self.node.admission)
        if not t or self.me not in self.node.validator_set_at(t) or not self._can_sign(t): return
        for (h, r, s), b in list(self.guard.signed.items()):
            if h == t and s == PRECOMMIT and b and (h, r, s) not in self.guard.pending:
                vm = self._vote_msg(h, r, s, b); vm["again"] = e.round      # distinct bytes: not deduplicated
                self._note_vote(vm); await self._bcast(vm)

    def _vote_msg(self, h, r, s, b):
        return {"t": "vote", "h": h, "r": r, "s": s, "b": b, "v": self.me, "pk": self.pk.hex(),
                "sig": self._sign_vote(r, s, b, h).hex()}

    # ---------- height lifecycle ----------
    def _adopt_scheduled_set(self, h):
        """If the node has a scheduled validator-set transition (Node.set_validator_set), make the
        consensus engine use the set active AT height h. Previously the engine kept the genesis
        stakes forever, so a scheduled transition changed sync verification but not consensus."""
        has = getattr(self.node, "has_set_history", None)        # one row lookup, not the whole history
        if not (has() if has is not None else self.node._meta("vset_transitions", None)):
            return
        active = self.node.validator_set_at(h)
        if active != self.stakes:
            self.node.adopt_set_for(h)
            self.stakes = dict(active)
            self.stats["vset_changes"] = self.stats.get("vset_changes", 0) + 1

    def _start_height(self):
        if getattr(self, "_ws_clock", None) == "pending": self._ws_capture()     # V-106 (live commits)
        h = self.node.height() + 1
        self._adopt_scheduled_set(h)
        self._t_height_start = time.monotonic()
        self.engine = Engine(self.me, h, self.stakes, weighted=self.node.admission is not None)
        self._vsets = {}; self._vkeys = {}
        self._vids = set(self._keys_at(h).values())      # V-094: validators' consensus keys (peer slots)
        if self.node.admission is not None:
            for k in [k for k in self._votes if k <= h - self.VOTE_KEEP]: del self._votes[k]
            for k in [k for k in self._votes if k <= h - self._vote_full]:     # RC8 (W-4): beyond that,
                if adm.commit_target(k + self.node.admission.commit_lag, self.node.admission) != k:
                    del self._votes[k]                   # only commit targets' precommits matter
                else:
                    self._votes[k] = {x: m for x, m in self._votes[k].items() if x[2] == PRECOMMIT}
            for k in [k for k in self._evseen if k <= h - self.VOTE_KEEP]: del self._evseen[k]
            if self._evpool: self._prune_evidence()
            self._announce_evidence(h, everyone=self._rebuild_evidence() > 0)     # S-2, S-8
            ch = self._chain_halted()
            if ch and not self._chain_halt_logged:      # RC8 (W-1): say so once; sign nothing more
                self._chain_halt_logged = True
                print(f"[{self.me[:8]}] CHAIN HALTED at height {ch[0]}: {ch[1]}. No further block is valid; "
                      "only a coordinated release can restart the chain (docs/UPGRADES.md, Emergencies)",
                      file=sys.stderr, flush=True)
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
        mono = time.monotonic()
        for d in (self._banned, self._banned_ip):            # V-076: forget expired bans
            for k in [k for k, t in d.items() if t <= mono]: del d[k]
        if not isinstance(self.seen, _Seen) and len(self.seen) > self._seen_cap:
            self.seen = set()                            # (a plain set put in by a test)
        # V-065: a validator that precommitted a block at this height is LOCKED on it (Tendermint keeps
        # the lock in its write-ahead log). A fresh engine forgot it on restart, so validators that
        # crashed after precommitting could later finalize a different block at the same height. The
        # durable vote log holds every precommit we signed: re-lock on the highest-round one.
        lk = max(((r, b) for (gh, r, st), b in self.guard.signed.items()
                  if gh == h and st == PRECOMMIT and b and type(r) is int), default=None)
        if lk is not None:
            self.engine.locked_round, self.engine.locked_value = lk
            self.stats["lock_restored"] = self.stats.get("lock_restored", 0) + 1
        # U-2: and the valid value with its proof (the >2/3 prevotes) and its block, from the lock journal
        self._restore_valid(h)
        # U-11: resume after the highest round we signed anything in at this height (vote or proposal),
        # so a restarted proposer never signs a second, different proposal for a round. Skipping rounds
        # is always safe (Tendermint's round-skip does the same); the lock is kept.
        r0 = self.guard.highest_round(h) + 1
        if r0 > 0: self.stats["round_resumed"] = r0
        self.engine.start_round(r0)
        self._t_round_start[h] = time.perf_counter()
        self.round_deadline = time.monotonic() + self.round_timeout + (self.block_interval if r0 == 0 else 0)
        self._propose_if_proposer()                      # proposer for this round proposes
        self._last_round = (h, r0)

    def _pol_votes(self, h, r, bid, votes):
        """The votes in `votes` that form a valid prevote certificate for `bid` at (h, r) under our
        current validator set and keys, or None. Used for what we read back from the lock journal."""
        ok = {}
        for m in votes if isinstance(votes, list) else ():
            try:
                if not (wire_vote_ok(m) and m["h"] == h and m["r"] == r and m["s"] == PREVOTE
                        and m["b"] == bid and m["v"] in self.stakes and m["v"] not in ok
                        and self._verify_vote(m)):
                    continue
            except Exception:
                continue
            ok[m["v"]] = strict_vote(m)
        if sum(self.stakes[v] for v in ok) * 3 <= sum(self.stakes.values()) * 2: return None
        return ok

    def _restore_valid(self, h):
        """U-2: rebuild the valid value, its round, its prevote certificate and its block from the lock
        journal. Without them a validator locked on an unfinalized block could never get the others to
        prevote it again (they need the proof), nor prevote anything else (it is locked)."""
        e = self.engine
        self.lockj.reset(h)
        for rec in sorted(self.lockj.load(h), key=lambda x: x["r"] if type(x.get("r")) is int else -1):
            r, bid = rec.get("r"), rec.get("b")
            if type(r) is not int or r < 0 or not isinstance(bid, str) or not bid: continue
            blk = None
            if rec.get("blk") is not None:
                try:
                    blk = block_from_dict(rec["blk"])
                    if blk.height != h or blk.new_root or block_id(blk) != bid: blk = None
                except Exception:
                    blk = None
            if blk is not None: self.blocks[bid] = blk
            pol = self._pol_votes(h, r, bid, rec.get("pv"))
            if pol is None:
                self.stats["lock_journal_bad"] = self.stats.get("lock_journal_bad", 0) + 1; continue
            for v, m in pol.items():
                e.prevotes.setdefault(r, {}).setdefault(v, bid)
                self.signed_pv.setdefault((r, v, bid), m)
            if r > e.valid_round: e.valid_value, e.valid_round = bid, r
            self.lockj.done.add((h, r, bid))
        if e.valid_round >= 0: self.stats["valid_restored"] = self.stats.get("valid_restored", 0) + 1
        lb = self.blocks.get(e.locked_value) if e.locked_value is not NIL else None
        if lb is not None and not self._proposal_valid(e.locked_value, lb):
            # U-3: locked on a block this software refuses (a rule switched at this very height, or a
            # rollback). If validators holding more than 1/3 are in the same state, this height can never
            # be finalized: the lock may not be released without a newer certificate. Say so loudly.
            self.stats["locked_block_refused"] = self.stats.get("locked_block_refused", 0) + 1
            import sys
            print(f"[{self.me[:8]}] WARNING: locked at height {h} (round {e.locked_round}) on block "
                  f"{e.locked_value[:16]}, which this software refuses. If validators holding more than a third "
                  "of the stake are locked on it, this height cannot be finalized: a rule change must take effect "
                  "above the highest height any validator signed (docs/UPGRADES.md, 'If an upgrade fails').",
                  file=sys.stderr, flush=True)

    def _pol_record(self, h, r, bid):
        """The lock-journal record for a prevote quorum on `bid` at (h, r): the block (if we hold it) and
        the signed prevotes that formed the quorum. None if already durable or not buildable."""
        e = self.engine
        if (h, r, bid) in self.lockj.done or e is None or e.height != h: return None
        mine = e.prevotes.get(r, {})
        pv = [m for (rr, v, b), m in sorted(self.signed_pv.items(), key=lambda kv: kv[0][1])
              if rr == r and b == bid and mine.get(v) == bid]
        if sum(self.stakes.get(m["v"], 0) for m in pv) * 3 <= sum(self.stakes.values()) * 2:
            return None                                  # (our own prevote was refused): no proof to keep
        blk = self.blocks.get(bid)
        return {"h": h, "r": r, "b": bid, "blk": block_to_dict(blk) if blk is not None and blk.height == h else None,
                "pv": pv}

    async def _write_pol(self, rec) -> bool:
        """Make a lock-journal record durable. False (and a storage halt) if it could not be."""
        try:
            if self.lockj.writer is None: self.lockj.write_sync(rec)
            else: await asyncio.wrap_future(self.lockj.writer.submit(self.lockj.line(rec)))
        except Exception as ex:
            if not self.running: return False
            self._storage_halt("lock_journal_write_failed", ex); return False
        self.lockj.done.add((rec["h"], rec["r"], rec["b"]))
        self.stats["pol_saved"] = self.stats.get("pol_saved", 0) + 1
        return True

    async def _save_valid(self):
        """U-2: a valid value learned without locking (the quorum arrived after our prevote timeout)
        is kept in the lock journal too, so it can still be proposed after a restart."""
        e = self.engine
        if e is None or e.valid_value is NIL or e.valid_round < 0 or self.halted or self._shut: return
        key = (e.height, e.valid_round, e.valid_value, len(self.signed_pv))
        if key[:3] in self.lockj.done or key == getattr(self, "_pol_tried", None): return
        self._pol_tried = key                            # not buildable yet: retry only when votes change
        rec = self._pol_record(e.height, e.valid_round, e.valid_value)
        if rec is not None: await self._write_pol(rec)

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
            if self.node.admission is not None and e.round >= 1:
                asyncio.ensure_future(self._resend_commit_votes())

    def _propose_if_proposer(self):
        """If we are the proposer for the engine's current round and awaiting a proposal, build a
        valid (nonce-ordered) block and propose it. Shared by height start, round-change timeout,
        and round-skip (V-035) so all three propose identically."""
        e = self.engine
        if self.halted or e is None or e.step != PROPOSE or e.proposer(e.round) != self.me:
            return
        if self._chain_halted(): return                  # RC8 (W-1): no block after the halt is valid
        if not self._can_sign(e.height):                 # V-094: not (yet) our account's key
            self.stats["prop_key_inactive"] = self.stats.get("prop_key_inactive", 0) + 1; return
        if self.block_interval > 0 and e.round == 0:
            wait = self._t_height_start + self.block_interval - time.monotonic()
            if wait > 0:
                if self._paced_for != e.height:
                    self._paced_for = e.height
                    asyncio.get_running_loop().call_later(wait, self._paced_propose, e.height)
                return
        commit = []; evid = []; late = []
        if self.node.admission is not None:
            commit = self._commit_record(e.height)
            if commit is None:                           # cannot build a valid block: let the round pass
                self.stats["prop_no_commit"] = self.stats.get("prop_no_commit", 0) + 1; return
            if commit and e.round == 0 and self._commit_grace(e.height, commit):
                return                                   # a late precommit is in flight: wait briefly
            evid = self._select_evidence(e.height)
            late = self._late_votes(e.height)            # RC8 (W-4)
        # block time (proto.blocktime): our clock, at least the median time past + 1
        mk = lambda txs, ev, lt=(): Block(e.height, self.node.stored_root(), self.me,
                                          reward=self.node.policy.permitted_reward(e.height), txs=txs,
                                          commit=commit, evidence=ev, time=self.node.next_block_time(),
                                          late=list(lt))
        blk = mk(self._select_txs(), evid, late); bid = block_id(blk)
        if late and not self._proposal_valid(bid, blk):  # never let a late precommit cost us the slot
            self.stats["prop_late_invalid"] = self.stats.get("prop_late_invalid", 0) + 1
            blk = mk(self._select_txs(), evid); bid = block_id(blk)
        if evid and not self._proposal_valid(bid, blk):  # never let bad evidence cost us the slot
            self.stats["prop_self_invalid"] = self.stats.get("prop_self_invalid", 0) + 1
            alt = mk([], evid)                           # S-8: the evidence alone, if that is valid;
            if self._proposal_valid(block_id(alt), alt): blk = alt
            else:                                        # else no evidence this time, and drop only
                self._drop_invalid_evidence(e.height)    # what fails on its own (the pool used to be
                blk = mk(self._select_txs(), [])         # cleared for any reason)
            bid = block_id(blk)
        if blk.late: self.stats["late_included"] = self.stats.get("late_included", 0) + len(blk.late)
        self.blocks[bid] = blk
        e.propose(bid, have=lambda b: b in self.blocks and self.blocks[b].height == e.height)

    COMMIT_GRACE = 0.5      # seconds after the target height committed (capped at a quarter round)

    def _commit_grace(self, h, commit) -> bool:
        """Liveness fairness. A validator that is online but slower than the quorum signs its precommit
        after the others have moved on; at full speed (no block_interval) the record for that height may
        be built before the precommit arrives, and an honest validator is then counted absent and can be
        jailed. If we hold a member's PREVOTE for the target height but not its precommit, the precommit
        is very likely in flight: defer this round-0 proposal once, until COMMIT_GRACE after the target
        height committed. A member we heard nothing from (offline) causes no wait. Returns True if the
        proposal was deferred (a timer proposes it later)."""
        if self._grace_for == h: return False
        t = adm.commit_target(h, self.node.admission)
        start = self._t_round_start.get(t + 1)           # when height t committed (t+1 started)
        if start is None: return False
        wait = min(self.COMMIT_GRACE, self.round_timeout / 4) - (time.perf_counter() - start)
        if wait <= 0: return False
        have = {m["v"] for m in commit}; vset = self.node.validator_set_at(t)
        if not any(s == PREVOTE and v in vset and v not in have for (v, _r, s) in self._votes.get(t, {})):
            return False
        self._grace_for = h
        self.stats["commit_grace_waits"] = self.stats.get("commit_grace_waits", 0) + 1
        asyncio.get_running_loop().call_later(wait, self._paced_propose, h)
        return True

    def _paced_propose(self, h):
        e = self.engine
        if e is None or e.height != h or e.round != 0 or e.step != PROPOSE:
            return                                       # height/round moved on meanwhile
        self._propose_if_proposer()
        asyncio.ensure_future(self._pump_engine())

    async def _pump_engine(self):
        """Drain engine.outbox: sign + gossip proposals/votes; apply decision.

        V-050: emitting a vote may now WAIT (its record is made durable on the I/O thread) while the
        event loop keeps running. Messages that arrive meanwhile may add engine output, so the pump is
        serialized by a lock and loops until the engine has nothing more to say. Order is kept: a
        later vote is never sent before an earlier one, and a decision is applied only after our own
        votes before it are durable and sent."""
        if not self.engine: return
        if self._pump_lock is None: self._pump_lock = asyncio.Lock()
        async with self._pump_lock:
            for _ in range(10_000):                      # bounded: each pass consumes engine output
                if not self.engine: return
                self._on_round_change()
                msgs = list(self.engine.outbox); self.engine.outbox.clear()
                await self._emit_all(msgs)
                if self.engine is not None and self.engine.valid_round >= 0: await self._save_valid()
                if self.engine.decision and not self.halted and self.node.height() + 1 == self.engine.height:
                    h0 = self.node.height()
                    await self._commit(self.engine.decision, pump=False)
                    if self.node.height() == h0:
                        return                           # not applied (deferred or failed): no busy loop
                    continue
                if not self.engine.outbox: return

    async def _emit_all(self, msgs):
        for m in msgs:
            if isinstance(m, Proposal):
                blk = self.blocks.get(m.block_hash)
                if blk is not None and self._can_sign(blk.height):
                    if not await self._journal_proposal(blk.height, m.round, m.block_hash): continue
                    self.stats["proposals"] += 1
                    msg = {"t": "prop", "r": m.round, "bid": m.block_hash,
                           "blk": block_to_dict(blk), "v": self.me, "vr": m.valid_round,
                           "pk": self.pk.hex()}          # V-054: proposals are signed
                    q = None
                    if m.valid_round >= 0 and m.qc is not None:
                        # attach the SIGNED prevotes backing the QC so receivers verify it (V-022)
                        sigs = [self.signed_pv[(m.qc.round, v, m.qc.block_hash)] for v in m.qc.voters
                                if (m.qc.round, v, m.qc.block_hash) in self.signed_pv]
                        msg["qc"] = {"h": m.qc.height, "r": m.qc.round, "bh": m.qc.block_hash,
                                     "vset": m.qc.vset, "voters": list(m.qc.voters)}
                        msg["qc_sigs"] = sigs
                        q = qc_digest(msg["qc"], sigs)    # V-079: and sign what is attached
                    msg["sig"] = self.reg.sign(SUITE, "vote", self.sk, proposal_bytes(
                        blk.height, m.round, m.block_hash, m.valid_round, self.chain, q,
                        self._signer(self.me, blk.height)[1])).hex()
                    await self._bcast(msg)
            else:  # Vote
                await self._emit_vote(m)

    async def _journal_proposal(self, h, r, bid) -> bool:
        """U-11: record a proposal in the vote log before signing it, as votes are. A validator then
        never signs two different proposals for one (height, round), even across a restart (a restart
        also resumes after the highest round signed; this is the backstop). The same proposal again
        is allowed. False: do not sign it."""
        if self.halted or self._shut: return False
        if not self.guard.can_sign(h, r, PROPOSE, bid):
            self.stats["prop_refused_signed"] = self.stats.get("prop_refused_signed", 0) + 1; return False
        if (h, r, PROPOSE) in self.guard.signed and (h, r, PROPOSE) not in self.guard.pending:
            return True                                  # already durable (a resend of the same one)
        try:
            if self._votelog is None:
                self.guard.record(h, r, PROPOSE, bid)
            else:
                self.guard.reserve(h, r, PROPOSE, bid)
                await asyncio.wrap_future(self._votelog.submit(self.guard.line(h, r, PROPOSE, bid)))
                self.guard.durable(h, r, PROPOSE)
        except Exception as ex:
            if not self.running: return False
            self._storage_halt("vote_log_write_failed", ex); return False
        return not (self.halted or self._shut)

    async def _emit_vote(self, v: Vote):
        bh = v.block_hash
        if self.halted or self._shut:
            return                                         # V-044: a halted (or stopped) validator never signs
        if self._chain_halted():
            return                                         # RC8 (W-1): the chain halted; nothing to vote on
        if self.me not in self.stakes:
            return                                         # V-046: non-validators never sign or gossip votes
        if not self._can_sign(v.height):
            self.stats["vote_key_inactive"] = self.stats.get("vote_key_inactive", 0) + 1
            return                                         # V-094: our key is not our account's key there
        h = v.height                                       # V-050: never "the current height" after a wait
        if not self.guard.can_sign(h, v.round, v.step, bh or ""):
            return                                         # refuse to equivocate (restart-safe)
        # U-2: a precommit for a block is a lock; its proof (the block and the >2/3 prevotes) goes to the
        # lock journal first, so after a restart the lock can be proved and the block proposed again
        pol = self._pol_record(h, v.round, bh) if v.step == PRECOMMIT and bh else None
        try:
            if self._votelog is None:
                if pol is not None and not await self._write_pol(pol): return
                self.guard.record(h, v.round, v.step, bh or "")
            else:
                # V-050: reserve in memory now, make durable on the I/O thread, sign and send only
                # after the fsync. The loop serves everything else meanwhile.
                self.guard.reserve(h, v.round, v.step, bh or "")
                t0 = time.perf_counter()
                # the proof first, then the vote record: a lock on disk always has its proof on disk
                if pol is not None and not await self._write_pol(pol): return
                await asyncio.wrap_future(self._votelog.submit(self.guard.line(h, v.round, v.step, bh or "")))
                self.stats["vote_fsync_s"] = self.stats.get("vote_fsync_s", 0.0) + time.perf_counter() - t0
                self.guard.durable(h, v.round, v.step)
        except Exception as ex:
            if not self.running:
                return                                     # shutting down: the vote is simply not sent
            # V-044: the vote record could not be made durable, so the vote is NOT signed (the
            # record-before-sign order is what makes the guard restart-safe). Previously the error
            # escaped into the connection handler and silently dropped the peer connection.
            self._storage_halt("vote_log_write_failed", ex); return
        if self.halted or self._shut:
            return                                         # halted or stopped while waiting: stay silent
        self.stats["prevotes" if v.step == PREVOTE else "precommits"] += 1
        vm = self._vote_msg(h, v.round, v.step, bh)
        self._note_vote(vm)
        if self.engine is not None and self.engine.height == h:
            if v.step == PREVOTE and bh:
                self.signed_pv[(v.round, self.me, bh)] = vm   # retain own signed prevote for QC evidence
            elif v.step == PRECOMMIT and bh:
                self.signed_pc[(v.round, self.me, bh)] = vm   # retain own signed precommit for finality cert
        await self._bcast(vm)

    def _proposal_valid(self, bid, blk) -> bool:
        """Tendermint valid(v) (V-052): the block must execute on our committed state. Evaluated
        once per block id. A block that does not apply is prevoted NIL, never finalized."""
        cache = self.__dict__.setdefault("_validity", {})
        r = cache.get(bid)
        if r is None:
            self._note_proposal_time(blk)                # T-4: clock-skew signal for status
            try:
                self.node.check_block(blk); err = None
            except BlockFromFuture as ex:
                # more than MAX_FUTURE ahead of our clock (proto.blocktime): prevote nil, but do not
                # remember the verdict, since the block becomes valid as our clock advances
                self.stats["prop_future"] = self.stats.get("prop_future", 0) + 1
                if os.environ.get("CAIRN_DEBUG"):
                    print(f"[{self.me[:8]}] FUTURE PROPOSAL h={blk.height} bid={bid}: {ex}", flush=True)
                return False
            except Exception as ex:
                err = f"{type(ex).__name__}: {ex}"
            r = err is None
            if not r:
                self.stats["prop_invalid"] = self.stats.get("prop_invalid", 0) + 1
                if os.environ.get("CAIRN_DEBUG"):
                    print(f"[{self.me[:8]}] INVALID PROPOSAL h={blk.height} bid={bid}: {err}", flush=True)
            if len(cache) > 4096: cache.clear()
            cache[bid] = r
        return r

    PER_SENDER_SHARE = 8         # V-068: one sender gets at most limit/8 of a block

    def _select_txs(self, limit=200):
        """Select a nonce-contiguous batch per sender starting at each sender's on-chain nonce+1,
        and TRIAL-APPLY each tx on a scratch overlay (V-052): a tx that would fail (overspend, bond
        below minimum, unbond above stake, disabled kind...) is left out together with the rest of
        that sender's chain. The proposed block therefore always executes.
        V-068: senders are served by the fee of their next transaction, then by arrival (previously
        by address, so a few low-sorting keys could take every block), and each sender gets at most
        limit / PER_SENDER_SHARE transactions per block."""
        by_sender = {}
        for tx in self.mempool.values():
            by_sender.setdefault(tx.frm, []).append(tx)
        for txs in by_sender.values(): txs.sort(key=lambda t: t.nonce)
        arrived = self.mempool._t
        order = sorted(by_sender, key=lambda f: (-by_sender[f][0].fee,
                                                 arrived.get((f, by_sender[f][0].nonce), 0.0), f))
        share = max(1, limit // self.PER_SENDER_SHARE)
        out = []
        trial = overlay(self.node.state)
        h = self.node.height() + 1
        for frm in order:
            txs = by_sender[frm]; taken = 0
            want = self.node.state.nonce(frm) + 1
            for tx in txs:
                if taken >= share: break
                if tx.nonce < want:                        # V-060: nonce already used; never stop at it
                    self.mempool.pop((tx.frm, tx.nonce), None); continue
                if tx.nonce != want: break                 # stop at the first gap
                try:
                    codec.encode(tx_to_dict(tx))           # V-064: never propose what cannot be encoded
                    apply_tx(self.reg, trial, tx, h, self.me, self.node.admission)
                except Exception:
                    self.stats["tx_skipped_invalid"] = self.stats.get("tx_skipped_invalid", 0) + 1
                    self.mempool.pop((tx.frm, tx.nonce), None)
                    break                                  # later txs of this sender depend on it
                out.append(tx); want += 1; taken += 1
                if len(out) >= limit: return out
        return out

    def _finality_cert(self, bid) -> list:
        """The precommits for `bid` from a round that actually reached > 2/3 of stake (V-042). The
        any-round commit rule means that round need not be engine.round. Empty if none did."""
        total = sum(self.stakes.values())
        for rnd in sorted({r for (r, _v, b) in self.signed_pc if b == bid}):
            votes = [m for (r, _v, b), m in self.signed_pc.items() if r == rnd and b == bid]
            if sum(self.stakes.get(m["v"], 0) for m in votes) * 3 > total * 2:
                return votes
        return []

    async def _commit(self, bid, pump=True):
        if self.halted: return                             # V-044: never apply after a storage halt
        if self.node.height() + 1 != self.engine.height: return
        blk = self.blocks.get(bid)
        if blk is None: return
        want = getattr(self.node, "checkpoints", {}).get(blk.height)
        if want is not None and want != bid:             # V-080: neither stored, served nor applied
            self._checkpoint_conflict(CheckpointConflict(blk.height, want, bid), None); return
        # snapshot the block in its PRE-APPLY form (new_root empty) so it re-hashes to `bid`:
        # block_id covers new_root, and apply_block fills new_root in place. The syncing peer
        # recomputes new_root itself, so the served block must match the hashed proposal.
        blk_dict = block_to_dict(blk) if self.certstore is not None else None
        if self.certstore is not None:
            # V-051: store the certificate BEFORE the ledger commit. The old order (ledger, then
            # certificate) left a permanent hole when a crash fell between the two. Now a crash in
            # between leaves a certificate one height ahead of the ledger, which is harmless: the
            # block is finalized, and the node re-applies it on restart (the write is idempotent).
            cert = self._finality_cert(bid)
            if not cert:
                # V-043: never persist (and later SERVE) a certificate we know is below quorum.
                # V-051: remember the height, so the hole is filled from a peer that has it.
                self.stats["cert_incomplete"] = self.stats.get("cert_incomplete", 0) + 1
                self._holes.add(blk.height)
            else:
                try:
                    self.certstore.put(blk.height, bid, blk_dict, cert)
                except Exception as ex:
                    self._cert_write_failed(ex); self._holes.add(blk.height)
                if self.halted: return
        try:
            self.node.apply_block(blk, final=True)         # V-010 enforcement; V-050: one transaction
            self._commit_t[blk.height] = time.monotonic()  # V-045 lag-serve grace
            if len(self._commit_t) > 512:
                for k in sorted(self._commit_t)[:-256]: del self._commit_t[k]
            lat =time.perf_counter() - self._t_round_start.get(blk.height, time.perf_counter())
            self.finalized[blk.height] = (bid, lat)
            self.stats["committed"] += 1; self.fin_txs += len(blk.txs)
            for tx in blk.txs: self.mempool.pop((tx.frm, tx.nonce), None)
            if self.mempool:                             # V-060: drop waiting txs whose nonce is now used
                gone = self.mempool.drop_used(self.node.state, {tx.frm for tx in blk.txs})
                if blk.height % 20 == 0:                 # and, now and then, everyone's (after sync) + expiry
                    gone += (self.mempool.drop_used(self.node.state) + self.mempool.expire()
                             + self.mempool.drop_expired(blk.height + 1))
                if gone: self.stats["tx_dropped_used"] = self.stats.get("tx_dropped_used", 0) + gone
            if self.certstore is not None and blk.height % self.PRUNE_EVERY == 0:
                self._store_upkeep(blk.height)
            if blk.height % self.ckpt_every == 0:        # periodic bounded agreement checkpoint
                self.checkpoints.append([blk.height, blk.new_root.hex(),
                                         self.stats["committed"], self.fin_txs, self.node.state.supply()])
        except CheckpointConflict as e:
            # V-080: the validator set finalized a block our trusted checkpoint contradicts. Never apply
            # it. (Prevotes for it were already refused: Node.block_error fails on it.)
            self._checkpoint_conflict(e, None); return
        except BlockFromFuture as e:
            # finalized by > 2/3, but more than two hours ahead of OUR clock (proto.blocktime). Not
            # invalid: try again when our clock gets there (catch-up sync defers the same way)
            self._future_retry(e)
            return
        except Exception as e:
            from .diskguard import is_storage_error
            if is_storage_error(e):
                # V-044: the block's effects are in memory but not durable; never continue on that
                # state. Stop; on restart the node reloads from the durable ledger and re-syncs.
                self._storage_halt("ledger_write_failed", e); return
            # a finalized block that cannot be applied is a halt condition, not a no-op:
            # surface it instead of silently stalling at this height (U-4: log and status too).
            self.stats["apply_fail"] = self.stats.get("apply_fail", 0) + 1
            self._note_refused(self.engine.height, e, "consensus")
            return
        self._start_height()                               # advance
        if pump: await self._pump_engine()

    REFUSED_SAY_EVERY = 600.0    # s: a refusal at the same height is logged again at most this often

    def _certified(self, it) -> bool:
        """Does a synced item carry a valid finality certificate for its block (> 2/3 of the set at its
        height)? Only such a block is reported as refused: anything else is a bad peer, not a rule."""
        try:
            from .finality import canonical_cert
            blk = block_from_dict(it["blk"]); h = blk.height
            return canonical_cert(h, block_id(blk), it["cert"], self.node.validator_set_at(h), self.reg,
                                  self.node.chain_id, getattr(self.node, "consensus_keys_at", lambda _h: {})(h)) is not None
        except Exception:
            return False

    def _note_refused(self, h, ex, where):
        """U-4: a block that more than 2/3 of the stake finalized does not pass this node's checks. The
        node stays at its height without a fork or a ban (correct: it may be the one running other
        rules), but it must say so. Logged once per height (again every REFUSED_SAY_EVERY s), and kept
        for `cairn_node status` (`refused_block`)."""
        why = f"{type(ex).__name__}: {ex}"[:300]
        self.refused = {"height": h, "reason": why, "via": where, "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        said_h, said_t = self._refused_said; now = time.monotonic()
        if said_h != h or now - said_t >= self.REFUSED_SAY_EVERY or os.environ.get("CAIRN_DEBUG"):
            self._refused_said = (h, now)
            import sys
            print(f"[{self.me[:8]}] REFUSED finalized block {h} ({where}): {why}. This node stays at height "
                  f"{self.node.height()}. The network may be running other rules: check for a release "
                  "(docs/UPGRADES.md). Do not delete chain.db.votes.", file=sys.stderr, flush=True)

    FUTURE_RETRY_MAX = 30.0      # s: longest wait before a deferred future block is tried again

    def _future_retry(self, ex):
        """A finalized block is ahead of our clock (BlockFromFuture). Keep it and retry when the clock
        should have reached it (at most FUTURE_RETRY_MAX from now, so a clock corrected meanwhile is
        noticed): the engine keeps its decision and the pump commits it then. Never a halt or a ban."""
        self.stats["future_deferred"] = self.stats.get("future_deferred", 0) + 1
        import sys
        if self.stats["future_deferred"] % 20 == 1 or os.environ.get("CAIRN_DEBUG"):     # ~every 10 min
            print(f"[{self.me[:8]}] WAITING: {ex}", file=sys.stderr, flush=True)
        delay = min(self.FUTURE_RETRY_MAX, max(0.5, ex.wait + 0.5))
        self._future_hold = (ex.height, time.monotonic() + delay)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return                                       # no running loop (unit use): the caller retries
        t = getattr(self, "_future_timer", None)
        if t is not None and not t.cancelled() and t.when() > loop.time():
            return                                       # a retry is already pending
        def fire():
            self._future_timer = None
            if self.running and not self.halted:
                asyncio.ensure_future(self._pump_engine())
                if self._max_peer_h - self.node.height() >= self.SYNC_LAG: self._request_next()
        self._future_timer = loop.call_later(delay, fire)

    def _future_held(self, h, now) -> bool:
        """True while catch-up of height `h` and above waits for our clock (see _future_retry)."""
        fh = getattr(self, "_future_hold", None)
        return fh is not None and h >= fh[0] and now < fh[1]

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

    # ---------- open (permissionless) admission: identity handshake + connection admission ----------
    MAX_INBOUND = 64             # non-validator inbound connections
    MAX_PER_IP = 8               # non-validator connections from one IP address
    MAX_PENDING_HANDSHAKES = 32  # unauthenticated INBOUND connections held at once
    MAX_PENDING_OUT = 32         # V-067: our own dials, a separate budget
    HS_PER_IP = 4                # V-067 / X-2: unfinished inbound handshakes per host (IPv4 address, IPv6 /64)
    HS_PER_NET = 8               # X-2: ... and per subnet (IPv4 /24, IPv6 /48)
    HS_EVICT_MIN_AGE = 0.25      # X-2: s a pending handshake runs before a newcomer may take its slot
    BAN_SCORE = 100              # misbehaviour score at which an identity is disconnected and banned
    BAN_SECONDS = 3600.0
    MAX_PER_GROUP = 16           # non-validator inbound connections from one /16 (V-014)

    def _open_mode(self):
        return bool(self.tls) and self.tls.get("mode") == "open"

    @staticmethod
    def _write_frame(writer, obj):
        d = json.dumps(obj).encode(); writer.write(len(d).to_bytes(4, "big") + d)

    @staticmethod
    async def _read_frame(reader, limit):
        n = int.from_bytes(await reader.readexactly(4), "big")
        if n <= 0 or n > limit: raise ValueError("frame size")
        return json.loads(await reader.readexactly(n))

    @staticmethod
    async def _read_finished(reader, sess) -> bool:
        """V-105: read one sealed frame and check it is the peer's finished frame (proto.pqkex.Session)."""
        hdr = await reader.readexactly(4)
        n = int.from_bytes(hdr, "big")
        if n != len(PQ.FIN_PREFIX) + PQ.FIN_SIZE + PQ.TAG: return False
        return sess.check_finished(hdr, await reader.readexactly(n))

    # ---- X-2: the budget of unfinished inbound handshakes ----
    # Before the handshake ends nobody is known, so the budget is shared. Three rules keep idle or slow
    # connections from holding it: one deadline for the whole handshake (HANDSHAKE_TIMEOUT, not one per
    # read); limits per host and per subnet (HS_PER_IP, HS_PER_NET; loopback exempt for single-machine
    # test networks); and when the budget is full, a newcomer takes the slot of the least advanced
    # pending handshake (no greeting yet first, then no valid signature yet), from the subnet holding
    # the most slots, oldest first, provided it has run HS_EVICT_MIN_AGE. A handshake whose peer has
    # proven a key of the validator set is never displaced (validators' inbound links keep their room).
    # Keeping every slot busy then takes a steady stream of new connections from many subnets, instead
    # of a few idle ones (review finding X-2; any fixed budget can still be filled by enough addresses).
    def _hs_enter(self, ip, writer):
        keys = _hs_keys(ip)
        if not _loopback(ip) and (self._hs_ip.get(keys[0], 0) >= self.HS_PER_IP
                                  or self._hs_ip.get(keys[1], 0) >= self.HS_PER_NET):
            return None
        live = [e for e in self._hs_tab.values() if not e["dying"]]
        if len(live) >= self.MAX_PENDING_HANDSHAKES and not self._hs_evict(live):
            return None
        e = {"t0": time.monotonic(), "keys": keys, "w": writer, "stage": 0, "val": False, "dying": False}
        self._hs_tab[id(e)] = e; self._hs_pending += 1
        for k in keys: self._hs_ip[k] = self._hs_ip.get(k, 0) + 1
        return e

    def _hs_evict(self, live) -> bool:
        now = time.monotonic()
        cand = [e for e in live if not e["val"] and now - e["t0"] >= self.HS_EVICT_MIN_AGE]
        if not cand: return False
        per_net = {}
        for e in live: per_net[e["keys"][1]] = per_net.get(e["keys"][1], 0) + 1
        v = min(cand, key=lambda e: (e["stage"], -per_net[e["keys"][1]], e["t0"]))
        v["dying"] = True
        self.stats["hs_evicted"] = self.stats.get("hs_evicted", 0) + 1
        try:
            tr = getattr(v["w"], "transport", None)
            if tr is not None: tr.abort()
            else: v["w"].close()
        except Exception:
            pass
        return True

    def _hs_leave(self, e):
        if self._hs_tab.pop(id(e), None) is None: return
        self._hs_pending -= 1
        for k in e["keys"]:
            if self._hs_ip.get(k, 0) <= 1: self._hs_ip.pop(k, None)
            else: self._hs_ip[k] -= 1

    async def _handshake(self, reader, writer, inbound):
        """Mutual identity proof bound to this TLS channel (see proto.transport OPEN admission).
        Returns the peer's identity (address of its ML-DSA key) or None. X-2: the whole handshake has
        one deadline, HANDSHAKE_TIMEOUT."""
        from . import transport as T
        # V-067: inbound and outbound handshakes have separate budgets (one IP holding every shared slot
        # blocked a node's outgoing connections too); inbound ones are limited per host and subnet (X-2).
        ip = (writer.get_extra_info("peername") or ("?",))[0]
        slot = None
        if inbound:
            slot = self._hs_enter(ip, writer)
            if slot is None:
                self.stats["hs_overload"] = self.stats.get("hs_overload", 0) + 1; return None
        else:
            if self._hs_out >= self.MAX_PENDING_OUT:
                self.stats["hs_out_overload"] = self.stats.get("hs_out_overload", 0) + 1; return None
            self._hs_out += 1
        net = self.tls["network"]
        try:
            async with asyncio.timeout(T.HANDSHAKE_TIMEOUT):          # X-2: one deadline, not one per read
                return await self._handshake_steps(reader, writer, inbound, ip, slot, net, T)
        except Exception:
            self.stats["auth_fail"] = self.stats.get("auth_fail", 0) + 1
            return None
        finally:
            if inbound: self._hs_leave(slot)
            else: self._hs_out -= 1

    async def _handshake_steps(self, reader, writer, inbound, ip, slot, net, T):
        # V-027 / V-105 (AUTH_VERSION 3), message by message, all inside TLS 1.3:
        #   1. both sides: hello {v, net, cid, pk, n, kex[, sw, mf]}; the dialer's also carries "ek",
        #      a fresh ML-KEM-768 encapsulation key. Each hello is checked strictly (T.check_hello)
        #      and hashed whole (T.hello_hash); both hashes are in every signed transcript below;
        #   2. dialer -> listener: auth {sig over transcript "c" (no ciphertext yet)};
        #   3. listener checks it, encapsulates to ek, and replies auth {sig over transcript "s",
        #      which also covers the ciphertext, ct}, followed by its sealed finished frame;
        #   4. the dialer checks that and decapsulates. Both derive per-direction traffic keys and
        #      confirmation keys (proto.pqkex.Session) from the shared secret and the hash of the
        #      whole greeting. The dialer sends its finished frame; each side checks the other's.
        #      Only then is the peer returned (and admitted); every later frame is sealed.
        # U-6: each side sends its own greeting version and accepts the versions in its accepted set;
        # the link runs the lower of the two (T.link_version), which both transcripts bind.
        cid = T.chain_tag(getattr(self.node, "chain_id", None))
        nonce = os.urandom(16).hex()
        mine = self.auth_version; accepted = frozenset(self.accepted_versions)
        hello = {"t": "hello", "v": mine, "net": net, "cid": cid, "pk": self.pk.hex(), "n": nonce,
                 "kex": T.KEX}
        dk = None
        if not inbound:
            ek, dk = PQ.kem_keygen(); hello["ek"] = ek.hex()
        if clean_sw(self.software): hello["sw"] = self.software
        if self.mempool.min_fee_per_byte:                     # so a wallet can refuse to send too little
            hello["mf"] = self.mempool.min_fee_per_byte
        T.check_hello(hello, dialer=not inbound, accepted=accepted | {mine})   # never send what a peer must refuse
        self._write_frame(writer, hello)
        await writer.drain()
        ph = await self._read_frame(reader, T.HELLO_MAX)
        if isinstance(ph, dict) and ph.get("t") == "hello" and ph.get("v") not in accepted:
            self.stats["hs_wrong_version"] = self.stats.get("hs_wrong_version", 0) + 1   # e.g. not upgraded
        T.check_hello(ph, dialer=inbound, accepted=accepted)
        if ph["net"] != net: raise ValueError("other network")
        if ph["cid"] != cid:
            # V-105: the same network name on another chain (a relaunch, or another genesis)
            self.stats["hs_wrong_chain"] = self.stats.get("hs_wrong_chain", 0) + 1
            raise ValueError("other chain")
        ppk = bytes.fromhex(ph["pk"])
        lv = T.link_version(mine, ph["v"])
        if inbound:
            slot["stage"] = 1
            # X-3: a banned address is refused before any signature check, encapsulation or signature.
            # The greeting (free to read) names the key the peer claims; validators are never IP-banned
            # (_penalize), so only a claim of a validator key goes on to be checked.
            if self._banned_ip.get(ip, 0) > time.monotonic() and not self._val_ident(address(SUITE, ppk)):
                self.stats["hs_banned_ip"] = self.stats.get("hs_banned_ip", 0) + 1
                raise ValueError("banned address")
            ek = bytes.fromhex(ph["ek"])
            if not PQ.ek_valid(ek): raise ValueError("missing or malformed ML-KEM key")
            fp = self._my_fp; nc, ns = ph["n"], nonce; pkc, pks = ppk, self.pk
            hc, hs = T.hello_hash(ph), T.hello_hash(hello)
        else:
            fp = T.peer_fingerprint(writer.get_extra_info("ssl_object")); nc, ns = nonce, ph["n"]
            pkc, pks = self.pk, ppk
            hc, hs = T.hello_hash(hello), T.hello_hash(ph)
        if not fp: raise ValueError("no server certificate")
        kw = dict(chain_id=cid, pk_client=pkc, pk_server=pks, kem_ek=ek, hello_c=hc, hello_s=hs, version=lv)
        def tr(role, ct=b""):
            return T.auth_transcript(net, fp, nc, ns, role, kem_ct=ct, **kw)
        if inbound:
            # V-067: the dialer proves its key first (it sends its auth without waiting for ours), so
            # an unauthenticated connection can no longer make us sign (~7 ms) or encapsulate for free.
            pa = await self._read_frame(reader, T.HELLO_MAX)
            psig, _ = T.check_auth(pa, listener=False)
            if not self.reg.verify(SUITE, "p2p", ppk, tr("c"), psig): raise ValueError("bad auth signature")
            slot["stage"] = 2; slot["val"] = self._val_ident(address(SUITE, ppk))   # X-2: proven key
            ct, ss = PQ.kem_encaps(ek)
            sig = self.reg.sign(SUITE, "p2p", self.sk, tr("s", ct))
            th = T.session_transcript_hash(net, fp, nc, ns, kem_ct=ct, **kw)
            sess = PQ.Session(ss, th, dialer=False, **self.pq_limits)
            self._write_frame(writer, {"t": "auth", "sig": sig.hex(), "ct": ct.hex()})
            writer.write(sess.finished_frame()); await writer.drain()
        else:
            sig = self.reg.sign(SUITE, "p2p", self.sk, tr("c"))
            self._write_frame(writer, {"t": "auth", "sig": sig.hex()}); await writer.drain()
            pa = await self._read_frame(reader, T.HELLO_MAX)
            psig, ct = T.check_auth(pa, listener=True)
            if not self.reg.verify(SUITE, "p2p", ppk, tr("s", ct), psig): raise ValueError("bad auth signature")
            th = T.session_transcript_hash(net, fp, nc, ns, kem_ct=ct, **kw)
            sess = PQ.Session(PQ.kem_decaps(dk, ct), th, dialer=True, **self.pq_limits)
            writer.write(sess.finished_frame()); await writer.drain()
        # V-105: explicit key confirmation. The peer's first sealed frame must be its finished frame;
        # nothing else is read, and the peer is not admitted, before it verifies.
        if not await self._read_finished(reader, sess):
            self.stats["hs_bad_finished"] = self.stats.get("hs_bad_finished", 0) + 1
            raise ValueError("bad finished frame")
        writer._cairn_pq = sess.channel
        writer._cairn_sw = clean_sw(ph.get("sw"))           # informational; see SOFTWARE_VERSION
        writer._cairn_v = lv
        return address(SUITE, ppk)

    def _admit(self, ident, inbound, ip, expected=None):
        """Connection admission. Validators (by STAKE in the current set) always get a slot; anyone
        else competes for bounded, per-IP-limited inbound slots. Identities are free to create, so
        they never carry consensus weight — only stake does."""
        def deny(k):
            self.stats[k] = self.stats.get(k, 0) + 1; return False
        if ident == self.ident: return deny("admit_self")
        if expected is not None and ident != expected:
            if (ip, expected, ident) not in self._wrong_id_said and len(self._wrong_id_said) < 256:
                # X-1: tell the operator once (a seed re-initialised with a new key, or a wrong network
                # file); the dial loop backs off instead of re-dialing every second
                self._wrong_id_said.add((ip, expected, ident))
                import sys
                print(f"[{self.me[:8]}] PEER IDENTITY MISMATCH: {ip} proved identity {ident}, but {expected} "
                      f"was expected (network file seed id, or the peer's signed record). Not connected; "
                      f"retried with back-off", file=sys.stderr, flush=True)
            return deny("admit_wrong_identity")
        if self._banned.get(ident, 0) > time.monotonic(): return deny("admit_banned")
        peers = [q for (_w, q) in list(self.peers.values())]
        # at most one connection per identity PER DIRECTION (two validators that dial each other
        # keep both links, exactly as in pinned mode; avoids simultaneous-open races)
        if any(getattr(q, "ident", None) == ident and getattr(q, "inbound", None) == inbound
               for q in peers): return deny("admit_duplicate")
        if self._val_ident(ident): return True                   # reserved validator slot
        if inbound and self._banned_ip.get(ip, 0) > time.monotonic(): return deny("admit_banned_ip")
        if inbound:
            others = [q for q in peers if getattr(q, "inbound", False) and not getattr(q, "evicted", False)
                      and not self._val_ident(getattr(q, "ident", None))]
            if sum(1 for q in others if getattr(q, "ip", None) == ip) >= self.tls.get("max_per_ip", self.MAX_PER_IP):
                return deny("admit_ip_limit")
            groups = {}
            for q in others: groups.setdefault(PB.netgroup(getattr(q, "ip", "")), []).append(q)
            mine = len(groups.get(PB.netgroup(ip), ()))
            if mine >= self.tls.get("max_per_group", self.MAX_PER_GROUP): return deny("admit_group_limit")
            if len(others) >= self.tls.get("max_inbound", self.MAX_INBOUND):
                # V-014: full. Room is made only by taking the youngest connection of the most crowded
                # subnet, and only for a newcomer from a less crowded one. Many slots held from a few
                # subnets therefore cannot keep a newcomer from another subnet out.
                big = max(groups.values(), key=len)
                if mine + 1 >= len(big): return deny("admit_full")
                victim = max(big, key=lambda q: getattr(q, "t0", 0.0))
                victim.evicted = True; victim.kick = True
                w = getattr(victim, "w", None)
                if w is not None:
                    try: w.close()
                    except Exception: pass
                self.stats["admit_evict"] = self.stats.get("admit_evict", 0) + 1
        return True

    def _msg_budget(self, q) -> bool:
        """V-076: a non-validator connection gets MSG_RATE messages a second (burst MSG_BURST). Beyond
        that its messages are dropped unread, and a peer that keeps going is banned. Validators are
        not limited: dropping their votes would cost liveness."""
        if not self._open_mode() or getattr(q, "ident", None) in self.stakes: return True   # pinned peers: configured
        now = time.monotonic()
        tok, t = getattr(q, "bucket", (self.MSG_BURST, now))
        tok = min(self.MSG_BURST, tok + (now - t) * self.MSG_RATE)
        if tok < 1:
            q.bucket = (tok, now); q.over = getattr(q, "over", 0) + 1
            self.stats["rate_dropped"] = self.stats.get("rate_dropped", 0) + 1
            if q.over % 1000 == 0: self._penalize(q, 10, "rate")
            return False
        q.bucket = (tok - 1, now); return True

    def _penalize(self, q, pts, why):
        if q is None or not hasattr(q, "ident"): return
        q.score = getattr(q, "score", 0) + pts
        self.stats["penalty_" + why] = self.stats.get("penalty_" + why, 0) + 1
        if q.score >= self.BAN_SCORE and q.ident:
            self._banned[q.ident] = time.monotonic() + self.BAN_SECONDS
            # V-076: identities are free, so a ban on one alone was evaded by making a new one. The
            # address is banned too, for inbound non-validators (validators are admitted by stake).
            ip = getattr(q, "ip", None)
            if getattr(q, "inbound", False) and ip and not _loopback(ip) and not self._val_ident(q.ident):
                self._banned_ip[ip] = time.monotonic() + self.BAN_SECONDS
            self.stats["bans"] = self.stats.get("bans", 0) + 1
            q.kick = True

    async def _handle(self, reader, writer, inbound=True, expected=None, admitted=None):
        """One connection, from the handshake to its close. `admitted` (X-1): an asyncio.Event set once
        the peer is registered, so a dialer knows whether the attempt succeeded."""
        addr = "%s:%d" % writer.get_extra_info("peername")[:2]
        ident = None
        if self._open_mode():
            ident = await self._handshake(reader, writer, inbound)
            if ident is None or not self._admit(ident, inbound, addr.rsplit(":", 1)[0], expected):
                try: writer.close()
                except Exception: pass
                return
        q = asyncio.Queue(maxsize=2000)
        q.ident = ident; q.inbound = inbound; q.ip = addr.rsplit(":", 1)[0]; q.score = 0
        # per-connection sync state (V-038/V-039): claimed height, in-flight sync replies, rate limits
        q.status_h = 0; q.sync_inflight = 0; q.last_lag_serve = (None, 0.0)
        # V-046: a tiny bounded low-priority queue for sync-history replies, a writer wake-up event,
        # and the connection's address (targeted requests / busy back-off are per peer)
        q.sq = asyncio.Queue(maxsize=2); q.wake = asyncio.Event(); q.addr = addr; q.status_seen = False
        q.t0 = time.monotonic(); q.w = writer; q.sw = getattr(writer, "_cairn_sw", "")
        q.chan = getattr(writer, "_cairn_pq", None)              # V-027: set by the open-mode handshake
        if self._open_mode() and q.chan is None:                 # never run an open-mode link unsealed
            try: writer.close()
            except Exception: pass
            return
        tag = PQ.TAG if q.chan is not None else 0
        # X-4: inbound and outbound links have separate keys ("in/" + address for inbound), and an entry
        # is never replaced: an inbound connection from an outbound peer's address (same host or NAT,
        # source port = its listening port) can neither displace nor, on closing, remove that link.
        key = ("in/" + addr) if inbound else addr
        if key in self.peers:
            self.stats["peer_key_busy"] = self.stats.get("peer_key_busy", 0) + 1
            try: writer.close()
            except Exception: pass
            return
        self.peers[key] = (writer, q); self.stats["peers"] = max(self.stats["peers"], len(self.peers))
        if admitted is not None: admitted.set()
        self._set_keepalive(writer)
        wtask = asyncio.create_task(self._writer(writer, q))     # dedicated outbound writer
        if self.book is not None:
            if not inbound: self.book.good(addr, ident)          # V-014: it proved the identity we expected
            self._peer_hello(q)
        try:
            while self.running:
                # read with an idle timeout: a half-open connection (peer host gone, no FIN/RST)
                # otherwise blocks here forever while still counting as a live peer.
                hdr = await asyncio.wait_for(reader.readexactly(4), self.IDLE_TIMEOUT)
                n = int.from_bytes(hdr, "big")
                if n <= tag or n > FRAME_MAX + tag: break
                raw = await asyncio.wait_for(reader.readexactly(n), self.IDLE_TIMEOUT)
                self.stats["bytes_in"] = self.stats.get("bytes_in", 0) + n + 4
                if q.chan is not None:
                    try: raw = q.chan.open(hdr, raw)
                    except PQ.ChannelError as e:
                        # V-027: a frame that fails its tag (altered, replayed, reordered, wrong key) or
                        # goes past the key's limit ends the connection.
                        k = "pq_limit_close" if isinstance(e, PQ.LimitReached) else "pq_frame_refused"
                        self.stats[k] = self.stats.get(k, 0) + 1
                        break
                    n -= tag
                if not self._msg_budget(q):
                    if getattr(q, "kick", False): break
                    continue
                if raw[:1] == b"\x00" and not self._awaits_reply(q):
                    # V-066: a compressed frame is only ever a reply to our own request. Unsolicited,
                    # ~8 KB inflated to 8 MB and held the event loop ~0.4 s to parse: refused unread.
                    self._penalize(q, 25, "unsolicited_compressed")
                    if getattr(q, "kick", False): break
                    continue
                try: m, n_dec = decode_frame(raw)
                except Exception:
                    self._penalize(q, 5, "bad_frame")
                    if getattr(q, "kick", False): break
                    continue
                if isinstance(m, dict) and m.get("t") == "blocks":
                    m["_n"] = n_dec                               # its size as JSON (reply-size estimate)
                    self.stats["sync_bytes_raw"] = self.stats.get("sync_bytes_raw", 0) + n_dec
                    self.stats["sync_bytes_wire"] = self.stats.get("sync_bytes_wire", 0) + n
                await self._on_msg(raw, m, q)
                if getattr(q, "kick", False): break      # banned for misbehaviour
        except asyncio.TimeoutError:
            self.stats["idle_closes"] = self.stats.get("idle_closes", 0) + 1
        except Exception:
            pass
        finally:
            if self.peers.get(key, (None, None))[1] is q: self.peers.pop(key, None)    # X-4: only our own entry
            wtask.cancel()
            for rid, req in list(self._reqs.items()):
                if req["q"] is q:                        # outstanding request died with the connection
                    del self._reqs[rid]; self._requeue(req["frm"], req["to"])
            if self._fill is not None and self._fill["q"] is q:
                self._fill = None                        # V-051: likewise a hole-fill request
            try: writer.close()
            except Exception: pass

    def _awaits_reply(self, q) -> bool:
        """Do we have a sync request outstanding on this connection (the only time a compressed
        reply may arrive)?"""
        if self._fill is not None and self._fill.get("q") is q: return True
        return any(req.get("q") is q for req in self._reqs.values())

    async def _on_msg(self, raw, m, q=None):
        t = m.get("t")
        # sync-control messages are point-to-point and NOT deduped/gossiped (they carry per-peer
        # state and large payloads); handle them before the gossip dedup gate.
        if t in ("status", "get_blocks", "blocks", "busy"):
            await self._on_sync(m, q); return
        if t in ("addr", "getaddr"): self._on_addr(m, q); return  # V-014: point to point
        if t == "inv": await self._on_inv(m, q); return          # V-047: point to point, not gossiped
        if t == "want": await self._on_want(m, q); return
        mid = self._mid(raw)
        if q is not None: self._mark_has(q, mid)
        if mid in self.seen: return
        self.seen.add(mid)
        if t in ("vote", "prop"):
            # V-071: duplicates by CONTENT, not bytes. A re-spaced copy of a public vote or proposal has
            # different bytes, so it used to be accepted and relayed network-wide as a new message.
            # The key is recorded only once the signature checks out (below): recorded here, a broken
            # copy sent first would make every node drop the honest message as a "duplicate".
            ck = _content_key(t, m)
            if ck is not None and ck in self.seen:
                self.stats["dup_content"] = self.stats.get("dup_content", 0) + 1; return
        if mid in self._wanted: self._want_drop(mid)
        self.stats["recv"] += 1
        if t == "tx":
            try: tx = tx_from_dict(m.get("d"))            # V-064: strict types, or refused
            except ValueError:
                self.stats["tx_malformed"] = self.stats.get("tx_malformed", 0) + 1
                self._penalize(q, 10, "tx_malformed"); return
            if tx.kind != "transfer" and self.node.admission is None:
                self.stats["tx_kind_disabled"] = self.stats.get("tx_kind_disabled", 0) + 1
                return                                     # bond/unbond not enabled on this chain
            # V-060/V-061: cheap checks first (no signature work for what cannot be included soon)
            st = self.node.state
            nxt = self.node.height() + 1
            why = self.mempool.precheck(tx, st, nxt)
            if why is None and not verify_tx(self.reg, tx, self.chain):
                self.stats["tx_bad_sig"] = self.stats.get("tx_bad_sig", 0) + 1
                return                                     # never relay an unverifiable tx
            if why is None:
                why = self.mempool.admit(tx, st, height=nxt)
                if why in ("added", "replaced"):
                    if why == "replaced": self.stats["tx_replaced"] = self.stats.get("tx_replaced", 0) + 1
                    await self._relay(t, bytes(raw), q, mid); return
            k = "tx_refused_" + why
            self.stats[k] = self.stats.get(k, 0) + 1
            if why in ("nonce_too_far", "insufficient_balance", "pool_full", "zero_cost_unfunded"):
                self.seen.discard(mid)                     # may become acceptable later: let a resend in
            return                                         # refused: not stored, not relayed
        if t == "evid":
            # relayed only if it is valid on our own state and new, so it cannot be used for flooding
            if self._pool_evidence(m.get("e"), q): await self._relay(t, bytes(raw), q, mid)
            return
        if t == "prop":
            try:                                           # V-064: strict types, or refused
                if not wire_prop_ok(m): raise ValueError("proposal fields")
                blk = block_from_dict(m["blk"]); bid_ok = block_id(blk) == m["bid"]
            except (ValueError, TypeError):
                self.stats["prop_malformed"] = self.stats.get("prop_malformed", 0) + 1
                self._penalize(q, 25, "prop_malformed"); return
            if not self._known_validator(m["v"], blk.height): return
            # V-072: only the current and the next height, rounds within reach, the real proposer of the
            # current height's round, and a few next-height blocks. Proposals for any height used to be
            # stored (and kept: pruning keeps everything above a cutoff) and relayed.
            eh = self.engine.height if self.engine else self.node.height() + 1
            er = self.engine.round if self.engine else 0
            if not (eh <= blk.height <= eh + 1) or m["r"] > er + self.ROUND_AHEAD:
                self.stats["prop_out_of_window"] = self.stats.get("prop_out_of_window", 0) + 1; return
            if self.engine and blk.height == eh and m["v"] != self.engine.proposer(m["r"]):
                self.stats["prop_not_proposer"] = self.stats.get("prop_not_proposer", 0) + 1; return
            if blk.height == eh + 1 and m["bid"] not in self.blocks and \
                    sum(1 for b in self.blocks.values() if b.height == eh + 1) >= self.NEXT_HEIGHT_BLOCKS:
                self.stats["prop_next_full"] = self.stats.get("prop_next_full", 0) + 1; return
            # V-053: the id must be the hash of the body that came with it. Votes and certificates name
            # only the id; unchecked, any peer could attach another body to an honest id and the nodes
            # would finalize one id with different contents. V-054: and the proposer must have signed
            # it; unsigned, any peer could fill the proposer's slot before the proposer did.
            if blk.new_root or not bid_ok:
                self.stats["prop_bad_id"] = self.stats.get("prop_bad_id", 0) + 1
                self._penalize(q, 25, "prop_bad_id"); return
            try:
                qd = qc_digest(m["qc"], m.get("qc_sigs")) if "qc" in m else None
            except (TypeError, ValueError):
                qd = "unencodable"
            want, sv = self._signer(m["v"], blk.height)
            if not verify_sig(self.reg, want, m.get("pk"), proposal_bytes(
                    blk.height, m["r"], m["bid"], m.get("vr", -1), self.chain, qd, sv), m.get("sig")):
                self.stats["prop_bad_sig"] = self.stats.get("prop_bad_sig", 0) + 1
                if self._key_known(blk.height): self._penalize(q, 25, "prop_bad_sig")
                return
            if m.get("vr", -1) < 0 and blk.proposer != m["v"]:
                # V-083: a new block names whoever signed its proposal as its proposer (who receives
                # the block reward and fees). A re-proposal (vr >= 0) keeps the original proposer: its
                # block already gathered > 2/3 prevotes when it was new, so it passed this check then.
                self.stats["prop_wrong_proposer"] = self.stats.get("prop_wrong_proposer", 0) + 1
                self._penalize(q, 25, "prop_wrong_proposer"); return
            self.seen.add(_content_key("prop", m))                   # V-071: verified content only
            self.blocks[m["bid"]] = blk
            if self.engine and blk.height != self.engine.height:
                k = "drop_prop_future" if blk.height > self.engine.height else "drop_prop_past"
                self.stats[k] = self.stats.get(k, 0) + 1          # V-035 instrumentation
            if self.engine and blk.height == self.engine.height:
                vr = m.get("vr", -1); qc = None; sig_ok = None
                if vr >= 0 and "qc" in m:
                    qd = m["qc"]
                    qc = QC(qd["h"], qd["r"], qd["bh"], qd["vset"], tuple(qd["voters"]))
                    # independently verify the signed prevotes backing the QC (V-022)
                    verified = set()
                    for sv in m.get("qc_sigs", []):
                        if (sv.get("v") in self.stakes and sv.get("s") == PREVOTE
                                and sv.get("h") == qc.height and sv.get("r") == qc.round
                                and sv.get("b") == qc.block_hash and self._verify_vote(sv)):
                            verified.add(sv["v"])
                    sig_ok = lambda v, _vs=verified: v in _vs
                self.engine.on_proposal(Proposal(blk.height, m["r"], m["bid"], m["v"], vr, qc), sig_ok,
                                        self._proposal_valid(m["bid"], blk))
                await self._pump_engine()
            await self._relay(t, bytes(raw), q, mid); return
        if t == "vote":
            if not wire_vote_ok(m):                        # V-064: a string round broke every tally
                self.stats["vote_malformed"] = self.stats.get("vote_malformed", 0) + 1
                self._penalize(q, 25, "vote_malformed"); return
            if not self._known_validator(m["v"], m["h"]): return
            # V-072: no votes for far heights or far rounds (a validator could make every node store and
            # scan votes for a million rounds)
            if m["h"] > self.node.height() + 1 + self.FUTURE_VOTE_HEIGHTS or (
                    self.engine and m["h"] == self.engine.height and m["r"] > self.engine.round + self.ROUND_AHEAD):
                self.stats["vote_out_of_window"] = self.stats.get("vote_out_of_window", 0) + 1; return
            if not self._verify_vote(m):
                self.stats["bad_sig"] += 1
                if self._key_known(m["h"]): self._penalize(q, 25, "bad_sig")
                return                                     # authenticated votes only
            self.seen.add(_content_key("vote", m))         # V-071: verified content only
            ev = self._note_vote(m)                        # V-030: late (past-height) votes count too
            if ev is not None and self._pool_evidence(ev):
                await self._bcast({"t": "evid", "e": ev})
            if self.engine and m["h"] != self.engine.height:
                k = "drop_vote_future" if m["h"] > self.engine.height else "drop_vote_past"
                self.stats[k] = self.stats.get(k, 0) + 1          # V-035 instrumentation
                if m["h"] < self.engine.height:
                    self._serve_lagging(q, m["h"])                # V-038: sender is stuck behind us
            if self.engine and m["h"] == self.engine.height and m["v"] in self.stakes:
                if m["s"] == PREVOTE and m["b"]:
                    # V-042: key by (round, validator, BLOCK). Keyed by (round, validator), an
                    # equivocator's second vote overwrote the first, silently stripping a vote
                    # that had counted toward a quorum from the stored evidence.
                    self.signed_pv.setdefault((m["r"], m["v"], m["b"]), strict_vote(m))   # QC evidence (V-070: strict, first copy)
                elif m["s"] == PRECOMMIT and m["b"]:
                    self.signed_pc.setdefault((m["r"], m["v"], m["b"]), strict_vote(m))   # finality cert (V-070: strict, first copy)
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
            await self._relay(t, bytes(raw), q, mid); return

    # ---------- live QC-verified sync + catch-up (V-015/V-031; scalability V-046) ----------
    async def _on_sync(self, m, q):
        t = m["t"]
        if t == "status":
            # V-039: a peer's claimed height is held PER CONNECTION and forgotten when it disconnects
            # (previously one unauthenticated claim raised a global maximum forever).
            if q is not None:
                h, lo, role = m.get("h", 0), m.get("lo", 1) or 1, m.get("role")
                if type(h) is not int or type(lo) is not int or not (0 <= h < 1 << 63 and 1 <= lo < 1 << 63) \
                        or role not in (None, "v", "f"):
                    self._penalize(q, 5, "bad_status"); return          # V-064/V-078: typed and bounded
                q.status_h = h; q.status_seen = True
                q.role = role; q.srv = bool(m.get("srv", True)); q.lo = lo
            return
        if t == "get_blocks":
            await self._serve_request(q, m)
            return
        if t == "busy":
            f = self._fill
            if f is not None and m.get("rid") == f["rid"]:        # V-051 hole-fill request refused
                self._fill = None
                if f["addr"]: self._peer_busy[f["addr"]] = time.monotonic() + min(30.0, float(m.get("retry", 1.0)))
                return
            # V-046 backpressure: the peer is over its serving budget (or does not keep that history).
            req = self._reqs.pop(m.get("rid"), None)
            if req is not None:
                self.stats["sync_busy"] = self.stats.get("sync_busy", 0) + 1
                self._peer_busy[req["addr"]] = time.monotonic() + min(30.0, float(m.get("retry", 1.0)))
                self._requeue(req["frm"], req["to"])
                self._request_next()
            return
        if t == "blocks":
            # APPLY a range, independently QC-verifying every certificate before trusting a block.
            items = m.get("items", [])
            rid = m.get("rid")
            f = self._fill
            if f is not None and rid is not None and rid == f["rid"]:
                self._fill = None; self._fill_holes(items, f); return
            if not items or self.halted: return
            if rid is not None:
                # V-046 duplicate-response prevention: only a reply to one of OUR outstanding requests
                # is processed; a late/duplicate reply is dropped before any verification work.
                req = self._reqs.pop(rid, None)
                if req is None:
                    self.stats["sync_stale"] = self.stats.get("sync_stale", 0) + 1; return
                dt = time.monotonic() - req["t"]
                if dt < 0.5 and len(items) > 1:           # adaptive batching (multiplicative up/down)
                    self._sync_mb = min(self.MAX_SYNC_BYTES, self._sync_mb * 2)
                elif dt > 2.0:
                    self._sync_mb = max(self.SYNC_REPLY_MIN, self._sync_mb // 2)
                nb = int(m.get("_n") or 0)
                if nb > 0:
                    per = nb / len(items)
                    self._blk_est = per if self._blk_est <= 0 else 0.8 * self._blk_est + 0.2 * per
                # the reply must be a contiguous run from the requested height, inside the range
                try: hs = [int(it["height"]) for it in items]
                except Exception: hs = []
                if not hs or hs[0] != req["frm"] or hs[-1] > req["to"] or hs != list(range(hs[0], hs[0] + len(hs))):
                    self.stats["sync_rejects"] += 1
                    if req["addr"]: self._peer_busy[req["addr"]] = time.monotonic() + 30.0
                    self._requeue(req["frm"], req["to"]); self._request_next(); return
                req["q"].sync_ok = getattr(req["q"], "sync_ok", 0) + 1; req["q"].sync_fail = 0   # V-078
                if hs[-1] < req["to"]:
                    self._requeue(hs[-1] + 1, req["to"])  # byte cap or a gap on the server: rest elsewhere
                self._request_next()                     # keep the pipe full BEFORE verifying this one
                self._ahead[hs[0]] = (items, req, nb); self._ahead_bytes += nb
                await self._drain_ahead()
                if self._max_peer_h - self.node.height() >= self.SYNC_LAG:
                    self._request_next()
                return
            if items[0].get("height") != self.node.height() + 1:
                # an unsolicited push (V-038 lag serve, or a legacy peer's broadcast reply) that does
                # not start at our next height: nothing to do, and not a verification failure
                self.stats["sync_unsolicited"] = self.stats.get("sync_unsolicited", 0) + 1; return
            if await self._apply_items(items, None, q):
                await self._drain_ahead()
            if self._max_peer_h - self.node.height() >= self.SYNC_LAG:
                self._request_next()
            return

    async def _drain_ahead(self):
        """Apply held replies strictly in height order (each certificate verified as it is applied),
        dropping any that the chain has already passed. One drain at a time."""
        if self._draining: return
        self._draining = True
        try:
            while self._ahead and not self.halted:
                h = self.node.height(); nxt = None
                for frm in sorted(self._ahead):
                    items, _req, nb = self._ahead[frm]
                    if frm + len(items) - 1 <= h:        # already applied by another path
                        del self._ahead[frm]; self._ahead_bytes -= nb; continue
                    if frm <= h + 1: nxt = frm
                    break
                if nxt is None: return
                items, req, nb = self._ahead.pop(nxt); self._ahead_bytes -= nb
                if not await self._apply_items(items[h + 1 - nxt:], req):
                    return
        finally:
            self._draining = False

    async def _apply_items(self, items, req, q=None) -> bool:
        """Verify and apply a run of blocks that starts at our next height; persist what applied.
        False when not all of it applied (the rest is fetched again, from another peer).
        `q`: the sender of an unsolicited run (req is None)."""
        cap = self._ws_ceiling(); h0 = self.node.height()      # items start at h0 + 1 (callers check)
        pre = bt_recent(self.node.state) if self._ws_clock == "pending" else None   # T-1: anchor's MTP
        if cap is not None and h0 + len(items) > cap:
            # V-080: the weak-subjectivity guard stops sync at the edge of the window (see _ws_tick)
            items = items[:max(0, cap - h0)]
            self.stats["ws_held"] = self.stats.get("ws_held", 0) + 1
            if not items: return False
            short = True
        else:
            short = False
        t0 = time.perf_counter(); conflict = None; future = None
        ids = []; certs = []
        try:
            applied = self._apply_sync_items(items, ids, certs)
            self.stats["sync_apply_s"] = self.stats.get("sync_apply_s", 0.0) + time.perf_counter() - t0
        except CheckpointConflict as ex:
            # V-080: what applied before the conflicting block stays applied (and is persisted below)
            conflict = ex; applied = max(0, self.node.height() - h0)
        except BlockFromFuture as ex:
            # a certified block more than MAX_FUTURE ahead of our clock (proto.blocktime): not invalid,
            # not yet valid. What applied before it stays applied (and is persisted below); the rest is
            # fetched again once our clock gets there. The sender did nothing wrong: no penalty.
            future = ex; applied = max(0, self.node.height() - h0)
        except Exception as ex:
            from .diskguard import is_storage_error
            if is_storage_error(ex):
                self._storage_halt("ledger_write_failed", ex); return False
            # a certified block that does not execute (e.g. state-root mismatch): count it and
            # keep the connection; the previous behaviour dropped the peer without a trace.
            self.stats["sync_apply_fail"] = self.stats.get("sync_apply_fail", 0) + 1
            i = self.node.height() - h0                  # the item that failed
            if 0 <= i < len(items) and self._certified(items[i]):
                self._note_refused(self.node.height() + 1, ex, "sync")   # U-4 (junk from a peer: not this)
            if req is not None and req["addr"]: self._peer_busy[req["addr"]] = time.monotonic() + 30.0
            if req is not None: self._requeue(int(items[0]["height"]), int(items[-1]["height"]))
            return False
        if applied > 0:
            self.stats["synced_blocks"] += applied
            if self._ws_clock == "pending": self._ws_capture(items[:applied], h0, pre)   # V-106
            if self.certstore is not None:
                # V-040: persist what we synced, so a recovered node can serve that history too
                try:
                    # ids: (height, block_id) of each block as verified and applied, never the
                    # sender-supplied "height"/"bid" fields, which are not trusted
                    # V-070: store the canonical block and the verified quorum only, never the
                    # peer's bytes (padding filled disks; junk entries broke commit records)
                    blks = [block_from_dict(it["blk"]) for it in items[:applied]]
                    if len(ids) != applied:
                        ids = [(b.height, block_id(b)) for b in blks]
                    if len(certs) == applied:
                        # verified certificates more than THIN_AGE below the network's tip are stored
                        # as a minimal quorum at once (see _store_upkeep); recent ones keep every vote
                        top = max(self._max_peer_h, self.node.height()) - self.THIN_AGE
                        rows = [(h, bid, block_to_dict(b),
                                 (minimal_quorum(h, bid, c, self.node.validator_set_at(h)) or c) if h <= top else c)
                                for (h, bid), b, c in zip(ids, blks, certs)]
                        self.certstore.put_many(rows)            # one commit per reply
                        if ids[0][0] <= top:
                            self.certstore.thin_done(ids[0][0], min(ids[-1][0], top))
                        if self.cert_retain and self.node.height() > self.cert_retain:
                            # a pruned node catching up a long way keeps to its window as it goes
                            self._prune_certs(self.node.height(), limit=2 * applied + self.PRUNE_BATCH)
                    else:                                        # (a load-only client): no certificates
                        self._holes.update(h for h, _b in ids)
                except Exception as ex:
                    self._cert_write_failed(ex)
            self._start_height()                     # rebuild the engine at the new height
            await self._pump_engine()
        if conflict is not None:
            self._checkpoint_conflict(conflict, req["q"] if req is not None else q)
            if conflict.own: return False
        if future is not None:
            self._future_retry(future)
            if req is not None:
                self._requeue(int(items[applied]["height"]), int(items[-1]["height"]))
            return False
        if applied < len(items):
            self.stats["sync_rejects"] += 1          # an unverifiable certificate
            if req is not None:
                if req["addr"]: self._peer_busy[req["addr"]] = time.monotonic() + 30.0   # not that peer again soon
                self._requeue(int(items[applied]["height"]), int(items[-1]["height"]))
            return False
        return not short

    # ---------- V-080 checkpoints and the weak-subjectivity window ----------
    WS_SETTLE = 30.0             # s of peer tip reports collected before the window is judged

    def _checkpoint_conflict(self, ex, q):
        """A block contradicting a trusted checkpoint. From a syncing peer (q given, own=False): ban
        that peer, keep syncing from others. The checkpoint's own block not following from our state
        (own=True), or the live validator set finalizing a conflicting block (q None): stop the node;
        it must not continue on a chain its operator's checkpoint rules out."""
        self.stats["checkpoint_conflict"] = self.stats.get("checkpoint_conflict", 0) + 1
        import sys
        if q is not None and not ex.own:
            self._penalize(q, self.BAN_SCORE, "checkpoint_conflict")
            print(f"[{self.me[:8]}] CHECKPOINT: refused {ex}; peer {getattr(q, 'ident', '?')} banned",
                  file=sys.stderr, flush=True)
            return
        if self.halted: return
        self.halted = "checkpoint_conflict"
        try:
            if ex.own: self.node.mark_checkpoint_conflict(ex.height, ex.want)
        except Exception:
            pass
        print(f"[{self.me[:8]}] CHECKPOINT CONFLICT, STOPPING: {ex}", file=sys.stderr, flush=True)
        self._stop_evt.set()

    def _ws_tick(self, now):
        """Judge the weak-subjectivity window once per run (V-080). The anchor is this node's newest
        trusted point: its own height at start or its newest checkpoint. The tip is the highest height
        peers reported in the first WS_SETTLE seconds after the first report (later growth is the
        network moving on while we sync, not age of the anchor). Tip - anchor > ws_window: the keys that
        signed the history between them may have unbonded and could have signed another history at no
        cost; signatures alone cannot tell the two apart. "refuse" then stops sync where it is (during
        the settle period it may have gone up to anchor + window, so restarts inside the window are not
        delayed) until the operator restarts with a recent checkpoint, which confirms or refutes what
        was synced when the node reaches it; "warn" syncs on and flags it.
        V-106: peers can report a low tip (lying, or all of them an attacker's). The anchor is also
        judged by this node's own clock (_ws_clock_judge), and is "ok" only when both checks pass."""
        if self.ws_window is None or self.ws is not None: return
        self._ws_clock_judge(now)
        if self.ws is not None: return
        if not self._ws_tip_ok and self._max_peer_h > 0:
            if self._ws_t0 is None: self._ws_t0 = now
            self._ws_tip = max(self._ws_tip, self._max_peer_h)
            if now - self._ws_t0 < self.WS_SETTLE: return  # still collecting reports
            if self._ws_tip - self._ws_anchor > self.ws_window:
                self._ws_stale(now, "tip"); return
            self._ws_tip_ok = True
        if self._ws_tip_ok and self._ws_clock in (None, "ok"):
            self.ws = "ok"

    def _ws_capture(self, items=None, h0=None, pre=None):
        """V-106 / T-1: note the anchor's median time past (the median of the anchor block's time and
        the ten before it, as the state after the anchor records it) once this node has the block.
        From a run of synced blocks just applied (items, starting at h0 + 1; `pre`: the time window of
        the state at h0), from the node's own state when it stands at the anchor, or from the
        certificate store. No time mark after the anchor can be earlier than this value, so the stake
        that voted at the anchor cannot be released before it + unbond_time by the chain's own clock.
        If the ten blocks before the anchor are not at hand, the anchor block's own time is used
        (ws_window_seconds keeps a margin for that case)."""
        from . import blocktime as BT
        a = self._ws_anchor
        if self._ws_anchor_time is not None: return
        try:
            if items is not None and h0 is not None and h0 < a <= h0 + len(items):
                times = [int(block_from_dict(it["blk"]).time) for it in items[:a - h0]]
                if pre:
                    self._ws_anchor_time = BT.median((list(pre) + times)[-BT.MTP_WINDOW:])
                else:
                    self._ws_anchor_time = times[-1]
            elif self.node.height() == a:
                self._ws_anchor_time = self.node.median_time_past()
            elif self.node.height() > a and self.certstore is not None:
                row = self.certstore.get(a)
                if row is not None:
                    times = []
                    for h in range(max(1, a - BT.MTP_WINDOW + 1), a + 1):
                        r = row if h == a else self.certstore.get(h)
                        if r is None: break
                        times.append(int(block_from_dict(r["blk"]).time))
                    else:
                        if len(times) < BT.MTP_WINDOW:
                            g = BT.genesis_time(self.node.state)
                            if g is not None: times = [g] + times
                        self._ws_anchor_time = BT.median(times[-BT.MTP_WINDOW:]); return
                    self._ws_anchor_time = int(block_from_dict(row["blk"]).time)
        except Exception:
            pass

    def _ws_clock_judge(self, now=None):
        """V-106: the anchor judged by this node's own clock. Stale when the anchor's median time past
        is more than ws_window_s before the clock. T-1: ws_window_s is the unbonding period LESS a
        margin (proto.checkpoints.ws_window_seconds), so every uncertainty (block times ahead of the
        clocks, this node's own clock error) errs on the safe side: the anchor is called stale before
        any stake that voted at it can be released, never after. A time ahead of the clock is fresh.
        A checkpoint above our height has no known time until its block is applied; until then the
        judgement waits (and "refuse" syncs no further than the checkpoint, _ws_ceiling)."""
        if self._ws_clock != "pending" or self.ws == "stale": return
        if self._ws_anchor_time is None: self._ws_capture()
        t = self._ws_anchor_time
        if t is None: return
        if self.node.clock() - t > self.ws_window_s:
            self._ws_clock = "stale"
            self._ws_stale(time.monotonic() if now is None else now, "clock")
        else:
            self._ws_clock = "ok"

    def _ws_stale(self, now, why):
        self.ws = "stale"; self._ws_why = why; self.stats["ws_stale"] = 1
        self.stats["ws_stale_" + why] = 1
        self._ws_hold = self.node.height()
        self._ws_say(now, force=True)

    def _ws_say(self, now, force=False):
        if not force and now - self._ws_said < 60.0: return
        self._ws_said = now
        import sys
        from .blocktime import iso
        act = (f"sync is stopped at height {self._ws_hold}" if self.ws_mode == "refuse"
               else "syncing anyway (weak_subjectivity: warn)")
        if self._ws_why == "clock":
            age = self.node.clock() - self._ws_anchor_time
            what = (f"this node's newest trusted block {self._ws_anchor} has median time {iso(self._ws_anchor_time)}, "
                    f"{age / 86400:.1f} days before this computer's clock; the trusting period (the unbonding "
                    f"period less a safety margin) is {self.ws_window_s / 86400:.2f} days ({self.ws_window_s} s)")
        else:
            what = (f"the network tip {self._ws_tip} is more than {self.ws_window} blocks (inside the unbonding "
                    f"delay) past this node's newest trusted point {self._ws_anchor}")
        print(f"[{self.me[:8]}] WEAK SUBJECTIVITY: {what}. A history signed by keys that have since unbonded "
              f"cannot be told from the real one. {act}. Restart with a recent --checkpoint HEIGHT:BLOCKID "
              f"from a source you trust (see docs/NODE.md, Checkpoints)", file=sys.stderr, flush=True)

    def _ws_ceiling(self):
        """Highest height sync may apply now, or None (no limit). "refuse" mode only: anchor + window
        until the window is judged; where sync stood when it was judged stale. V-106: while the clock
        check waits for a checkpoint's block, no further than the checkpoint."""
        if self.ws_window is None or self.ws_mode != "refuse": return None
        if self.ws is None: self._ws_clock_judge()
        if self.ws == "stale": return self._ws_hold
        if self._ws_clock == "pending": return self._ws_anchor
        if self.ws == "ok": return None
        return self._ws_anchor + self.ws_window

    def ws_status(self) -> dict:
        """For status reports: checkpoints in force, the newest one passed, and the window's state."""
        from .checkpoints import passed
        cps = getattr(self.node, "checkpoints", {}) or {}
        p = passed(self.node.height(), cps)
        return {"checkpoints": len(cps), "checkpoint_passed": f"{p[0]}:{p[1]}" if p else None,
                "checkpoint_next": min((h for h in cps if h > self.node.height()), default=None),
                "weak_subjectivity": (None if self.ws_window is None else
                                      {"window": self.ws_window, "mode": self.ws_mode, "anchor": self._ws_anchor,
                                       "state": self.ws or "judging", "tip_seen": self._ws_tip,
                                       "held_at": self._ws_ceiling(),
                                       # V-106: the clock check
                                       "window_seconds": self.ws_window_s, "clock": self._ws_clock,
                                       "anchor_time": self._ws_anchor_time, "stale_by": self._ws_why})}

    # ---------- T-4: clock-skew signals ----------
    CLOCK_SAMPLES = 63           # proposals kept for the offset median
    CLOCK_SKEW_WARN = 60.0       # s: median offset beyond which the node warns (Bitcoin Core warns at 10 min
                                 # with 10-minute blocks; with 5-second blocks a minute is already large)
    CLOCK_SAY_EVERY = 600.0      # s between repeated warnings

    def _note_proposal_time(self, blk):
        """Remember how far another validator's proposal time is from our clock. A proposer stamps its
        own clock (or MTP + 1 when its clock is behind), so the median over recent proposals estimates
        how far this node's clock is from the other validators' (Bitcoin Core's peer time offset, from
        the blocks themselves: no message format changes)."""
        t = getattr(blk, "time", 0)
        if not t or self.node.admission is None or getattr(blk, "proposer", None) == self.me: return
        k = (blk.height, t, blk.proposer)
        if k == getattr(self, "_clk_last", None): return
        self._clk_last = k
        try: off = float(t) - float(self.node.clock())
        except Exception: return
        ring = self.__dict__.setdefault("_clk_off", [])
        ring.append(off)
        if len(ring) > self.CLOCK_SAMPLES: del ring[0]

    def clock_status(self) -> dict:
        """T-4: signals that this node's clock disagrees with the network's, for status reports.
        prop_future: proposals refused because their time was more than MAX_FUTURE ahead of our clock
        (our clock slow, or a proposer's fast); future_deferred: finalized blocks we had to wait for (our
        clock slow); proposal_offset_s: median of (proposal time - our clock) over recent proposals by
        others (positive: they are ahead of us); clock_minus_block_time_s: our clock minus the newest
        block's time (normally about one block interval; large and negative means our clock is slow)."""
        from .blocktime import MAX_FUTURE
        offs = sorted(self.__dict__.get("_clk_off", ()))
        med = round(offs[len(offs) // 2], 1) if offs else None
        bt_ = self.node.block_time() if self.node.admission is not None else None
        try: behind = round(float(self.node.clock()) - bt_, 1) if bt_ else None
        except Exception: behind = None
        warn = None
        if med is not None and len(offs) >= 5 and abs(med) > self.CLOCK_SKEW_WARN:
            warn = (f"other validators' proposals are dated {med:+.0f} s from this computer's clock (median of "
                    f"{len(offs)}); blocks more than {MAX_FUTURE} s ahead are refused. Check that this clock is "
                    f"synchronized (NTP)")
        elif self.stats.get("future_deferred", 0) and behind is not None and behind < -self.CLOCK_SKEW_WARN:
            warn = (f"the newest block is dated {-behind:.0f} s ahead of this computer's clock: this clock may "
                    f"be slow. Check that it is synchronized (NTP)")
        return {"prop_future": self.stats.get("prop_future", 0),
                "future_deferred": self.stats.get("future_deferred", 0),
                "proposal_offset_s": med, "proposal_samples": len(offs),
                "clock_minus_block_time_s": behind, "max_future_s": MAX_FUTURE, "warning": warn}

    def _clock_say(self, now):
        """Log the clock warning (at most every CLOCK_SAY_EVERY seconds)."""
        if now - getattr(self, "_clk_said", float("-inf")) < self.CLOCK_SAY_EVERY: return
        w = self.clock_status()["warning"]
        if w:
            self._clk_said = now
            import sys
            print(f"[{self.me[:8]}] CLOCK: {w}", file=sys.stderr, flush=True)

    def _apply_sync_items(self, items, ids=None, certs=None) -> int:
        """Verify every finality certificate and apply the contiguous verified prefix (overridable
        by load-only benchmark clients, proto.massjoin). `ids` receives each applied block's id,
        `certs` its canonical certificate."""
        from . import finality
        return finality.sync_from_dicts(self.node, items, self.reg, ids, certs)

    MAX_SYNC_BYTES = 2_000_000   # hard cap per sync reply (V-039 bound; V-046 lowered from 4 MB)
    LAG_GRACE = 1.5              # s after our commit before a past-height vote counts as "stuck" (V-045)
    # V-046 defaults (instance overrides via constructor where noted)
    SYNC_BUDGET_BPS = 8_000_000  # global history-serving budget, bytes/s, all peers together
    SYNC_PEER_SHARE = 0.25       # one peer may use at most this fraction of the budget (V-078: was 0.5)
    SYNC_MAX_PENDING = 4         # serve jobs queued for the sync worker before answering `busy`
    SYNC_REPLY_INIT = 512_000    # requester's initial reply size; adapts between MIN and MAX_SYNC_BYTES
    SYNC_REPLY_MIN = 128_000
    SYNC_REQ_TIMEOUT = 5.0       # s without a reply -> rotate to another peer
    SYNC_GOSSIP_SKIP = 32        # peers more than this many heights behind get no live consensus gossip
    LAG_SERVE_BYTES = 600_000    # cap for an unsolicited V-038 push (a stuck peer is ~1 block behind)

    # -- serving side
    def _refill(self, now):
        self._sync_tokens = min(float(self.sync_budget_bps),
                                self._sync_tokens + (now - self._sync_t) * self.sync_budget_bps)
        self._sync_t = now

    def _peer_tokens(self, q, now):
        rate = self.sync_budget_bps * self.SYNC_PEER_SHARE
        tok = getattr(q, "sync_tok", rate); last = getattr(q, "sync_tok_t", now)
        tok = min(rate, tok + (now - last) * rate)
        q.sync_tok = tok; q.sync_tok_t = now
        return tok

    def _send_busy(self, q, rid, retry, nohist=False):
        self.stats["sync_busy_sent"] = self.stats.get("sync_busy_sent", 0) + 1
        try: self._enqueue(q, {"t": "busy", "rid": rid, "retry": round(retry, 2), "nohist": nohist})
        except asyncio.QueueFull: pass

    def _pool(self):
        if self._sync_pool is None:
            from concurrent.futures import ThreadPoolExecutor
            self._sync_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="cairn-sync")
        return self._sync_pool

    def _worker_build(self, a, b, mb, rid, z=False):
        """Runs on the sync-worker thread with its OWN read-only SQLite connection (V-046 isolation:
        history reads, reply assembly and compression never run on the consensus event loop)."""
        db = getattr(self._tl, "db", None)
        if db is None:
            from .certstore import Interned
            db = sqlite3.connect(f"file:{self.certstore.path}?mode=ro", uri=True)
            self._tl.db = db; self._tl.lookup = Interned(db)
        frame, n = build_blocks_frame(db, a, b, mb, rid, self._tl.lookup)
        if z and frame is not None:
            c = ZFRAME + zlib.compress(frame.raw, ZLEVEL)
            if len(c) < len(frame.raw):
                frame = RawFrame("blocks", c)
        return frame, n

    def _close_worker_db(self):
        db = getattr(self._tl, "db", None)
        if db is not None:
            try: db.close()
            except Exception: pass
            self._tl.db = None

    async def _serve_request(self, q, m):
        if self.certstore is None or q is None: return
        a = int(m.get("frm", 0)); b = int(m.get("to", 0)); rid = m.get("rid")
        if a <= 0 or b < a: return
        b = min(b, a + self.SYNC_BATCH - 1)
        if getattr(q, "sync_inflight", 0) >= 1:
            # V-039 per-connection bound: one outstanding reply. Answer "busy" (tiny, consensus
            # queue) instead of dropping silently: a silent drop left a recovering validator waiting
            # out SYNC_REQ_TIMEOUT and backing this peer off (crash-recovery smoke, 0.7 blk/s catch-up).
            self.stats["sync_throttled"] = self.stats.get("sync_throttled", 0) + 1
            if rid is not None: self._send_busy(q, rid, 0.3)
            return
        if a < self._lowest_served():
            # history_depth (validator keeps recent only) or a pruned store: say so at once, so the
            # requester asks an archive node instead of waiting for a reply that will not come
            self.stats["sync_nohist"] = self.stats.get("sync_nohist", 0) + 1
            self._send_busy(q, rid, 30.0, nohist=True); return
        now = time.monotonic(); self._refill(now)
        ptok = self._peer_tokens(q, now)
        if self._sync_tokens <= 0 or ptok <= 0 or self._sync_pending >= self.SYNC_MAX_PENDING:
            deficit = max(-self._sync_tokens, -ptok, 0.0)
            self._send_busy(q, rid, max(0.2, deficit / self.sync_budget_bps)); return
        mb = min(int(m.get("mb") or self.MAX_SYNC_BYTES), self.MAX_SYNC_BYTES)
        self._sync_pending += 1
        q.sync_inflight = getattr(q, "sync_inflight", 0) + 1   # reserve before yielding
        t0 = time.perf_counter()
        try:
            frame, _n = await asyncio.get_running_loop().run_in_executor(
                self._pool(), self._worker_build, a, b, mb, rid, m.get("z") == 1)
        except Exception:
            frame = None
        finally:
            self._sync_pending -= 1
        self.stats["serve_s"] = self.stats.get("serve_s", 0.0) + time.perf_counter() - t0
        if frame is None:                               # nothing stored at `a` (pruned since the
            q.sync_inflight = max(0, q.sync_inflight - 1)    # last status) or a read error
            self.stats["sync_nohist"] = self.stats.get("sync_nohist", 0) + 1
            self._send_busy(q, rid, 30.0, nohist=True); return
        n = len(frame.raw); self._sync_tokens -= n; q.sync_tok = getattr(q, "sync_tok", 0.0) - n
        try:
            self._enqueue(q, frame, sync=True)
            self.stats["sync_reqs_served"] = self.stats.get("sync_reqs_served", 0) + 1
        except asyncio.QueueFull:
            q.sync_inflight = max(0, q.sync_inflight - 1)

    def _serve_range(self, q, a, b, stat, max_bytes=None):
        """Synchronous small serve on the event loop (used only for the V-038 lag push, which is a
        block or two). One outstanding reply per connection; counted against the global budget."""
        if getattr(q, "sync_inflight", 0) >= 1:
            self.stats["sync_throttled"] = self.stats.get("sync_throttled", 0) + 1; return
        t0 = time.perf_counter()
        frame, _n = build_blocks_frame(self.certstore.db, a, b, max_bytes or self.LAG_SERVE_BYTES,
                                       lookup=self.certstore._lookup)
        self.stats["serve_s"] = self.stats.get("serve_s", 0.0) + time.perf_counter() - t0
        if frame is None: return
        try:
            self._enqueue(q, frame, sync=True)
            q.sync_inflight = getattr(q, "sync_inflight", 0) + 1
            self._sync_tokens -= len(frame.raw)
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
        # V-074: old votes are public and plentiful, so each one used to be able to trigger a push of
        # up to SYNC_LAG blocks, outside the sync budget (once per height per second). Now: once per
        # LAG_SERVE_EVERY per connection whatever the height, and LAG_SERVES_PER_S for the whole node.
        if now - last_t < self.LAG_SERVE_EVERY:
            self.stats["lag_skip_rate"] = self.stats.get("lag_skip_rate", 0) + 1; return
        win_t, win_n = self._lag_window
        if now - win_t >= 1.0: win_t, win_n = now, 0
        if win_n >= self.LAG_SERVES_PER_S:
            self.stats["lag_skip_rate"] = self.stats.get("lag_skip_rate", 0) + 1; return
        # A peer SYNC_LAG or more behind is caught up by its own targeted sync loop; pushing
        # unsolicited ranges at it as well only races with (and throttles) that request.
        tip = self.node.height()
        if tip - (h - 1) >= self.SYNC_LAG:
            self.stats["lag_skip_syncing"] = self.stats.get("lag_skip_syncing", 0) + 1; return
        q.last_lag_serve = (h, now); self._lag_window = (win_t, win_n + 1)
        self._serve_range(q, h, min(h + self.SYNC_LAG - 1, tip), "lag_serves")

    # -- requesting side
    def _best_peer_h(self) -> int:
        return max((getattr(q, "status_h", 0) for (_w, q) in list(self.peers.values())), default=0)

    def _lowest_served(self) -> int:
        now = time.monotonic()
        if now - self._lo_cache[0] > 10.0:
            lo = 1
            if self.certstore is not None:
                try: lo = self.certstore.span()[0] or 1
                except Exception: lo = 1
            self._lo_cache = (now, lo)
        lo = self._lo_cache[1]
        if self.cert_retain:                         # pruned: checkpoint rows kept below the window
            lo = max(lo, self.node.height() - self.cert_retain + 1)    # are not a servable range
        if self.history_depth is not None:
            lo = max(lo, self.node.height() - self.history_depth + 1)
        return lo

    def _status_msg(self):
        return {"t": "status", "h": self.node.height(),
                "role": "v" if self.me in self.stakes else "f",
                "srv": self.certstore is not None, "lo": self._lowest_served()}

    SYNC_PARALLEL = 4            # outstanding catch-up requests, each to a different peer
    SYNC_AHEAD_BYTES = 16_000_000  # replies held for later heights while an earlier one is on its way

    def _requeue(self, a, b):
        if b >= a:
            self._todo.append([int(a), int(b)]); self._todo.sort()

    def _request_next(self):
        """V-046 targeted requests: ask peers that have the range (prefer non-validator full nodes,
        random among equals so joiners spread across servers), never all peers at once. Up to
        SYNC_PARALLEL requests are outstanding, each to a different peer and for a different range,
        lowest missing range first; later ranges wait while SYNC_AHEAD_BYTES of replies are held.
        Every block is still certificate-verified, in height order, when it is applied."""
        if self.halted: return
        h = self.node.height(); now = time.monotonic()
        cap = self._ws_ceiling()                         # V-080: sync held at the window's edge
        if cap is not None and h >= cap:
            self.stats["ws_held"] = self.stats.get("ws_held", 0) + 1; return
        if self._future_held(h + 1, now):                # the next block waits for our clock
            self.stats["future_held"] = self.stats.get("future_held", 0) + 1; return
        if self._next_frm <= h: self._next_frm = h + 1
        self._todo = [[max(a, h + 1), b] for a, b in self._todo if b > h]
        sent = 0
        while len(self._reqs) < self.SYNC_PARALLEL:
            a = self._todo[0][0] if self._todo else self._next_frm
            if a > h + 1 and (self._ahead_bytes >= self.SYNC_AHEAD_BYTES or (self._blk_est <= 0 and self._reqs)):
                break                                    # the next height always goes out; later ones may wait
            used = {r["addr"] for r in self._reqs.values()}
            cands = [q for (_w, q) in list(self.peers.values())
                     if getattr(q, "status_h", 0) >= a and getattr(q, "srv", True)
                     and getattr(q, "lo", 1) <= a and self._peer_busy.get(getattr(q, "addr", None), 0) <= now
                     and getattr(q, "addr", None) not in used]
            if not cands:
                if not sent and not self._reqs:
                    self.stats["sync_no_peer"] = self.stats.get("sync_no_peer", 0) + 1
                return
            # V-078: a peer's role and height are its own claims. Prefer peers that have already served a
            # valid range, and validators; never-tried peers get an occasional turn. (Every peer claiming
            # to be a full node used to be preferred, so liars took every request.)
            proven = [q for q in cands if getattr(q, "sync_ok", 0) > 0 or self._is_val(q)]
            pool = proven if proven and random.random() >= 0.2 else cands
            full = [q for q in pool if getattr(q, "role", None) == "f"]
            q = random.choice(full or pool)
            n = (self.SYNC_BATCH if self._blk_est <= 0
                 else max(1, min(self.SYNC_BATCH, int(self._sync_mb / self._blk_est))))
            if cap is not None:
                if a > cap: return
                n = min(n, cap - a + 1)
            if self._todo:
                a, b0 = self._todo[0]; b = min(b0, a + n - 1, q.status_h)
                if b >= b0: self._todo.pop(0)
                else: self._todo[0] = [b + 1, b0]
            else:
                b = min(q.status_h, a + n - 1); self._next_frm = b + 1
            self._req_seq += 1; rid = self._req_seq
            try:
                self._enqueue(q, {"t": "get_blocks", "frm": a, "to": b, "rid": rid, "mb": self._sync_mb, "z": 1})
            except asyncio.QueueFull:
                self._requeue(a, b); return
            self._reqs[rid] = {"rid": rid, "q": q, "addr": getattr(q, "addr", None), "t": now, "frm": a, "to": b}
            self.stats["sync_reqs_sent"] = self.stats.get("sync_reqs_sent", 0) + 1; sent += 1

    async def _sync_loop(self):
        """Announce our height every second; when >= SYNC_LAG behind the best peer, keep ONE targeted
        request outstanding (re-issued immediately on each reply, rotated on timeout or busy).
        Catch-up applies ONLY certificate-verified blocks (never trusts a serving peer), so recovery
        after extended downtime cannot fork or inflate supply."""
        last_status = 0.0
        while self.running:
            await asyncio.sleep(0.25)
            try:
                now = time.monotonic()
                if now - last_status >= 1.0:
                    last_status = now
                    await self._bcast(self._status_msg())
                self._max_peer_h = self._best_peer_h()
                if self.ws_window is not None:           # V-080
                    self._ws_tick(now)
                    if self.ws == "stale": self._ws_say(now)
                gap = self._max_peer_h - self.node.height()
                live = {id(q) for (_w, q) in list(self.peers.values())}
                for rid, req in list(self._reqs.items()):
                    if now - req["t"] > self.SYNC_REQ_TIMEOUT or id(req["q"]) not in live:
                        self.stats["sync_timeouts"] = self.stats.get("sync_timeouts", 0) + 1
                        rq = req["q"]; rq.sync_fail = getattr(rq, "sync_fail", 0) + 1
                        if req["addr"]:                  # V-078: repeated failures, longer pauses
                            self._peer_busy[req["addr"]] = now + min(600.0, 5.0 * 2 ** (rq.sync_fail - 1))
                        self._sync_mb = max(self.SYNC_REPLY_MIN, self._sync_mb // 2)
                        del self._reqs[rid]; self._requeue(req["frm"], req["to"])
                if gap >= self.SYNC_LAG:
                    self.syncing = True
                    self._request_next()
                else:
                    self.syncing = False
                    if not self._reqs:                   # caught up: forget leftover ranges and replies
                        self._todo = []; self._ahead = {}; self._ahead_bytes = 0; self._next_frm = 0
                if self._wanted: self._retry_wants(now)          # V-047
                f = self._fill
                if f is not None and now - f["t"] > self.SYNC_REQ_TIMEOUT:
                    if f["addr"]: self._peer_busy[f["addr"]] = now + 5.0
                    self._fill = None
                if self._holes and not self.syncing and self._fill is None and now - self._fill_t >= self.FILL_EVERY:
                    self._fill_t = now; self._request_fill(now)
            except Exception:
                pass

    # ---------- V-051 certificate holes ----------
    FILL_WINDOW = 1000           # heights back from the tip that are checked and refilled
    FILL_EVERY = 1.0             # s between hole-fill requests
    FILL_BATCH = 16              # heights per request

    def _fill_lo(self) -> int:
        """Lowest height whose certificate this node can verify itself. On admission chains the
        validator-set history is kept only back to the evidence horizon (admission.end_block)."""
        tip = self.node.height(); lo = tip - self.FILL_WINDOW + 1
        p = self.node.admission
        if p is not None:
            lo = max(lo, tip - max(p.evidence_max_age, p.commit_lag))
        if self.cert_retain:                         # a pruned node does not refill what it pruned
            lo = max(lo, tip - self.cert_retain + 1)
        return max(1, lo)

    def _scan_holes(self):
        """Startup: find committed heights in the window with no stored certificate (a crash, a lost
        write, or an incomplete certificate before the last restart)."""
        if self.certstore is None: return
        lo, hi = self._fill_lo(), self.node.height()
        if hi < lo: return
        have = {r[0] for r in self.certstore.db.execute(
            "SELECT height FROM certs WHERE height BETWEEN ? AND ?", (lo, hi))}
        found = set(range(lo, hi + 1)) - have
        self._holes |= found
        self.stats["cert_holes_found"] = self.stats.get("cert_holes_found", 0) + len(found)

    def _request_fill(self, now):
        if self.halted or self.certstore is None: return
        lo = self._fill_lo()
        old = {h for h in self._holes if h < lo}
        if old:                                          # can no longer be verified here: give up, visibly
            self._holes -= old
            self.stats["cert_holes_expired"] = self.stats.get("cert_holes_expired", 0) + len(old)
        if not self._holes: return
        a = min(self._holes); b = a
        while b + 1 in self._holes and b + 1 - a < self.FILL_BATCH: b += 1
        cands = [q for (_w, q) in list(self.peers.values())
                 if getattr(q, "status_h", 0) >= b and getattr(q, "srv", True)
                 and getattr(q, "lo", 1) <= a and self._peer_busy.get(getattr(q, "addr", None), 0) <= now]
        if not cands:
            self.stats["cert_fill_no_peer"] = self.stats.get("cert_fill_no_peer", 0) + 1; return
        q = random.choice(cands)
        self._req_seq += 1; rid = self._req_seq
        try:
            self._enqueue(q, {"t": "get_blocks", "frm": a, "to": b, "rid": rid, "mb": self.SYNC_REPLY_INIT})
        except asyncio.QueueFull:
            return
        self._fill = {"rid": rid, "q": q, "addr": getattr(q, "addr", None), "t": now}
        self.stats["cert_fill_reqs"] = self.stats.get("cert_fill_reqs", 0) + 1

    def _fill_holes(self, items, f):
        """Store certificates for our holes, each verified exactly as a syncing peer would verify it
        (>2/3 of the validator set at that height, bound to this chain). Nothing else is trusted."""
        from .finality import canonical_cert
        from .evidence import block_id
        lo = self._fill_lo(); bad = False
        for it in items:
            try:
                blk = block_from_dict(it["blk"]); h = blk.height; cert = it["cert"]
            except Exception:
                bad = True; continue
            if h not in self._holes or h < lo or h > self.node.height():
                continue
            bid = block_id(blk)
            if getattr(self.node, "checkpoints", {}).get(h, bid) != bid:
                bad = True; continue                     # V-080: never store a conflicting block
            canon = canonical_cert(h, bid, cert, self.node.validator_set_at(h), self.reg, self.node.chain_id,
                                   getattr(self.node, "consensus_keys_at", lambda _h: {})(h))
            if canon is None:
                bad = True; continue
            if h <= self.node.height() - self.THIN_AGE:
                canon = minimal_quorum(h, bid, canon, self.node.validator_set_at(h)) or canon
            try:
                self.certstore.put(h, bid, block_to_dict(blk), canon)   # V-070: canonical only
            except Exception as ex:
                self._cert_write_failed(ex); return
            self._holes.discard(h)
            self.stats["cert_holes_filled"] = self.stats.get("cert_holes_filled", 0) + 1
        if bad:
            self.stats["cert_fill_bad"] = self.stats.get("cert_fill_bad", 0) + 1
            if f["addr"]: self._peer_busy[f["addr"]] = time.monotonic() + 30.0

    # ---------- certificate-store retention (pruned node) ----------
    PRUNE_EVERY = 10             # blocks between upkeep steps
    PRUNE_BATCH = 100            # rows removed or thinned per step at most: a backlog (an archive store
                                 # switched to pruned) goes in small steps, not one long pause in consensus
    THIN_AGE = 64                # own certificates keep every vote this many heights, then a minimal quorum

    def _store_upkeep(self, tip):
        """Every PRUNE_EVERY blocks: thin the node's own certificates once they are THIN_AGE old
        (CertStore.thin: votes past > 2/3 of the stake are dropped; the certificate stays valid), and
        on a pruned node drop what is below the window."""
        try:
            if tip > self.THIN_AGE:
                self.stats["cert_thinned"] = self.stats.get("cert_thinned", 0) + self.certstore.thin(
                    tip - self.THIN_AGE, self.node.validator_set_at, self.PRUNE_BATCH)
        except Exception as ex:
            self._cert_write_failed(ex); return
        if self.cert_retain and tip > self.cert_retain:
            self._prune_certs(tip)

    def _prune_certs(self, tip, limit=None):
        """Keep the newest `cert_retain` heights, plus the node's trusted checkpoints (the start-up
        check compares them with the stored chain). Everything else below the window goes."""
        try:
            n = self.certstore.prune_below(tip - self.cert_retain + 1,
                                           keep=getattr(self.node, "checkpoints", None) or (),
                                           limit=limit or self.PRUNE_BATCH)
            self.stats["cert_pruned"] = self.stats.get("cert_pruned", 0) + n
        except Exception as ex:
            self._cert_write_failed(ex)

    # ---------- V-044 storage protection ----------
    def _cert_write_failed(self, ex):
        self.stats["cert_write_fail"] = self.stats.get("cert_write_fail", 0) + 1
        from .diskguard import is_storage_error
        if is_storage_error(ex):
            self._storage_halt("certstore_write_failed", ex)

    def _storage_halt(self, reason, ex=None):
        """Stop participating and shut down gracefully. Idempotent. Never signs again."""
        if self.halted: return
        self.halted = reason
        self.stats["storage_halt"] = reason
        from .diskguard import write_halt_marker
        detail = {"height": self.node.height(), "error": repr(ex) if ex else None,
                  "disk": self.disk}
        self.stats["halt_marker_written"] = write_halt_marker(self.node.path, reason, detail)
        import sys
        print(f"[{self.me[:8]}] STORAGE HALT: {reason} at h={detail['height']} {detail['error'] or ''}",
              file=sys.stderr, flush=True)
        self._stop_evt.set()

    async def _disk_loop(self):
        g = self.disk_guard
        while self.running and not self.halted:
            try:
                s = g.sample(); self.disk = s
                self.stats["disk_level"] = s["level"]
                if s["level"] == g.WARN:
                    self.stats["disk_warn"] = self.stats.get("disk_warn", 0) + 1
                elif s["level"] == g.CRITICAL:
                    # stop BEFORE the disk is actually exhausted, while the halt marker still fits
                    self._storage_halt("disk_critical"); return
            except Exception:
                pass
            await asyncio.sleep(g.interval)

    async def _timeout_loop(self):
        # V-064: one exception here used to end round timeouts for good (the task was never restarted),
        # so a single bad input could leave a validator unable to leave a stuck round.
        while self.running:
            await asyncio.sleep(0.2)
            try: await self._timeout_tick()
            except asyncio.CancelledError: raise
            except Exception as ex:
                self.stats["timeout_loop_errors"] = self.stats.get("timeout_loop_errors", 0) + 1
                if self.stats["timeout_loop_errors"] <= 5:
                    print(f"[{self.me[:8]}] round timer error (kept running): {type(ex).__name__}: {ex}", flush=True)
                self.round_deadline = time.monotonic() + self.round_timeout

    async def _timeout_tick(self):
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

    DIAL_REFUSED_MIN = 2.0       # s: X-1, first wait after a dial refused after TLS (or a link that closed at once)
    DIAL_REFUSED_MAX = 60.0      # s: ... doubling up to this
    USEFUL_SESSION_S = 10.0      # s: an admitted link that lasted this long resets the back-off

    async def _dial_loop(self, h, p):
        """X-1: one dialer per bootstrap peer. It waits for the outcome of each attempt (never a second
        handshake to the same peer while one is pending). Connection failures back off from 0.5 s to
        DIAL_BACKOFF_MAX; an attempt refused after TLS (wrong identity, full, banned, failed greeting)
        or a link that closes within USEFUL_SESSION_S backs off from DIAL_REFUSED_MIN to
        DIAL_REFUSED_MAX. Only a link that stayed up USEFUL_SESSION_S resets the back-off."""
        import random
        a = "%s:%d" % (h, p)
        backoff = 0.5; refused = 0.0
        while self.running:
            if a in self.peers or a in self._dialing:
                await asyncio.sleep(1.0); continue
            outcome = "fail"
            self._dialing.add(a)
            try:
                expected = None
                if self._open_mode():
                    expected = self.tls.get("expect", {}).get((h, p))   # optional identity pin
                    coro, limit = self._open_conn(h, p), None
                elif self.tls:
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
                r, w = await (coro if limit is None else asyncio.wait_for(coro, limit))
                ev = asyncio.Event(); t0 = time.monotonic()
                await self._handle(r, w, inbound=False, expected=expected, admitted=ev)   # the whole session
                outcome = ("useful" if time.monotonic() - t0 >= self.USEFUL_SESSION_S else "short") \
                    if ev.is_set() else "refused"
            except Exception as e:
                self.stats["dial_fail"] = self.stats.get("dial_fail", 0) + 1
                if os.environ.get("CAIRN_DEBUG"):
                    import sys; print(f"[conn-err {h}:{p}] {type(e).__name__}: {e}", file=sys.stderr)
            finally:
                self._dialing.discard(a)
            if not self.running: break
            if outcome == "useful":                  # X-1: only a useful session resets the back-off
                refused = 0.0; backoff = 0.5
                await asyncio.sleep(1.0)
            elif outcome == "fail":
                await asyncio.sleep(backoff * (0.5 + random.random()))   # jittered: no reconnect storms
                backoff = min(backoff * 2, self.DIAL_BACKOFF_MAX)
            else:
                self.stats["dial_refused"] = self.stats.get("dial_refused", 0) + 1
                refused = min(self.DIAL_REFUSED_MAX, max(self.DIAL_REFUSED_MIN, refused * 2))
                await asyncio.sleep(refused * (1.0 + 0.5 * random.random()))

    async def _open_conn(self, h, p):
        from . import transport as T
        cctx = T.open_client_context(self.tls["network"])
        return await asyncio.wait_for(
            asyncio.open_connection(h, p, ssl=cctx, server_hostname="cairn",
                                    ssl_handshake_timeout=T.HANDSHAKE_TIMEOUT, **self._src_kw()),
            self.CONNECT_TIMEOUT + T.HANDSHAKE_TIMEOUT)

    # ---------- V-014 discovery and eclipse resistance ----------
    OUTBOUND = 8                 # discovered outbound connections (beyond the bootstrap list), one per /16
    ADDR_MAX = 16                # records per addr message
    ADDR_RATE = 0.1              # unsolicited records accepted per second per connection ...
    ADDR_BURST = 4.0             # ... with this burst
    ADDR_FRESH = 600             # s: a record this recent, newly learned, is passed on ...
    ADDR_RELAY = 2               # ... to this many peers (how a node's announcement spreads)
    ANCHORS = 2                  # outbound peers saved at shutdown and dialed first on restart
    REC_EVERY = 3600.0           # s between re-signing (and re-announcing) our own record
    GETADDR_RETRY = 60.0         # s between repeat address requests while short of peers
    GETADDR_EVERY = 60.0         # s: an inbound connection's getaddr is answered at most this often
    ADDR_CACHE_S = 300.0         # s the getaddr answer stays the same for every asker
    BOOK_SAVE_EVERY = 600.0
    STALE_TIP_MIN = 30.0         # s without a new block before the stale-tip alarm ...
    STALE_TIP_ROUNDS = 10        # ... or this many round timeouts / block intervals, if longer

    def _group(self, addr):
        """Diversity group of a "host:port" address (PB.netgroup; per address on test networks)."""
        host, _, port = str(addr).rpartition(":")
        try: port = int(port)
        except ValueError: host, port = str(addr), None
        return PB.netgroup(host, port, bool(self.tls and self.tls.get("local_groups")))

    def _discovery_on(self):
        return self._open_mode() and self.tls.get("discovery", True)

    def _bump(self, k, n=1):
        self.stats[k] = self.stats.get(k, 0) + n

    def _sign_record(self):
        host, port = self.tls.get("advertise", (self.host, self.port))
        if not PB.addr_ok(host, port, self.tls.get("allow_local_addrs", False)):
            self._my_rec = None; return                    # nothing routable to announce: listen only
        self._my_rec = PB.make_record(self.reg, SUITE, self.sk, self.pk, self.tls["network"], host, port,
                                      cid=self._chain_tag())
        self._my_rec_t = time.time()

    def _chain_tag(self) -> str:
        from .transport import chain_tag
        return chain_tag(getattr(self.node, "chain_id", None))

    def peer_versions(self) -> dict:
        """{announced software version: number of connected peers}; "" = announced none (pre-RC3.1)."""
        out = {}
        for (_w, q) in list(self.peers.values()):
            k = getattr(q, "sw", ""); out[k] = out.get(k, 0) + 1
        return out

    def _peer_hello(self, q):
        """On every new connection: announce ourselves; on outbound ones also ask for addresses
        (only the side that chose the connection asks, so an inbound attacker gets no getaddr)."""
        if self._my_rec is not None: self._send(q, {"t": "addr", "recs": [self._my_rec]}, "addr_sent")
        if not q.inbound:
            q.getaddr_sent = True; self._send(q, {"t": "getaddr"}, "getaddr_sent")

    def _on_addr(self, m, q):
        if self.book is None or q is None: return
        now = time.time()
        if m.get("t") == "getaddr":
            # answered only to a peer that dialed us, at most once per GETADDR_EVERY per connection, and
            # from a sample that is the same for everyone for ADDR_CACHE_S (Bitcoin Core caches its
            # getaddr answer the same way): asking again, or from many connections, reveals no more of
            # the table than one answer does.
            mono = time.monotonic()
            if getattr(q, "inbound", False) and mono - getattr(q, "getaddr_t", float("-inf")) >= self.GETADDR_EVERY:
                q.getaddr_t = mono
                if self._addr_cache is None or mono - self._addr_cache[0] >= self.ADDR_CACHE_S:
                    self._addr_cache = (mono, self.book.sample(self.ADDR_MAX - 1, now))
                recs = list(self._addr_cache[1])
                if self._my_rec is not None: recs.append(self._my_rec)
                self._send(q, {"t": "addr", "recs": recs, "re": 1}, "addr_sent")
            return
        recs = m.get("recs")
        if not isinstance(recs, list) or len(recs) > self.ADDR_MAX:
            self._penalize(q, 10, "addr_oversize"); return
        solicited = bool(m.get("re")) and getattr(q, "getaddr_sent", False) and not getattr(q, "getaddr_done", False)
        if solicited:
            q.getaddr_done = True
        else:
            mono = time.monotonic()
            tok = min(self.ADDR_BURST, getattr(q, "addr_tok", self.ADDR_BURST)
                      + (mono - getattr(q, "addr_t", mono)) * self.ADDR_RATE)
            q.addr_t = mono
        fresh = []
        for rec in recs:
            if not solicited:
                if tok < 1: self._bump("addr_rate_drop"); continue
                tok -= 1
            r = self.book.add(rec, getattr(q, "ip", ""), now)
            self._bump("addr_" + r)
            if r == "bad_sig": self._penalize(q, 20, "addr_bad_sig")
            elif r == "added" and not solicited and now - rec["ts"] <= self.ADDR_FRESH: fresh.append(rec)
        if not solicited: q.addr_tok = tok
        if fresh and len(recs) <= 2:
            others = [qq for (_w, qq) in list(self.peers.values()) if qq is not q]
            for qq in self.book.rng.sample(others, min(self.ADDR_RELAY, len(others))):
                self._send(qq, {"t": "addr", "recs": fresh}, "addr_relayed")

    def _fill_outbound(self):
        """Keep OUTBOUND discovered outbound connections (one more while the tip is stale), never two in
        one /16 group, never to an address or identity we are already connected to."""
        target = self.tls.get("outbound", self.OUTBOUND) + (1 if self.stale else 0)
        if len(self._outd) >= target: return
        outs = [q for (_w, q) in list(self.peers.values()) if not q.inbound]
        groups = {self._group(getattr(q, "addr", q.ip)) for q in outs} | {self._group(a) for a in self._outd}
        addrs = ({k for k in self.peers if not str(k).startswith("in/")} | set(self._outd) | self._dialing
                 | {"%s:%d" % (h, p) for (h, p) in self.bootstrap})
        mono = time.monotonic()
        idents = ({q.ident for (_w, q) in list(self.peers.values())} | set(self._outd.values())
                  | {i for i, t in self._banned.items() if t > mono})
        e = self.book.select(exclude_groups=groups, exclude_addrs=addrs, exclude_idents=idents)
        if e is None:
            # short of peers and nothing left to dial: ask an outbound peer for addresses again (its
            # table may have been empty when we first asked, e.g. at network start)
            if outs and mono - self._getaddr_t >= self.GETADDR_RETRY:
                self._getaddr_t = mono
                q = self.book.rng.choice(outs)
                q.getaddr_sent = True; q.getaddr_done = False
                self._send(q, {"t": "getaddr"}, "getaddr_sent")
            return
        self.book.attempt(e["addr"])
        self._dial_disc(e["addr"], e["ident"])

    def _dial_disc(self, addr, ident):
        self._outd[addr] = ident; self._bump("disc_dials")
        t = asyncio.create_task(self._dial_once(addr, ident))
        self._dials.add(t); t.add_done_callback(self._dials.discard)

    async def _dial_once(self, addr, ident):
        h, p = addr.rsplit(":", 1)
        if addr in self._dialing:                        # X-1: a handshake to it is already in progress
            self._outd.pop(addr, None); return
        self._dialing.add(addr)
        try:
            r, w = await self._open_conn(h, int(p))
            await self._handle(r, w, inbound=False, expected=ident)
        except Exception:
            self._bump("disc_dial_fail")
        finally:
            self._dialing.discard(addr)
            self._outd.pop(addr, None)

    def _stale_after(self):
        if self.stale_tip_s: return float(self.stale_tip_s)
        return max(self.STALE_TIP_MIN, self.STALE_TIP_ROUNDS * max(self.block_interval, self.round_timeout))

    def _check_stale(self, now):
        """Alarm when the chain has not advanced for _stale_after() s: a node that is cut off (eclipsed,
        partitioned, or its peers all stuck) says so instead of silently showing an old tip."""
        h = self.node.height()
        if h > self._adv_h:
            self._adv_h = h; self._adv_t = now
            if self.stale:
                self.stale = False; self._bump("stale_tip_cleared")
            return
        if not self.stale and self.halted is None and now - self._adv_t > self._stale_after():
            self.stale = True; self._bump("stale_tip_alarms")
            import sys
            n_out = sum(1 for (_w, q) in list(self.peers.values()) if not q.inbound)
            print(f"[cairn] STALE TIP: height {h} unchanged for {now - self._adv_t:.0f} s; "
                  f"{n_out} outbound / {len(self.peers) - n_out} inbound peers; "
                  f"best height announced {self._best_peer_h()}", file=sys.stderr)

    async def _peer_loop(self):
        last_save = time.monotonic(); self._adv_t = last_save
        while self.running:
            await asyncio.sleep(1.0)
            now = time.monotonic()
            self._check_stale(now)
            self._clock_say(now)                         # T-4
            if self.book is None: continue
            if self._my_rec is None or time.time() - self._my_rec_t > self.REC_EVERY:
                old = self._my_rec; self._sign_record()
                if old is not None and self._my_rec is not None:
                    for (_w, q) in list(self.peers.values()):
                        self._send(q, {"t": "addr", "recs": [self._my_rec]}, "addr_sent")
            self._fill_outbound()
            if self.book.dirty and now - last_save > self.BOOK_SAVE_EVERY:
                self._save_book(); last_save = now

    def _save_book(self):
        try: self.book.save(self.node.path + ".peers")
        except OSError: self._bump("book_save_fail")

    def _start_discovery(self):
        self.book = PB.AddrBook.load(self.node.path + ".peers", self.reg, SUITE, self.tls["network"], self.ident,
                                     self.tls.get("allow_local_addrs", False),
                                     split_local=bool(self.tls.get("local_groups", False)),
                                     cid=self._chain_tag())          # X-8: records bind the chain id
        self._sign_record()
        boot = {"%s:%d" % (h, p) for (h, p) in self.bootstrap}
        for a in PB.take_anchors(self.node.path + ".anchors")[:self.ANCHORS]:
            try: addr, ident = "%s:%d" % (a["host"], int(a["port"])), a["ident"]
            except Exception: continue
            if addr not in boot and addr not in self._outd and isinstance(ident, str) and ident != self.ident:
                self._dial_disc(addr, ident); self._bump("anchor_dials")

    def _stop_discovery(self):
        """Save the longest-lived discovered outbound peers as anchors, and the address table."""
        outs = sorted((q for (_w, q) in list(self.peers.values())
                       if not q.inbound and q.addr in self._outd and q.ident), key=lambda q: q.t0)
        anchors = [{"host": q.addr.rsplit(":", 1)[0], "port": int(q.addr.rsplit(":", 1)[1]), "ident": q.ident}
                   for q in outs[:self.ANCHORS]]
        try:
            if anchors: PB.save_anchors(self.node.path + ".anchors", anchors)
        except OSError:
            self._bump("anchor_save_fail")
        self._save_book()

    async def serve(self, duration):
        if self._open_mode():
            from . import transport as T
            self._my_fp = T.cert_fingerprint(self.tls["cert"])
            sctx = T.open_server_context(self.tls["cert"], self.tls["key"], self.tls["network"])
            server = await asyncio.start_server(self._handle, self.host, self.port,
                                                ssl=sctx, ssl_handshake_timeout=T.HANDSHAKE_TIMEOUT)
        elif self.tls:
            from . import transport as T
            sctx = T.server_context(self.tls["cert"], self.tls["key"],
                                    self.tls["all_peer_certs"], self.tls["network"])
            server = await asyncio.start_server(self._handle, self.host, self.port,
                                                ssl=sctx, ssl_handshake_timeout=T.HANDSHAKE_TIMEOUT)
        else:
            server = await asyncio.start_server(self._handle, self.host, self.port)
        self._scan_holes()                                  # V-051: refill what a crash left out
        from .durable import VoteLogWriter
        self._votelog = VoteLogWriter(self.guard.path)      # V-050: vote-log fsync off the event loop
        self.lockj.writer = VoteLogWriter(self.lockj.path)  # U-2: the lock journal, likewise
        if self._discovery_on(): self._start_discovery()    # V-014: address table, own record, anchors
        await asyncio.sleep(self.warmup)                    # let peers connect (longer for TLS)
        self._start_height(); await self._pump_engine()
        tasks = [asyncio.create_task(self._reconnect()), asyncio.create_task(self._timeout_loop()),
                 asyncio.create_task(self._sync_loop()), asyncio.create_task(self._peer_loop())]
        if self.disk_guard is not None:
            tasks.append(asyncio.create_task(self._disk_loop()))
        if os.environ.get("CAIRN_DIAG"):
            tasks.append(asyncio.create_task(self._diag_loop()))
        try:
            await asyncio.wait_for(self._stop_evt.wait(), duration)   # ends early on a storage halt
        except asyncio.TimeoutError:
            pass
        self.running = False
        for t in tasks: t.cancel()
        self._shut = True
        if self.book is not None: self._stop_discovery()   # V-014: anchors + address table
        for t in list(self._dials): t.cancel()
        if self._votelog is not None:
            self._votelog.close()
            self.stats["votelog_batches"] = self._votelog.batches; self.stats["votelog_records"] = self._votelog.records
            self._votelog = None
        if self.lockj.writer is not None:
            self.lockj.writer.close(); self.lockj.writer = None
        for (w, q) in list(self.peers.values()):
            try: w.close()
            except Exception: pass
        server.close()
        if self._sync_pool is not None:
            self._sync_pool.submit(self._close_worker_db)     # runs on the worker thread itself
            self._sync_pool.shutdown(wait=True)
            self._sync_pool = None
