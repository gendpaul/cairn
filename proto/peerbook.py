"""
proto.peerbook — peer discovery with eclipse resistance (V-014).

A node that only ever dials its configured bootstrap list can be eclipsed by whoever controls that
list or the paths to it; a node that dials whatever addresses peers tell it can be eclipsed by
whoever talks to it most. This module is the middle ground used by Bitcoin Core since 2015
(Heilman et al., "Eclipse Attacks on Bitcoin's Peer-to-Peer Network"), adapted to signed identities:

1. **Signed peer records.** A node advertises (identity key, host, port, time), signed with its own
   ML-DSA key under its own domain tag, together with the network name and (X-8, RC8: record
   version 2) the chain id. A record cannot be forged for another identity, a stale one cannot be
   replayed beyond RECORD_TTL, a record from another chain with the same network name (an earlier
   launch) is refused, and dialing an address pins the identity the record names, so a
   man-in-the-middle at that address is refused by the transport handshake.
2. **Bucketed, bounded address table.** "new" holds addresses heard from peers, "tried" holds
   addresses we have connected to ourselves. Placement is a keyed hash, secret to this node:
   - all addresses heard from one source /16 land in at most NEW_PER_SOURCE of NEW_BUCKETS buckets;
   - all addresses of one /16 land in at most TRIED_PER_GROUP of TRIED_BUCKETS buckets;
   - a newcomer never displaces a working entry (only one that failed or aged out), and a tried
     entry that worked recently is not evicted by a newcomer (test-before-evict).
   An attacker with addresses in a few subnets therefore cannot fill the table however much it sends.
3. **Outbound subnet diversity** (in bft_net): outbound connections are chosen by this node, never
   two in the same /16 group.
4. **Anchors**: the longest-lived outbound peers are saved at shutdown and dialed first on restart,
   so a restart is not a fresh opportunity to surround the node. The file is deleted when read, so a
   node that crashes because of an anchor does not keep reconnecting to it.

The table holds no consensus weight: which peers a node talks to never changes what it accepts.
"""
import hashlib, ipaddress, json, os, random, time

RECORD_VERSION = 2           # X-8 (RC8): records carry and sign the chain id; version 1 records are refused
RECORD_TTL = 24 * 3600       # s: an older record is refused and never handed out (nodes re-sign hourly)
RECORD_SKEW = 600            # s: a record dated further in the future is refused
ENTRY_MAX_AGE = 7 * 24 * 3600  # s: an entry neither refreshed nor reached for this long may be replaced
PK_HEX = 2624                # ML-DSA-44 public key, hex
SIG_HEX_MAX = 6000


def netgroup(host: str, port=None, local=False) -> str:
    """The network group used for diversity: /16 for IPv4, /32 for IPv6 (an IPv4-mapped IPv6
    address is treated as the IPv4 address). Not an IP literal: its own group.

    local=True (a node set up for a single-machine or LAN test network, `cairn_node init --local`):
    a loopback, private or link-local address is a group of its own (with its port, when given).
    There every node shares one machine or one /16, and the one-per-group rule would leave each
    node one discovered peer (seen in the PC + Mac acceptance run: joiners stuck with their two
    seeds). Public addresses keep their /16 group either way. Off by default, also when local
    addresses are merely allowed (tests use loopback /16s to stand for separate subnets)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "name:" + str(host).lower()
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if local and (ip.is_loopback or ip.is_private or ip.is_link_local):
        return f"L:{ip}" + (f":{int(port)}" if port is not None else "")
    if ip.version == 4:
        a, b = ip.packed[:2]
        return f"4:{a}.{b}"
    return "6:" + ip.packed[:4].hex()


def addr_ok(host, port, allow_local=False) -> bool:
    """Only routable IP literals are advertised and stored: no names (no DNS lookups on a peer's say,
    and a name could hide which subnet it is in), no unspecified/multicast addresses, and loopback or
    private addresses only where the operator allows them (test networks, LANs)."""
    if not isinstance(host, str) or not isinstance(port, int) or isinstance(port, bool):
        return False
    if not 1 <= port <= 65535:
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if str(ip) != host:
        return False                                     # one canonical spelling per address
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return False
    if not allow_local and (ip.is_loopback or ip.is_private or ip.is_link_local):
        return False
    return True


def record_bytes(net: str, pk_hex: str, host: str, port: int, ts: int, cid: str = "") -> bytes:
    """What a record's signature covers: the record version, network name, chain id (X-8; "" on a
    chain without one), identity key, address and time."""
    from . import codec
    return codec.encode({"v": RECORD_VERSION, "net": net, "cid": cid, "pk": pk_hex, "host": host,
                         "port": port, "ts": ts})


def make_record(reg, suite, sk, pk: bytes, net: str, host: str, port: int, ts=None, cid: str = "") -> dict:
    ts = int(time.time() if ts is None else ts)
    sig = reg.sign(suite, "peer", sk, record_bytes(net, pk.hex(), host, port, ts, cid))
    return {"v": RECORD_VERSION, "cid": cid, "pk": pk.hex(), "host": host, "port": port, "ts": ts, "sig": sig.hex()}


_REC_FIELDS = {"v", "cid", "pk", "host", "port", "ts", "sig"}
_REC_V1_FIELDS = {"pk", "host", "port", "ts", "sig"}


def check_record(reg, suite, rec, net, now, allow_local=False, cid: str = ""):
    """(identity, None) for a valid record, else (None, reason). reason 'bad_sig' means the sender
    relayed a forgery; the other reasons (old, future, address, shape, version, chain) can happen to
    honest peers: 'version' is a record of the format before RC8 (from a node not yet upgraded),
    'chain' one signed for another chain id (X-8: a relaunch under the same network name)."""
    from .crypto_core import address
    if isinstance(rec, dict) and set(rec) == _REC_V1_FIELDS:
        return None, "version"
    if not isinstance(rec, dict) or set(rec) != _REC_FIELDS:
        return None, "shape"
    if type(rec["v"]) is not int or rec["v"] != RECORD_VERSION:
        return None, "version"
    if not isinstance(rec["cid"], str) or len(rec["cid"]) > 128:
        return None, "shape"
    if rec["cid"] != cid:
        return None, "chain"
    pk, sig, ts = rec["pk"], rec["sig"], rec["ts"]
    if (not isinstance(pk, str) or len(pk) != PK_HEX or not isinstance(sig, str) or len(sig) > SIG_HEX_MAX
            or not isinstance(ts, int) or isinstance(ts, bool)):
        return None, "shape"
    if ts > now + RECORD_SKEW:
        return None, "future"
    if ts < now - RECORD_TTL:
        return None, "old"
    if not addr_ok(rec["host"], rec["port"], allow_local):
        return None, "address"
    try:
        pkb, sigb = bytes.fromhex(pk), bytes.fromhex(sig)
    except ValueError:
        return None, "shape"
    if not reg.verify(suite, "peer", pkb, record_bytes(net, pk, rec["host"], rec["port"], ts, cid), sigb):
        return None, "bad_sig"
    return address(suite, pkb), None


class AddrBook:
    NEW_BUCKETS = 64
    TRIED_BUCKETS = 16
    BUCKET_SIZE = 8
    NEW_PER_SOURCE = 4        # new buckets reachable from one source group
    TRIED_PER_GROUP = 2       # tried buckets reachable by one address group
    MAX_ATTEMPTS = 3          # failed dials (with no success since) before an entry is replaceable
    KEEP_TRIED = 4 * 3600     # s: a tried entry that worked this recently is not evicted
    RETRY_AFTER = 60          # s between dials of one address

    def __init__(self, reg, suite, net, me=None, allow_local=False, key=None, rng=None, split_local=False, cid=""):
        self.reg = reg; self.suite = suite; self.net = net; self.me = me
        self.cid = cid                          # X-8: the chain id records must name
        self.allow_local = allow_local
        self.split_local = split_local          # netgroup(local=True): see there
        self.key = key or os.urandom(32)
        self.rng = rng or random.Random()
        self.new = {}            # (bucket, slot) -> entry
        self.tried = {}
        self.where = {}          # "host:port" -> ("new" | "tried", (bucket, slot))
        self.stats = {}
        self.dirty = False

    # ---------- placement ----------
    def _h(self, *parts) -> int:
        d = hashlib.sha256(self.key + b"\x00".join(str(p).encode() for p in parts)).digest()
        return int.from_bytes(d[:8], "big")

    def _new_pos(self, addr, group, src_group):
        b = self._h("n2", src_group, self._h("n1", group, src_group) % self.NEW_PER_SOURCE) % self.NEW_BUCKETS
        return b, self._h("ns", b, addr) % self.BUCKET_SIZE

    def _tried_pos(self, addr, group):
        b = self._h("t2", group, self._h("t1", addr) % self.TRIED_PER_GROUP) % self.TRIED_BUCKETS
        return b, self._h("ts", b, addr) % self.BUCKET_SIZE

    def _table(self, name):
        return self.new if name == "new" else self.tried

    def _bump(self, k):
        self.stats[k] = self.stats.get(k, 0) + 1

    def terrible(self, e, now) -> bool:
        if e["attempts"] >= self.MAX_ATTEMPTS and e["last_ok"] < e["last_try"]:
            return True
        return now - max(e["rec"]["ts"], e["last_ok"]) > ENTRY_MAX_AGE

    def _remove(self, addr):
        loc = self.where.pop(addr, None)
        if loc is not None:
            self._table(loc[0]).pop(loc[1], None)

    def _place_new(self, e, now) -> str:
        pos = self._new_pos(e["addr"], e["group"], e["src"])
        cur = self.new.get(pos)
        if cur is not None:
            if not self.terrible(cur, now):
                self._bump("new_collision"); return "collision"
            self._remove(cur["addr"]); self._bump("new_replaced")
        self.new[pos] = e; self.where[e["addr"]] = ("new", pos); self.dirty = True
        return "added"

    # ---------- public ----------
    def __len__(self):
        return len(self.where)

    def get(self, addr):
        loc = self.where.get(addr)
        return None if loc is None else self._table(loc[0]).get(loc[1])

    def add(self, rec, src_ip, now=None) -> str:
        """Learn a record heard from a peer at src_ip. Returns added | refresh | known | conflict |
        collision | self | an invalid-record reason (bad_sig, old, future, address, shape, version, chain)."""
        now = time.time() if now is None else now
        ident, why = check_record(self.reg, self.suite, rec, self.net, now, self.allow_local, cid=self.cid)
        if ident is None:
            self._bump("rec_" + why); return why
        if ident == self.me:
            return "self"
        addr = "%s:%d" % (rec["host"], rec["port"])
        e = self.get(addr)
        if e is not None:
            if e["ident"] == ident:
                if rec["ts"] > e["rec"]["ts"]:
                    e["rec"] = rec; self.dirty = True; return "refresh"
                return "known"
            # another identity claims an address we already hold: the holder keeps it unless it has
            # stopped working (an attacker cannot re-sign honest addresses to make them undialable)
            if not self.terrible(e, now):
                self._bump("addr_conflict"); return "conflict"
            self._remove(addr)
        e = {"addr": addr, "ident": ident, "rec": rec, "group": netgroup(rec["host"], rec["port"], self.split_local),
             "src": netgroup(src_ip, None, self.split_local), "last_try": 0.0, "attempts": 0, "last_ok": 0.0}
        return self._place_new(e, now)

    def attempt(self, addr, now=None):
        e = self.get(addr)
        if e is not None:
            e["last_try"] = time.time() if now is None else now; e["attempts"] += 1; self.dirty = True

    def good(self, addr, ident, now=None) -> str:
        """We connected to addr and it proved identity `ident`: move it to tried."""
        now = time.time() if now is None else now
        e = self.get(addr)
        if e is None or e["ident"] != ident:
            return "unknown"
        e["last_ok"] = now; e["attempts"] = 0; self.dirty = True
        if self.where[addr][0] == "tried":
            return "tried"
        pos = self._tried_pos(addr, e["group"])
        cur = self.tried.get(pos)
        if cur is not None:
            if now - cur["last_ok"] < self.KEEP_TRIED and not self.terrible(cur, now):
                self._bump("tried_kept"); return "kept"         # test-before-evict: the incumbent stays
            self._remove(cur["addr"]); self._bump("tried_evicted")
            self._place_new(cur, now)                            # back to new, if there is room
        self._remove(addr)
        self.tried[pos] = e; self.where[addr] = ("tried", pos)
        return "tried"

    def select(self, now=None, exclude_groups=(), exclude_addrs=(), exclude_idents=()):
        """An entry to dial: tried or new with equal chance (when both have candidates), entries that
        failed recently weighted down, nothing in an excluded group, nothing dialed in RETRY_AFTER."""
        now = time.time() if now is None else now
        def ok(e):
            return (e["group"] not in exclude_groups and e["addr"] not in exclude_addrs
                    and e["ident"] not in exclude_idents and now - e["last_try"] >= self.RETRY_AFTER
                    and not self.terrible(e, now))
        pools = [p for p in ([e for e in self.tried.values() if ok(e)],
                             [e for e in self.new.values() if ok(e)]) if p]
        if not pools:
            return None
        pool = self.rng.choice(pools)
        return self.rng.choices(pool, weights=[0.66 ** e["attempts"] for e in pool])[0]

    def sample(self, n, now=None) -> list:
        """Up to n records to hand to a peer that asked: random, current, not failing."""
        now = time.time() if now is None else now
        good = [e["rec"] for t in (self.tried, self.new) for e in t.values()
                if now - e["rec"]["ts"] <= RECORD_TTL and not self.terrible(e, now)]
        return self.rng.sample(good, min(n, len(good)))

    # ---------- persistence ----------
    def save(self, path):
        rows = [dict(e, table=t) for t, tab in (("new", self.new), ("tried", self.tried)) for e in tab.values()]
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"v": 2, "net": self.net, "cid": self.cid, "key": self.key.hex(), "entries": rows}, f)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path); self.dirty = False

    @classmethod
    def load(cls, path, reg, suite, net, me=None, allow_local=False, rng=None, split_local=False, cid=""):
        """A saved table (same placement key). Anything unreadable, from another network or chain
        (X-8), or of the format before RC8 yields an empty table: the address table is a cache, and
        losing it only costs rediscovery."""
        try:
            with open(path) as f:
                d = json.load(f)
            if d.get("v") != 2 or d.get("net") != net or d.get("cid") != cid:
                raise ValueError("other network, chain or format")
            book = cls(reg, suite, net, me, allow_local, bytes.fromhex(d["key"]), rng, split_local, cid)
            for r in d["entries"]:
                t = r.pop("table")
                r["group"] = netgroup(r["rec"]["host"], r["rec"]["port"], split_local)   # rules may have changed
                if t == "tried":
                    pos = book._tried_pos(r["addr"], r["group"])
                    if pos not in book.tried:
                        book.tried[pos] = r; book.where[r["addr"]] = ("tried", pos); continue
                book._place_new(r, time.time())
            book.dirty = False
            return book
        except FileNotFoundError:
            return cls(reg, suite, net, me, allow_local, None, rng, split_local, cid)
        except Exception:
            book = cls(reg, suite, net, me, allow_local, None, rng, split_local, cid); book.stats["load_failed"] = 1
            return book


def save_anchors(path, recs):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(recs, f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path)


def take_anchors(path) -> list:
    """Read and delete the anchor file (a node that crashes because of an anchor must not retry it)."""
    try:
        with open(path) as f:
            recs = json.load(f)
    except Exception:
        recs = []
    try:
        os.remove(path)
    except OSError:
        pass
    return recs if isinstance(recs, list) else []
