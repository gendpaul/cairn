"""
proto.cairn_node: run a Cairn node.

*** Pre-launch software. On a test network, CRN has NO value. ***

A node keeps a full copy of the chain, checks every block with the chain's own rules, relays
transactions, and serves history to nodes catching up. If its key holds stake in the validator set,
it also votes and proposes blocks. It connects over TLS 1.3 with the ML-DSA greeting (open mode).
Linux and macOS (on Windows, use WSL).

  python -m proto.cairn_node init <datadir> <network.json> [--validator ACCOUNT] [--port N] [--advertise HOST]
                                 [--checkpoint HEIGHT:BLOCKID ...]
  python -m proto.cairn_node run <datadir> [--checkpoint HEIGHT:BLOCKID ...]
  python -m proto.cairn_node status <datadir>
  python -m proto.cairn_node network-id <network.json>
  python -m proto.cairn_node keygen <key file>

init      creates <datadir> with the network file, a TLS certificate, a node key and config.json.
          The node key is new and holds no funds. It is the node's identity and, for a validator, its
          CONSENSUS key (V-094): with --validator ACCOUNT the node votes for that bonded account once
          the account has registered this key (`python -m proto.wallet setkey`, sent from the wallet,
          which can stay on another machine). The node never needs the wallet keystore or password.
          <datadir>/node.pub.json holds the key's public part; init prints its address.
          Older setup (not recommended: the funds key then sits on the server): --key with the wallet
          keystore of the bonded account; `run` then asks for its password (or reads CAIRN_NODE_PW).
          A plain key file ({"addr","pk","sk"}) also works with --key, also as the consensus key of
          --validator (that is how a genesis validator, whose key the network file names, sets up).
run       opens or creates the chain from the network file, checks it is the network's chain (chain
          id), and runs until Ctrl+C / SIGTERM. It writes <datadir>/status.json every few seconds.
status    prints that status, and whether the node is running.
--checkpoint  a block the node treats as final (repeatable; kept in config.json). Get a recent one
          ("latest_block" in `status`) from a node or source you trust. See docs/NODE.md, Checkpoints.
network-id  prints the chain id a network file produces (for whoever publishes the file).
keygen    writes a new consensus key file (readable by its owner only) and prints its address, for the
          "consensus_keys" of a network file; then `init --key <key file> --validator ACCOUNT`.

The wallet accepts a node's datadir in place of node.db and then submits to that node:
  python -m proto.wallet balance my.keystore.json ~/cairn-node
  python -m proto.wallet send my.keystore.json ~/cairn-node <to> <amount> <fee>

network.json (published by the network's operator; every node of a network uses the same file):
  {"network": "cairn-testnet-2", "genesis_message": "<date and a headline, unique to this launch>",
   "chain_id": "<hex, from network-id>",
   "alloc": [["crn1…", balance, stake], ["crn1…", balance, stake, {"amount": a, "cliff": h1, "end": h2}], ...],
   "admission": {AdmissionParams fields},
   "consensus_keys": {"crn1<account>": "crn1<its consensus key>", ...},     (optional, genesis validators)
   "block_interval": 1.0, "seeds": [{"host": "203.0.113.5", "port": 7200, "id": "crn1…"}],
   "checkpoints": [[height, "block id"], ...]}            (seeds and checkpoints: not in the chain id)
"""
from __future__ import annotations
import asyncio, getpass, json, os, re, shutil, signal, sys, tempfile, time

from . import admission as adm
from . import blocktime as BT
from . import checkpoints as CP
from . import diskguard as DG
from . import transport as T
from .admission import AdmissionParams
from .bft_net import ConsensusValidator, SOFTWARE_VERSION
from .crypto_core import (SuiteRegistry, address, parse_address, address_of_record, AddressError,
                          is_consensus_suite, is_address)
from .evidence import SUITE
from .mempool import DEFAULT_MIN_FEE_PER_BYTE, suite_min_fee
from .monetary import ScheduleGPolicy
from .node import Node

reg = SuiteRegistry()
GB = 1024 ** 3
DB = "chain.db"
STATUS_EVERY = 5.0
LOG_EVERY = 60.0


class NodeError(Exception):
    pass


# ---------------------------------------------------------------------------------- files
def _jload(p):
    with open(p) as f: return json.load(f)


def _jdump(p, obj, mode=0o644):
    tmp = p + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f: json.dump(obj, f, indent=2)
    os.replace(tmp, p)


def _secret(p, data: bytes):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f: f.write(data)


def seed_pins(net, me) -> dict:
    """V-073: (host, port) -> identity for every seed in the network file. A seed must prove that
    identity in the handshake, or the connection is refused (an on-path attacker answering at a
    seed's address could otherwise stand in for it and eclipse a new node). X-5: identities are
    compared in small letters, the spelling the handshake proves (load_network also lowers them)."""
    return {(s["host"], int(s["port"])): s["id"].lower() for s in net.get("seeds", [])
            if isinstance(s.get("id"), str) and s["id"] and s["id"].lower() != str(me or "").lower()}


def load_network(path) -> dict:
    try:
        n = _jload(path)
    except (OSError, ValueError) as e:
        raise NodeError(f"cannot read network file {path}: {e}")
    for k in ("network", "alloc", "admission"):
        if k not in n: raise NodeError(f"network file lacks '{k}' (on-chain admission is required)")
    if not isinstance(n["network"], str) or not n["network"]: raise NodeError("network name must be a string")
    # V-081: like a Bitcoin genesis block's headline, a required genesis message enters the chain id
    if "tag" in n:                   # read by older software only; refuse it rather than ignore it
        raise NodeError("network file: 'tag' was replaced by 'genesis_message' (chain id v2, see NODE.md "
                        "'Upgrading: chain id v2'). Every network relaunches with a new file")
    if "genesis_message" not in n:
        raise NodeError("network file lacks 'genesis_message': a short text unique to this launch, for example "
                        "the date and a news headline (see NETWORK_FILE.md)")
    try:
        adm.check_genesis_label(n["network"], n["genesis_message"])
    except ValueError as e:
        raise NodeError(f"network file: {e}")
    if "chain_id" in n and not (isinstance(n["chain_id"], str) and re.fullmatch(r"[0-9a-f]{16,128}", n["chain_id"])):
        raise NodeError("network file: chain_id must be the lowercase hex printed by `network-id`")
    # block timestamps (proto.blocktime): block 1's time must be after the genesis time, and stake locks
    # are dates from it on. Like Bitcoin's genesis block, every network states when it starts.
    if "genesis_time" not in n:
        raise NodeError("network file lacks 'genesis_time': when the chain starts, as Unix seconds or a UTC date "
                        "written YYYY-MM-DDTHH:MM:SSZ (see NETWORK_FILE.md). It enters the chain id")
    try:
        gtime = BT.parse_time(n["genesis_time"], "genesis_time")
    except ValueError as e:
        raise NodeError(f"network file: {e}")
    try:
        # V-104: time periods left out derive from the block counts and block_interval; the resolved
        # values are what the genesis records (and the chain id commits to)
        n["admission"] = adm.network_params(n["admission"], n.get("block_interval", 1.0)).to_dict()
        alloc, locks = [], []
        for e in n["alloc"]:
            if len(e) not in (3, 4): raise ValueError("alloc entries are [address, balance, stake(, lock)]")
            try: s_id = parse_address(e[0])[0]
            except AddressError as ae: raise ValueError(f"alloc address {e[0]!r}: {ae}")
            if not is_consensus_suite(s_id):         # V-099: no key of another scheme can spend or vote
                raise ValueError(f"alloc address {e[0]!r}: signature scheme {s_id} is not accepted on the chain "
                                 f"(only ML-DSA-44, {SUITE}); nobody could spend these coins")
            if e[0] != e[0].lower():                 # V-082: an upper-case entry is an account no key spends
                raise ValueError(f"alloc address {e[0]!r}: write it in small letters")
            if not all(type(v) is int and v >= 0 for v in (e[1], e[2])):
                raise ValueError(f"alloc {e[0]!r}: balance and stake must be whole numbers of pebbles, 0 or more")
            alloc.append((str(e[0]), e[1], e[2]))
            if len(e) == 4:
                lk = e[3]
                if not isinstance(lk, dict) or set(lk) != {"amount", "cliff", "end"}:
                    raise ValueError("a lock is {\"amount\": pebbles, \"cliff\": date, \"end\": date} (dates as "
                                     "Unix seconds or YYYY-MM-DDTHH:MM:SSZ)")
                if type(lk["amount"]) is not int or lk["amount"] <= 0:
                    raise ValueError(f"lock of {e[0]!r}: amount must be a whole number of pebbles above 0")
                cliff = BT.parse_time(lk["cliff"], f"lock of {e[0]!r}: cliff")
                end = BT.parse_time(lk["end"], f"lock of {e[0]!r}: end")
                if cliff < gtime:
                    raise ValueError(f"lock of {e[0]!r}: cliff {BT.iso(cliff)} is before genesis_time {BT.iso(gtime)}")
                if end < cliff:
                    raise ValueError(f"lock of {e[0]!r}: end {BT.iso(end)} is before its cliff {BT.iso(cliff)}")
                locks.append((str(e[0]), lk["amount"], cliff, end))
        for sd in n.get("seeds", []):
            if not isinstance(sd, dict) or not isinstance(sd.get("id"), str):
                raise ValueError(f"seed {sd!r}: each seed is {{\"host\", \"port\", \"id\"}} with the node's identity")
            try: s_id = parse_address(sd["id"])[0]
            except AddressError as ae: raise ValueError(f"seed id {sd.get('id')!r}: {ae}")
            if not is_consensus_suite(s_id):         # V-099: peers authenticate with ML-DSA-44 only
                raise ValueError(f"seed id {sd.get('id')!r}: signature scheme {s_id} is not accepted (only ML-DSA-44)")
            sd["id"] = sd["id"].lower()              # X-5: the spelling the handshake proves
        ck = n.get("consensus_keys", {})                 # V-094: genesis consensus keys
        if not isinstance(ck, dict): raise ValueError("consensus_keys is {account: consensus key address}")
        for a, k in ck.items():
            for x in (a, k):
                if not isinstance(x, str) or not is_address(x):
                    raise ValueError(f"consensus_keys: {x!r} is not an address in small letters")
                if not is_consensus_suite(parse_address(x)[0]):     # V-099
                    raise ValueError(f"consensus_keys: {x!r}: signature scheme not accepted (only ML-DSA-44)")
        cps = CP.from_list(n.get("checkpoints", []), "checkpoints")   # V-080: node policy, not in the chain id
    except (TypeError, ValueError, KeyError) as e:
        raise NodeError(f"invalid network file: {e}")
    n["alloc"] = alloc; n["locks"] = locks; n["checkpoints"] = cps; n["genesis_time"] = gtime
    n.setdefault("block_interval", 1.0); n.setdefault("seeds", [])
    return n


def open_chain(path, net) -> Node:
    """Open the chain database, creating the genesis state from the network file on first use."""
    total = sum(b + s for _a, b, s in net["alloc"])
    n = Node(path, {}, reg, policy=ScheduleGPolicy(total))
    try:
        n.genesis(net["alloc"], admission=AdmissionParams(**net["admission"]), network=net["network"],
                  message=net["genesis_message"], locks=net.get("locks") or None,
                  keys=net.get("consensus_keys") or None, genesis_time=net["genesis_time"])
    except ValueError as e:
        n.close(); raise NodeError(f"invalid genesis in the network file: {e}")
    return n


def chain_id_of(net) -> str:
    d = tempfile.mkdtemp(prefix="cairn-netid-")
    try:
        n = open_chain(os.path.join(d, DB), net)
        try:
            return n.chain_id.hex() if isinstance(n.chain_id, (bytes, bytearray)) else str(n.chain_id)
        finally:
            n.close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _cid(n: Node) -> str:
    c = n.chain_id
    return c.hex() if isinstance(c, (bytes, bytearray)) else str(c)


def load_key(datadir):
    """(address, pk, sk) of the node. An encrypted wallet keystore asks for its password."""
    from . import wallet
    p = os.path.join(datadir, "node.key")
    if os.path.exists(p):
        k = _jload(p); pk = bytes.fromhex(k["pk"])
        try: return address_of_record(SUITE, pk, k["addr"]), pk, bytes.fromhex(k["sk"])
        except AddressError: raise NodeError("node.key: the stored address does not belong to the stored key")
    p = os.path.join(datadir, "node.keystore.json")
    ks = _jload(p)
    pw = os.environ.get("CAIRN_NODE_PW") or getpass.getpass(f"password for the validator key {ks['address'][:16]}…: ")
    try:
        sk = wallet._decrypt(ks["enc_sk"], pw)
    except Exception:
        raise NodeError("wrong password for the node's keystore")
    if not wallet.key_matches(bytes.fromhex(ks["pubkey"]), sk):          # V-093
        raise NodeError("node.keystore.json: the key does not belong to the stored public key (file altered)")
    pk = bytes.fromhex(ks["pubkey"])
    if ks.get("suite") != SUITE:                     # V-099 (cmd_init refuses these; this is a hand-copied file)
        raise NodeError(f"node.keystore.json: signature scheme {ks.get('suite')!r} is not accepted on the chain "
                        f"(only ML-DSA-44, {SUITE})")
    try: return address_of_record(ks["suite"], pk, ks["address"]), pk, sk
    except AddressError: raise NodeError("node.keystore.json: the stored address does not belong to the stored key")


# ---------------------------------------------------------------------------------- commands
def write_pub(datadir, ident, pk):
    """<datadir>/node.pub.json: the node key's public part, for `wallet setkey` (V-094). Public."""
    p = os.path.join(datadir, "node.pub.json")
    if not os.path.exists(p):
        _jdump(p, {"address": ident, "suite": SUITE, "pubkey": pk.hex()})


def cmd_init(datadir, network_file, key=None, port=7200, advertise=None, host="0.0.0.0", local=False,
             checkpoints=None, validator=None):
    net = load_network(network_file)
    own_cps = parse_checkpoints(checkpoints)
    merged_checkpoints(net, {}, own_cps)                 # refuse a --checkpoint the network file contradicts
    if validator is not None and not is_address(validator):
        raise NodeError(f"--validator {validator!r}: not an address (copy it from `wallet address`)")
    if os.path.exists(os.path.join(datadir, "config.json")):
        raise NodeError(f"{datadir} is already a node directory; refusing to overwrite")
    # V-089: the network file is the trust root (balances, stakes, rules), so it must state the chain ID
    # its contents produce, and the operator compares that ID with the one the network publishes
    # through a second channel. A file with a missing or wrong ID is refused here, not at first run.
    if not net.get("chain_id"):
        raise NodeError("the network file has no chain_id. Ask the network for a complete file; if you are "
                        "creating the network, add the ID that `network-id` prints (see NETWORK_FILE.md)")
    cid = chain_id_of(net)
    if net["chain_id"] != cid:
        raise NodeError(f"the network file states chain_id {net['chain_id'][:16]}…, but its contents produce "
                        f"{cid[:16]}…: the file was altered or damaged. Get it again from the network")
    k = _jload(key) if key else None
    if k is not None and "enc_sk" in k and k.get("suite") != SUITE:   # V-099: validators sign with ML-DSA-44 only
        raise NodeError(f"--key: signature scheme {k.get('suite')!r} is not accepted on the chain "
                        f"(only ML-DSA-44, {SUITE}); create the key with `wallet new`")
    if validator and k is not None and "enc_sk" in k:
        raise NodeError("--validator gives the node its own consensus key; it never takes a wallet "
                        "keystore. Leave out --key, or give a key file from `keygen`")
    os.makedirs(datadir, exist_ok=True)
    try: os.chmod(datadir, 0o700)
    except OSError: pass
    if key:
        if "enc_sk" in k:
            try: ident = address_of_record(k["suite"], bytes.fromhex(k["pubkey"]), k["address"])
            except AddressError: raise NodeError("keystore address mismatch")
            _secret(os.path.join(datadir, "node.keystore.json"), json.dumps(k, indent=2).encode())
        elif {"addr", "pk", "sk"} <= set(k):
            try: ident = address_of_record(SUITE, bytes.fromhex(k["pk"]), k["addr"])
            except AddressError: raise NodeError("key file address mismatch")
            _secret(os.path.join(datadir, "node.key"), json.dumps(dict(k, addr=ident)).encode())
            write_pub(datadir, ident, bytes.fromhex(k["pk"]))
        else:
            raise NodeError("--key must be a wallet keystore or a {addr, pk, sk} key file")
    else:
        pk, sk = reg.get(SUITE).keygen(); ident = address(SUITE, pk)
        _secret(os.path.join(datadir, "node.key"), json.dumps({"addr": ident, "pk": pk.hex(), "sk": sk.hex()}).encode())
        write_pub(datadir, ident, pk)
    cert, tkey, _fp = T.generate_self_signed("cairn-node")
    with open(os.path.join(datadir, "tls.cert"), "wb") as f: f.write(cert)
    _secret(os.path.join(datadir, "tls.key"), tkey)
    shutil.copyfile(network_file, os.path.join(datadir, "network.json"))
    cfg = {"listen": [host, int(port)], "advertise": advertise, "allow_local_addrs": bool(local),
           "local_groups": bool(local),
           "disk_warn_gb": 10, "disk_critical_gb": 2, "min_fee_per_byte": DEFAULT_MIN_FEE_PER_BYTE}
    if validator: cfg["validator"] = validator
    if own_cps: cfg["checkpoints"] = CP.to_list(own_cps)
    _jdump(os.path.join(datadir, "config.json"), cfg)
    print(f"node directory : {datadir}")
    print(f"network        : {net['network']}")
    print(f"genesis message: {net['genesis_message']}")
    print(f"genesis time   : {BT.iso(net['genesis_time'])}")
    adm_p = AdmissionParams(**net["admission"])
    gnote = genesis_age_note(net, height=max([0] + list(merged_checkpoints(net, {}, own_cps))),
                             trusting=CP.ws_window_seconds(adm_p, net.get("block_interval")))
    if gnote: print(f"WARNING: {gnote}")                # T-2
    print(f"chain id       : {cid}")
    print("                 compare it with the chain ID the network publishes (its website, for example)")
    for h, bid in sorted(merged_checkpoints(net, {}, own_cps).items()):
        print(f"checkpoint     : {h}:{bid}")
    print(f"node identity  : {ident}")
    if validator or not key:
        print(f"consensus key  : {ident} (this node's key; it holds no funds)")
    if validator:
        print(f"validates for  : {validator}, once that account registers this key. From the wallet:")
        print(f"                 python -m proto.wallet setkey <keystore> <node dir or chain.db> {ident} min")
    print(f"listens on     : {host}:{port}" + (f" (advertised as {advertise}:{port})" if advertise else ""))
    print("start it with  : python -m proto.cairn_node run " + datadir)
    return ident


def cmd_keygen(path):
    """A new consensus key file {"addr","pk","sk"}, mode 0600, never overwriting (V-094)."""
    pk, sk = reg.get(SUITE).keygen(); ident = address(SUITE, pk)
    try: _secret(path, json.dumps({"addr": ident, "pk": pk.hex(), "sk": sk.hex()}).encode())
    except FileExistsError: raise NodeError(f"{path} exists; refusing to overwrite")
    print(ident)
    return ident


# ---------------------------------------------------------------------------------- checkpoints (V-080)
WS_REFUSE_MIN_S = 86_400     # "auto": refuse only when the window lasts at least a day (see ws_mode_setting)


def parse_checkpoints(values) -> dict:
    """--checkpoint HEIGHT:BLOCKID values -> {height: block id}."""
    out = {}
    for v in values or []:
        try: h, bid = CP.parse_checkpoint(v)
        except ValueError as e: raise NodeError(str(e))
        if out.get(h, bid) != bid: raise NodeError(f"--checkpoint: height {h} given twice with different block ids")
        out[h] = bid
    return out


def config_checkpoints(cfg) -> dict:
    try: return CP.from_list(cfg.get("checkpoints", []), 'config.json "checkpoints"')
    except ValueError as e: raise NodeError(str(e))


def merged_checkpoints(net, cfg_cps, cli_cps) -> dict:
    """All checkpoints in force: the network file's, config.json's and the command line's. Two that
    name different blocks for one height: refused (one of them is wrong; the operator must decide)."""
    try:
        return CP.merge(("the network file", net.get("checkpoints") or {}), ("config.json", cfg_cps),
                        ("--checkpoint", cli_cps))
    except ValueError as e:
        raise NodeError(str(e))


def ws_mode_setting(cfg, net, window) -> str:
    """The weak-subjectivity guard's mode (config.json "weak_subjectivity": "auto" (default), "refuse"
    or "warn"). "auto" refuses only when the window (unbond_delay blocks) lasts at least a day at the
    network's block interval. A shorter window cannot be met in practice: a checkpoint would be stale
    minutes after it was taken, so refusing would stop every new node and every restart after a short
    outage; the node warns instead (see docs/NODE.md)."""
    v = cfg.get("weak_subjectivity", "auto")
    if v not in ("auto", "refuse", "warn"):
        raise NodeError('config.json: "weak_subjectivity" must be "auto", "refuse" or "warn"')
    if v != "auto": return v
    return "refuse" if window * float(net.get("block_interval") or 0) >= WS_REFUSE_MIN_S else "warn"


def checkpoint_startup_check(nd: Node, cps: dict, certs_path) -> list:
    """Refuse to start on a chain that conflicts with a checkpoint in force (NodeError). Returns the
    checkpoint heights at or below our height that this node keeps no record of (cannot confirm)."""
    mark = nd.checkpoint_conflict_mark()
    if mark and cps.get(mark[0]) == mark[1]:
        raise NodeError(f"this node's chain conflicts with checkpoint {mark[0]}:{mark[1][:16]}… (found while "
                        "syncing: a peer served a false history). Delete chain.db and chain.db.certs from the "
                        "node directory and start again to sync from scratch. Never delete chain.db.votes on a "
                        "validator: it stops it signing twice (it only waits until it has synced past the heights "
                        "it signed). If the checkpoint itself is wrong, remove it instead")
    if mark:
        print(f"NOTE: this chain was found to conflict with checkpoint {mark[0]}:{mark[1][:16]}…, which is "
              "no longer configured. Starting because you removed it")
    from .certstore import CertStore
    cs = CertStore(certs_path)
    try:
        def stored(h):
            return cs.bid(h)               # a pruned node keeps its checkpoints' rows
        conflicts, unconfirmed = CP.check_stored(nd.height(), cps, stored)
    finally:
        cs.close()
    if conflicts:
        h, want, have = conflicts[0]
        raise NodeError(f"this node's block {h} is {have[:16]}…, but checkpoint {h} is {want[:16]}…: the "
                        "stored chain is not the one the checkpoint names. Check the checkpoint with its "
                        "source; if it is right, delete chain.db and chain.db.certs (never chain.db.votes on a "
                        "validator: it stops it signing twice) and start again to sync from scratch")
    return unconfirmed


GENESIS_LAUNCH_SLACK = 86_400  # T-2: s a new network's genesis_time may lie before its launch


def genesis_age_note(net, now=None, height=0, trusting=None):
    """T-2: a warning (text) when the network file's genesis_time lies far before `now`, else None.
    A new network's genesis_time must be its launch time (within GENESIS_LAUNCH_SLACK): a fresh node
    judges its starting point (height 0) by that time, and once it is more than the trusting period
    old every new node is stale at birth (it then needs a --checkpoint to sync, by design: a node
    cannot tell an old genesis time from an old chain). `trusting`: the clock check's window
    (ws_window_seconds); `height`: the node's height (a node past genesis has newer trusted points)."""
    now = time.time() if now is None else now
    age = now - net["genesis_time"]
    if height == 0 and trusting is not None and age > trusting:
        return (f"genesis_time {BT.iso(net['genesis_time'])} is {age / 86400:.1f} days ago, longer than the trusting "
                f"period ({trusting / 86400:.1f} days): this new node will be judged out of date by its clock and, in "
                "\"refuse\" mode, needs a recent --checkpoint HEIGHT:BLOCKID to sync (docs/NODE.md, Checkpoints). "
                "If this network was "
                "launched recently, its network file is wrong: genesis_time must be the launch time")
    if height == 0 and age > GENESIS_LAUNCH_SLACK:
        return (f"genesis_time {BT.iso(net['genesis_time'])} is {age / 86400:.1f} days ago. If you are launching this "
                "network now, set genesis_time to the launch time (within a day): a fresh node judges its "
                "starting point by it (docs/NETWORK_FILE.md)")
    return None


def cmd_network_id(network_file):
    net = load_network(network_file)
    cid = chain_id_of(net)
    print(cid)
    note = genesis_age_note(net)                         # T-2: the network's creator sees it first
    if note: print(f"NOTE: {note}")
    if net.get("chain_id") and net["chain_id"] != cid:
        print(f"NOTE: the file states chain_id {net['chain_id']}, which does not match"); return 1
    return 0


MIN_KEEP_BLOCKS = 1000        # a pruned node keeps at least this many (the certificate refill window)


def history_setting(cfg, nd) -> int | None:
    """How many recent blocks (with their certificates) the node keeps; None = all of them.
    config.json "archive": true keeps everything (serves sync from genesis, like a Bitcoin node
    without -prune). Otherwise "prune_keep_blocks", default the weak-subjectivity window
    (unbond_delay) on chains with admission, so a node that was offline less than the window can
    catch up from any peer. A chain without admission has no such window: it keeps everything."""
    arch = cfg.get("archive", False)
    if type(arch) is not bool:
        raise NodeError('config.json: "archive" must be true or false')
    keep = cfg.get("prune_keep_blocks")
    if keep is not None and (type(keep) is not int or keep < MIN_KEEP_BLOCKS):
        raise NodeError(f'config.json: "prune_keep_blocks" must be a whole number of blocks, at least {MIN_KEEP_BLOCKS}')
    if arch:
        if keep is not None:
            raise NodeError('config.json: "archive": true keeps every block; remove "prune_keep_blocks"')
        return None
    if keep is not None:
        return keep
    return max(nd.admission.unbond_delay, MIN_KEEP_BLOCKS) if nd.admission is not None else None


def history_text(keep, block_interval) -> str:
    if keep is None:
        return "history: archive (keeps every block and certificate; serves sync from genesis)"
    days = keep * float(block_interval or 0) / 86400
    return (f"history: pruned (keeps the newest {keep:,} blocks" + (f", about {days:.1f} days" if days else "")
            + '; set "archive": true in config.json to keep everything)')


def min_fee_setting(cfg) -> int:
    """The node's minimum fee in pebbles per byte (config.json "min_fee_per_byte"; nodes set up before
    this setting existed get the default). Node policy, not a chain rule: each operator chooses."""
    v = cfg.get("min_fee_per_byte", DEFAULT_MIN_FEE_PER_BYTE)
    if type(v) is not int or v < 0:
        raise NodeError('config.json: "min_fee_per_byte" must be a whole number of pebbles, 0 or more')
    return v


def key_status(cv, nd) -> dict:
    """V-094: which key the chain expects for the node's account, and whether it is the node's key."""
    me = cv.me; h = nd.height()
    reg_key = adm.registered_key(nd.state, me) or me      # the key the next set change uses
    return {"validator_account": me if me != cv.ident else None, "consensus_key": cv.ident,
            "registered_key": reg_key, "key_in_force": cv._signer(me, h + 1)[0],
            "key_matches": reg_key == cv.ident}


def _status(cv, nd, me, net, t0) -> dict:
    h = nd.height(); bt, mtp = nd.block_time(), nd.median_time_past()
    return {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "t": time.time(), "pid": os.getpid(),
            "network": net["network"], "chain_id": _cid(nd), "node": cv.ident, "software": SOFTWARE_VERSION,
            "height": h, "finalized": nd.finalized_height(), "best_peer_height": cv._max_peer_h,
            # proto.blocktime: the newest block's time and the median time past (what locks are judged by)
            "block_time": bt, "block_time_utc": BT.iso(bt) if bt is not None else None,
            "median_time_past": mtp, "median_time_past_utc": BT.iso(mtp) if mtp is not None else None,
            "future_deferred": cv.stats.get("future_deferred", 0),
            "syncing": bool(getattr(cv, "syncing", False)), "peers": len(cv.peers),
            "inbound": sum(1 for (_w, q) in list(cv.peers.values()) if getattr(q, "inbound", False)),
            "validator": me in cv.stakes, "validators": len(cv.stakes),
            "jailed_until": (adm.jail_info(nd.state, me)[0] or None),
            "halted": cv.halted, "chain_halted": _chain_halted(nd), "uptime_s": int(time.monotonic() - t0),
            "min_fee_per_byte": cv.mempool.min_fee_per_byte, "latest_block": _latest_block(cv),
            "history": "archive" if not cv.cert_retain else f"pruned {cv.cert_retain}",
            **cv.ws_status(), **key_status(cv, nd), **upgrade_status(cv),
            # ---- RC8 transport/time (wt/rc8-net): clock-skew signals, T-4 (proto.bft_net.clock_status) ----
            "clock": cv.clock_status(),
            # ---- end RC8 transport/time block ----
            }


def upgrade_status(cv) -> dict:
    """U-4 / U-12: what an operator needs during an upgrade or an emergency. `refused_block`: the last
    finalized block this node refused (it then stays at its height: it may run other rules than the
    network); the refusal counters; peers' announced software versions (self-reported, counted per
    connection, not weighted by stake); and, for a validator, its lock and the highest height it has
    signed at (an emergency rule change must take effect above the highest such height of every
    validator: docs/UPGRADES.md)."""
    e = cv.engine; st = cv.stats
    lock = None
    if e is not None and e.locked_value is not None:
        lock = {"height": e.height, "round": e.locked_round, "block": e.locked_value,
                "valid_round": e.valid_round}
    return {"refused_block": cv.refused, "apply_fail": st.get("apply_fail", 0),
            "sync_apply_fail": st.get("sync_apply_fail", 0), "prop_invalid": st.get("prop_invalid", 0),
            "hs_wrong_version": st.get("hs_wrong_version", 0), "peer_versions": cv.peer_versions(),
            "signed_height": cv.guard.high_water or None, "lock": lock}


def _chain_halted(nd):
    """RC8 (W-1): {"height", "reason"} once the chain has halted for lack of an eligible validator, else
    None. Unlike "halted" (this node stopped itself), this is the chain's own state: every node shows it."""
    h = adm.halted(nd.state) if nd.admission is not None else None
    return {"height": h[0], "reason": h[1]} if h else None


def _latest_block(cv):
    """'HEIGHT:BLOCKID' of the newest finalized block this node stores: what an operator hands to a new
    node as its --checkpoint."""
    try:
        h = cv.certstore.max_height() if cv.certstore is not None else 0
        bid = cv.certstore.bid(h) if h else None
        return f"{h}:{bid}" if bid else None
    except Exception:
        return None


def cmd_run(datadir, checkpoints=None):
    cfg_p = os.path.join(datadir, "config.json")
    cfg = _jload(cfg_p)
    mf = min_fee_setting(cfg)
    net = load_network(os.path.join(datadir, "network.json"))
    cli_cps = parse_checkpoints(checkpoints)
    cfg_cps = config_checkpoints(cfg)
    cps = merged_checkpoints(net, cfg_cps, cli_cps)
    ident, pk, sk = load_key(datadir)
    me = cfg.get("validator") or ident                   # V-094: the account this node validates for
    if os.path.exists(os.path.join(datadir, "node.key")):
        try: write_pub(datadir, ident, pk)               # node directories made before node.pub.json
        except OSError: pass
    if not is_address(me):
        raise NodeError('config.json: "validator" must be the validator account\'s address')
    db = os.path.join(datadir, DB)
    guard = DG.DiskGuard({"data": datadir}, footprint=[db, db + ".certs", db + ".votes", db + ".pol"],
                         warn_free=int(cfg.get("disk_warn_gb", 10) * GB),
                         critical_free=int(cfg.get("disk_critical_gb", 2) * GB))
    try:
        nd = DG.open_node_checked(lambda: open_chain(db, net), db, guard)
        DG.preflight(nd, guard, db + ".certs")
    except DG.StorageHalted as e:
        raise NodeError(f"storage check refused to start: {e}")
    cid = _cid(nd)
    if not net.get("chain_id"):
        print("WARNING: this node's network file states no chain_id (V-089). Check this chain's ID with the "
              f"network and add it to {os.path.join(datadir, 'network.json')}: {cid}")
    if net.get("chain_id") and net["chain_id"] != cid:
        nd.close()
        raise NodeError(f"this chain's id {cid[:16]}… is not the network's {net['chain_id'][:16]}…: "
                        "the network file or the database does not belong to this network")
    try:
        unconfirmed = checkpoint_startup_check(nd, cps, db + ".certs")
    except NodeError:
        nd.close(); raise
    if any(h not in cfg_cps for h in cli_cps):          # kept for later runs: a checkpoint stays true
        cfg["checkpoints"] = CP.to_list({**cfg_cps, **cli_cps}); _jdump(cfg_p, cfg)
    window = CP.ws_window_blocks(nd.admission)           # V-080 / T-1: inside the unbonding delay
    wsm = ws_mode_setting(cfg, net, window) if window else None
    window_s = CP.ws_window_seconds(nd.admission, net.get("block_interval"))     # V-106: the clock check
    if window and window_s is None:
        print("NOTE: the unbonding period is too short for the weak-subjectivity clock check (under half an "
              "hour: a test network); only the peers' tip is checked")
    gnote = genesis_age_note(net, height=max([nd.height()] + list(cps)), trusting=window_s if wsm else None)
    if gnote: print(f"WARNING: {gnote}")                # T-2
    try:
        keep = history_setting(cfg, nd)
    except NodeError:
        nd.close(); raise
    host, port = cfg["listen"]
    tls = {"mode": "open", "cert": open(os.path.join(datadir, "tls.cert"), "rb").read(),
           "key": open(os.path.join(datadir, "tls.key"), "rb").read(), "network": net["network"],
           "allow_local_addrs": bool(cfg.get("allow_local_addrs")),
           # single-machine / LAN test network: each local address:port is its own peer group
           # (proto.peerbook.netgroup); nodes set up with --local before this setting existed get it too
           "local_groups": bool(cfg.get("local_groups", cfg.get("allow_local_addrs")))}
    if cfg.get("advertise"): tls["advertise"] = (cfg["advertise"], int(port))
    boot = [(s["host"], int(s["port"])) for s in net["seeds"] if s.get("id") != ident]
    tls["expect"] = seed_pins(net, ident)
    cv = ConsensusValidator(nd, me, pk, sk, nd.validator_set_at(nd.height() + 1), host, int(port), boot, reg,
                            tls=tls, block_interval=float(net["block_interval"]), disk_guard=guard,
                            min_fee_per_byte=mf, checkpoints=cps, ws_window=window, ws_mode=wsm, ws_window_s=window_s,
                            cert_retain=keep)
    status_p = os.path.join(datadir, "status.json"); t0 = time.monotonic()
    print("*** CAIRN NODE: pre-launch software; test-network CRN has NO value ***")
    print(f"network {net['network']}  chain {cid[:16]}…  node {ident}")
    ks = key_status(cv, nd)
    if me != ident:
        print(f"validator account {me}: " + ("this node's key is registered" if ks["key_matches"] else
              "WARNING: the chain has not registered this node's key for it; send `wallet setkey` from its wallet"))
    elif not ks["key_matches"]:
        print(f"WARNING: account {me} registered consensus key {ks['registered_key']}; this node holds its "
              "account key, which stops counting when that key takes effect")
    print(f"listening on {host}:{port}; height {nd.height()}; {len(boot)} seed(s)")
    print(f"minimum fee {mf} peb/byte ({suite_min_fee(reg, SUITE, mf):,} peb for a standard transaction)"
          if mf else "minimum fee: none (this node relays zero-fee transactions)")
    p = CP.passed(nd.height(), cps)
    print(f"checkpoints {len(cps)}" + (f"; newest passed {p[0]}:{p[1][:16]}…" if p else "")
          + (f"; weak-subjectivity window {window} blocks ({wsm})" if window else ""))
    print(history_text(keep, net.get("block_interval")))
    if unconfirmed:
        print(f"NOTE: no record of this node's blocks at checkpoint height(s) {unconfirmed[:5]}: cannot confirm them")

    async def reporter():
        last_log = 0.0
        while True:
            await asyncio.sleep(STATUS_EVERY)
            st = _status(cv, nd, me, net, t0)
            try: _jdump(status_p, st)
            except OSError: pass
            if time.monotonic() - last_log >= LOG_EVERY:
                last_log = time.monotonic()
                role = "validator" if st["validator"] else "full node"
                print(f"{st['utc']} height {st['height']} (final {st['finalized']}) peers {st['peers']} "
                      f"{role}{' SYNCING' if st['syncing'] else ''}", flush=True)

    async def main():
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, cv._stop_evt.set)
        rep = asyncio.create_task(reporter())
        try:
            await cv.serve(10 ** 9)
        finally:
            rep.cancel()

    try:
        asyncio.run(main())
    finally:
        st = _status(cv, nd, me, net, t0); st["stopped"] = True
        try: _jdump(status_p, st)
        except OSError: pass
        h = nd.height(); nd.close()
        ck = cv.halted == "checkpoint_conflict"
        print(f"stopped at height {h}" + ((" (checkpoint conflict: see the message above)" if ck else
                                          f" (storage halt: {cv.halted})") if cv.halted else ""), flush=True)
    return (5 if ck else 4) if cv.halted else 0


def cmd_status(datadir):
    p = os.path.join(datadir, "status.json")
    try:
        st = _jload(p)
    except (OSError, ValueError):
        print("no status yet: the node has not run, or has just started"); return 1
    age = time.time() - st.get("t", 0)
    running = not st.get("stopped") and age < 3 * STATUS_EVERY
    print(f"state          : {'RUNNING' if running else 'NOT RUNNING'} (status {int(age)} s old)")
    for k in ("network", "chain_id", "node", "software", "height", "block_time_utc", "median_time_past_utc",
              "finalized", "best_peer_height", "syncing",
              "peers", "inbound", "validator", "validators", "jailed_until", "halted", "chain_halted", "latest_block", "history",
              "checkpoints", "checkpoint_passed", "checkpoint_next",
              "validator_account", "registered_key", "key_in_force", "key_matches", "signed_height", "lock",
              "peer_versions"):
        print(f"{k:<15}: {st.get(k)}")
    rb = st.get("refused_block")
    if rb:                                                       # U-4: a stalled node says why
        print(f"{'REFUSED':<15}: finalized block {rb.get('height')} ({rb.get('via')}, {rb.get('utc')}): "
              f"{rb.get('reason')} -- the network may run other rules; check for a release (docs/UPGRADES.md)")
    fails = {k: st.get(k) for k in ("apply_fail", "sync_apply_fail", "prop_invalid", "hs_wrong_version") if st.get(k)}
    if fails: print(f"{'refusals':<15}: {fails}")
    ws = st.get("weak_subjectivity")
    if ws:
        note = ""
        if ws.get("state") == "stale":
            by = " by this computer's clock" if ws.get("stale_by") == "clock" else ""     # V-106
            note = (f" -- stale{by}, held at {ws['held_at']}: restart with a recent --checkpoint"
                    if ws.get("held_at") is not None
                    else f" -- WARNING: stale{by}; synced past the window without a recent checkpoint")
        win_s = f", {ws['window_seconds']} s" if ws.get("window_seconds") else ""
        print(f"{'weak subj.':<15}: {ws.get('state')} (window {ws.get('window')} blocks{win_s}, {ws.get('mode')}, "
              f"anchor {ws.get('anchor')}, tip seen {ws.get('tip_seen')}){note}")
    # ---- RC8 transport/time (wt/rc8-net): clock-skew signals, T-4 ----
    ck = st.get("clock")
    if ck:
        off = ck.get("proposal_offset_s")
        print(f"{'clock':<15}: proposals refused as early {ck.get('prop_future')}, blocks waited for "
              f"{ck.get('future_deferred')}, others' proposal times "
              + (f"{off:+.0f} s from this clock" if off is not None else "not seen yet")
              + (f" -- WARNING: {ck['warning']}" if ck.get("warning") else ""))
    # ---- end RC8 transport/time block ----
    return 0 if running else 1


def _opts(a, names):
    rest, o, it = [], {}, iter(a)
    for x in it:
        k, eq, v = x.partition("=")
        if k in names:
            v = v if eq else next(it, None)
            if v is None: raise NodeError(f"{k} needs a value")
            if k == "--checkpoint": o.setdefault("checkpoint", []).append(v)   # may be repeated
            else: o[k[2:]] = v
        elif x == "--local":
            o["local"] = True
        elif x.startswith("--"):
            raise NodeError(f"unknown option {x}")
        else:
            rest.append(x)
    return rest, o


def main(a):
    try:
        a, o = _opts(a, ("--key", "--port", "--advertise", "--host", "--checkpoint", "--validator"))
        if not a: print(__doc__); return 0
        c = a[0]
        if c == "init" and len(a) == 3:
            cmd_init(a[1], a[2], o.get("key"), int(o.get("port", 7200)), o.get("advertise"),
                     o.get("host", "0.0.0.0"), o.get("local", False), o.get("checkpoint"),
                     o.get("validator")); return 0
        if c == "run" and len(a) == 2: return cmd_run(a[1], o.get("checkpoint"))
        if c == "status" and len(a) == 2: return cmd_status(a[1])
        if c == "network-id" and len(a) == 2: return cmd_network_id(a[1])
        if c == "keygen" and len(a) == 2: cmd_keygen(a[1]); return 0
        print(__doc__); return 2
    except NodeError as e:
        print(f"error: {e}"); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
