"""
proto.cairn_node: run a Cairn node.

*** Pre-launch software. On a test network, CRN has NO value. ***

A node keeps a full copy of the chain, checks every block with the chain's own rules, relays
transactions, and serves history to nodes catching up. If its key holds stake in the validator set,
it also votes and proposes blocks. It connects over TLS 1.3 with the ML-DSA greeting (open mode).
Linux and macOS (on Windows, use WSL).

  python -m proto.cairn_node init <datadir> <network.json> [--validator ACCOUNT] [--port N] [--advertise HOST]
  python -m proto.cairn_node run <datadir>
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
network-id  prints the chain id a network file produces (for whoever publishes the file).
keygen    writes a new consensus key file (readable by its owner only) and prints its address, for the
          "consensus_keys" of a network file; then `init --key <key file> --validator ACCOUNT`.

The wallet accepts a node's datadir in place of node.db and then submits to that node:
  python -m proto.wallet balance my.keystore.json ~/cairn-node
  python -m proto.wallet send my.keystore.json ~/cairn-node <to> <amount> <fee>

network.json (published by the network's operator; every node of a network uses the same file):
  {"network": "cairn-testnet-1", "tag": "1", "chain_id": "<hex, from network-id>",
   "alloc": [["crn1…", balance, stake], ["crn1…", balance, stake, {"amount": a, "cliff": h1, "end": h2}], ...],
   "admission": {AdmissionParams fields},
   "consensus_keys": {"crn1<account>": "crn1<its consensus key>", ...},     (optional, genesis validators)
   "block_interval": 1.0, "seeds": [{"host": "203.0.113.5", "port": 7200, "id": "crn1…"}]}
"""
from __future__ import annotations
import asyncio, getpass, json, os, re, shutil, signal, sys, tempfile, time

from . import admission as adm
from . import diskguard as DG
from . import transport as T
from .admission import AdmissionParams
from .bft_net import ConsensusValidator, SOFTWARE_VERSION
from .crypto_core import SuiteRegistry, address, parse_address, address_of_record, AddressError, is_address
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
    seed's address could otherwise stand in for it and eclipse a new node)."""
    return {(s["host"], int(s["port"])): s["id"] for s in net.get("seeds", []) if s.get("id") and s.get("id") != me}


def load_network(path) -> dict:
    try:
        n = _jload(path)
    except (OSError, ValueError) as e:
        raise NodeError(f"cannot read network file {path}: {e}")
    for k in ("network", "alloc", "admission"):
        if k not in n: raise NodeError(f"network file lacks '{k}' (on-chain admission is required)")
    if not isinstance(n["network"], str) or not n["network"]: raise NodeError("network name must be a string")
    if "chain_id" in n and not (isinstance(n["chain_id"], str) and re.fullmatch(r"[0-9a-f]{16,128}", n["chain_id"])):
        raise NodeError("network file: chain_id must be the lowercase hex printed by `network-id`")
    try:
        AdmissionParams(**n["admission"]).validate()
        alloc, locks = [], []
        for e in n["alloc"]:
            if len(e) not in (3, 4): raise ValueError("alloc entries are [address, balance, stake(, lock)]")
            try: parse_address(e[0])
            except AddressError as ae: raise ValueError(f"alloc address {e[0]!r}: {ae}")
            if e[0] != e[0].lower():                 # V-082: an upper-case entry is an account no key spends
                raise ValueError(f"alloc address {e[0]!r}: write it in small letters")
            if not all(type(v) is int and v >= 0 for v in (e[1], e[2])):
                raise ValueError(f"alloc {e[0]!r}: balance and stake must be whole numbers of pebbles, 0 or more")
            alloc.append((str(e[0]), e[1], e[2]))
            if len(e) == 4:
                lk = e[3]
                if not isinstance(lk, dict) or set(lk) != {"amount", "cliff", "end"}:
                    raise ValueError("a lock is {\"amount\": pebbles, \"cliff\": height, \"end\": height}")
                if not all(isinstance(lk[k], int) and not isinstance(lk[k], bool) for k in lk):
                    raise ValueError("lock amount, cliff and end must be integers")
                locks.append((str(e[0]), lk["amount"], lk["cliff"], lk["end"]))
        for sd in n.get("seeds", []):
            try: parse_address(sd["id"])
            except AddressError as ae: raise ValueError(f"seed id {sd.get('id')!r}: {ae}")
        ck = n.get("consensus_keys", {})                 # V-094: genesis consensus keys
        if not isinstance(ck, dict): raise ValueError("consensus_keys is {account: consensus key address}")
        for a, k in ck.items():
            for x in (a, k):
                if not isinstance(x, str) or not is_address(x):
                    raise ValueError(f"consensus_keys: {x!r} is not an address in small letters")
    except (TypeError, ValueError, KeyError) as e:
        raise NodeError(f"invalid network file: {e}")
    n["alloc"] = alloc; n["locks"] = locks
    n.setdefault("tag", ""); n.setdefault("block_interval", 1.0); n.setdefault("seeds", [])
    return n


def open_chain(path, net) -> Node:
    """Open the chain database, creating the genesis state from the network file on first use."""
    total = sum(b + s for _a, b, s in net["alloc"])
    n = Node(path, {}, reg, policy=ScheduleGPolicy(total))
    try:
        n.genesis(net["alloc"], admission=AdmissionParams(**net["admission"]), tag=net["tag"],
                  locks=net.get("locks") or None, keys=net.get("consensus_keys") or None)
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
    try: return address_of_record(ks["suite"], pk, ks["address"]), pk, sk
    except AddressError: raise NodeError("node.keystore.json: the stored address does not belong to the stored key")


# ---------------------------------------------------------------------------------- commands
def write_pub(datadir, ident, pk):
    """<datadir>/node.pub.json: the node key's public part, for `wallet setkey` (V-094). Public."""
    p = os.path.join(datadir, "node.pub.json")
    if not os.path.exists(p):
        _jdump(p, {"address": ident, "suite": SUITE, "pubkey": pk.hex()})


def cmd_init(datadir, network_file, key=None, port=7200, advertise=None, host="0.0.0.0", local=False,
             validator=None):
    net = load_network(network_file)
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
    os.makedirs(datadir, exist_ok=True)
    try: os.chmod(datadir, 0o700)
    except OSError: pass
    if key:
        k = _jload(key)
        if "enc_sk" in k:
            if validator:
                raise NodeError("--validator gives the node its own consensus key; it never takes a wallet "
                                "keystore. Leave out --key, or give a key file from `keygen`")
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
    _jdump(os.path.join(datadir, "config.json"), cfg)
    print(f"node directory : {datadir}")
    print(f"network        : {net['network']}")
    print(f"chain id       : {cid}")
    print("                 compare it with the chain ID the network publishes (its website, for example)")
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


def cmd_network_id(network_file):
    net = load_network(network_file)
    cid = chain_id_of(net)
    print(cid)
    if net.get("chain_id") and net["chain_id"] != cid:
        print(f"NOTE: the file states chain_id {net['chain_id']}, which does not match"); return 1
    return 0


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
    h = nd.height()
    return {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "t": time.time(), "pid": os.getpid(),
            "network": net["network"], "chain_id": _cid(nd), "node": cv.ident, "software": SOFTWARE_VERSION,
            "height": h, "finalized": nd.finalized_height(), "best_peer_height": cv._max_peer_h,
            "syncing": bool(getattr(cv, "syncing", False)), "peers": len(cv.peers),
            "inbound": sum(1 for (_w, q) in list(cv.peers.values()) if getattr(q, "inbound", False)),
            "validator": me in cv.stakes, "validators": len(cv.stakes),
            "jailed_until": (adm.jail_info(nd.state, me)[0] or None),
            "halted": cv.halted, "uptime_s": int(time.monotonic() - t0),
            "min_fee_per_byte": cv.mempool.min_fee_per_byte, **key_status(cv, nd)}


def cmd_run(datadir):
    cfg = _jload(os.path.join(datadir, "config.json"))
    mf = min_fee_setting(cfg)
    net = load_network(os.path.join(datadir, "network.json"))
    ident, pk, sk = load_key(datadir)
    me = cfg.get("validator") or ident                   # V-094: the account this node validates for
    if os.path.exists(os.path.join(datadir, "node.key")):
        try: write_pub(datadir, ident, pk)               # node directories made before node.pub.json
        except OSError: pass
    if not is_address(me):
        raise NodeError('config.json: "validator" must be the validator account\'s address')
    db = os.path.join(datadir, DB)
    guard = DG.DiskGuard({"data": datadir}, footprint=[db, db + ".certs", db + ".votes"],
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
                            min_fee_per_byte=mf)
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
        print(f"stopped at height {h}" + (f" (storage halt: {cv.halted})" if cv.halted else ""), flush=True)
    return 4 if cv.halted else 0


def cmd_status(datadir):
    p = os.path.join(datadir, "status.json")
    try:
        st = _jload(p)
    except (OSError, ValueError):
        print("no status yet: the node has not run, or has just started"); return 1
    age = time.time() - st.get("t", 0)
    running = not st.get("stopped") and age < 3 * STATUS_EVERY
    print(f"state          : {'RUNNING' if running else 'NOT RUNNING'} (status {int(age)} s old)")
    for k in ("network", "chain_id", "node", "software", "height", "finalized", "best_peer_height", "syncing",
              "peers", "inbound", "validator", "validators", "jailed_until", "halted",
              "validator_account", "registered_key", "key_in_force", "key_matches"):
        print(f"{k:<15}: {st.get(k)}")
    return 0 if running else 1


def _opts(a, names):
    rest, o, it = [], {}, iter(a)
    for x in it:
        k, eq, v = x.partition("=")
        if k in names:
            v = v if eq else next(it, None)
            if v is None: raise NodeError(f"{k} needs a value")
            o[k[2:]] = v
        elif x == "--local":
            o["local"] = True
        elif x.startswith("--"):
            raise NodeError(f"unknown option {x}")
        else:
            rest.append(x)
    return rest, o


def main(a):
    try:
        a, o = _opts(a, ("--key", "--port", "--advertise", "--host", "--validator"))
        if not a: print(__doc__); return 0
        c = a[0]
        if c == "init" and len(a) == 3:
            cmd_init(a[1], a[2], o.get("key"), int(o.get("port", 7200)), o.get("advertise"),
                     o.get("host", "0.0.0.0"), o.get("local", False), o.get("validator")); return 0
        if c == "run" and len(a) == 2: return cmd_run(a[1])
        if c == "status" and len(a) == 2: return cmd_status(a[1])
        if c == "network-id" and len(a) == 2: return cmd_network_id(a[1])
        if c == "keygen" and len(a) == 2: cmd_keygen(a[1]); return 0
        print(__doc__); return 2
    except NodeError as e:
        print(f"error: {e}"); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
