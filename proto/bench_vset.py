"""
proto.bench_vset — cost of the validator-set history with mainnet-length windows.

Set-level simulation, no consensus: 100 validators with consensus keys, epoch 100, 5 s blocks, a
21-day unbonding delay (362,880 blocks) and the evidence window as long as it allows. Every epoch one
validator's stake changes and one validator rotates its consensus key, so every epoch schedules a new
set and a new key map (the worst case). Prints, at the given epochs, the bytes end_block wrote to the
state, the bytes added to the node's history, and the time of end_block and of the lookups.

Run: python -m proto.bench_vset EPOCHS [REPORT_AT ...]     e.g. python -m proto.bench_vset 4000 1 100 4000
"""
import hashlib, json, os, random, sys, tempfile, time
from . import admission as adm, codec
from .admission import AdmissionParams
from .crypto_core import address_from_hash
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node

UD = 21 * 86_400 // 5
P = AdmissionParams(epoch=100, delay=2, min_bond=1_000 * PEB, max_validators=100, unbond_delay=UD,
                    evidence_max_age=UD - 100 - 2, max_candidates=400)


def _addr(i, salt=b"v"):
    return address_from_hash(SUITE, hashlib.sha384(salt + str(i).encode()).digest()[:32])


def main(n_ep: int, points):
    rnd = random.Random(7)
    vals = [_addr(i) for i in range(100)]
    alloc = [(v, 0, (10_000 + rnd.randrange(5_000)) * PEB) for v in vals]
    d = tempfile.mkdtemp()
    n = Node(os.path.join(d, "c.db"), {}, policy=ScheduleGPolicy(sum(s for _, _, s in alloc)))
    n.genesis(alloc, admission=P, keys={v: _addr(i, b"k0") for i, v in enumerate(vals)})
    st = n.state
    for e in range(1, n_ep + 1):
        h = e * P.epoch
        v = vals[rnd.randrange(100)]; a = st._get_acct(v); a["stake"] += PEB; st._put_acct(v, a)
        k = vals[rnd.randrange(100)]
        st._w(adm.K_CKEY + k.encode(), codec.encode(_addr(e, b"k" + k.encode())))
        st.drain_dirty()
        t0 = time.perf_counter(); adm.end_block(st, h, P); t1 = time.perf_counter()
        root = st.root()
        trie_bytes = sum(len(x) + len(y) for x, y in st._dirty.items())
        hist, khist = n._mirror_history()
        node_bytes = sum(len(codec.encode(x[1])) for x in (hist or []) + (khist or []))
        t2 = time.perf_counter(); n._commit_block(h, root, hist, False, khist); t3 = time.perf_counter()
        if e in points:
            qs = [rnd.randrange(max(1, h - P.evidence_max_age), h + 1) for _ in range(50)]
            def per(f):
                t = time.perf_counter()
                for q in qs: f(q)
                return round((time.perf_counter() - t) * 1e3 / len(qs), 3)
            print(json.dumps({
                "epochs": e, "height": h, "state_bytes_written": trie_bytes, "node_history_bytes": node_bytes,
                "end_block_ms": round((t1 - t0) * 1e3, 2), "commit_ms": round((t3 - t2) * 1e3, 2),
                "set_at_ms": per(lambda q: adm.set_at(st, q)), "keys_at_ms": per(lambda q: adm.keys_at(st, q)),
                "validator_set_at_ms": per(n.validator_set_at), "consensus_keys_at_ms": per(n.consensus_keys_at),
                "live_sets": len(adm.schedule(st)) if e == max(points) else None}), flush=True)
    n.close()


if __name__ == "__main__":
    ne = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    main(ne, {int(x) for x in sys.argv[2:]} or {1, ne})
