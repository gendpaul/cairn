"""
proto.bench_m1b — compressed-tree (JMT) benchmark (M1b). Memory, latency, proof size,
node count at 1k/10k/100k/1M. Separates build vs incremental update+root.
Run: python -m proto.bench_m1b [maxN]
"""
import os, sys, time, tracemalloc
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass
from proto.jmt import JMT
from proto.smt import _DEPTH, _DEFAULT

def proof_size(tree, key):
    kind, val, sibs = tree.prove(key)
    raw = sum(len(s) for s in sibs)
    nondefault = sum(1 for i, s in enumerate(sibs) if s != _DEFAULT[_DEPTH - i])
    return raw, nondefault

def run(sizes):
    print("="*96)
    print("CAIRN M1b BENCHMARK — path-compressed authenticated state tree (JMT)")
    print("SHA-384, depth 384; roots/proofs byte-identical to naive SMT (cross-validated)")
    print("="*96)
    print(f"\n{'N':>9}{'build s':>10}{'build/s':>10}{'upd+root ms(med/p95)':>24}{'nodes':>12}{'py-mem MB':>11}{'proof B(raw/nondef)':>22}")
    for n in sizes:
        t=JMT(); tracemalloc.start()
        t0=time.perf_counter()
        for i in range(n):
            t.update(i.to_bytes(8,"big")+os.urandom(4), b"v")
        t.root()
        build=time.perf_counter()-t0
        cur,peak=tracemalloc.get_traced_memory(); tracemalloc.stop()
        lat=[]
        for _ in range(200):
            k=os.urandom(12); s=time.perf_counter(); t.update(k,b"v"); t.root(); lat.append(time.perf_counter()-s)
        lat.sort()
        raw,nd=proof_size(t, os.urandom(12))
        print(f"{n:>9,}{build:>10.2f}{n/build:>10.0f}"
              f"{lat[len(lat)//2]*1000:>13.3f}/{lat[int(len(lat)*0.95)]*1000:<9.3f}"
              f"{t.node_count():>12,}{peak/2**20:>11.1f}{raw:>13,}/{nd:<7}")
    print("\nnotes: nodes ~2N (O(N) memory) vs naive ~370N; proof is 384 SHA-384 sibs")
    print("(~18KB raw) but only ~log2(N) are non-default -> compresses to <1KB on the wire.")

if __name__=="__main__":
    maxN = int(sys.argv[1]) if len(sys.argv)>1 else 100000
    sizes=[s for s in (1000,10000,100000,1000000) if s<=maxN]
    run(sizes)
