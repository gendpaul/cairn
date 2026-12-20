"""
proto.bench_m2 — PQ signature benchmark + timing-variability EVIDENCE (M2).
Measures ML-DSA-44/65 + SLH-DSA-128s keygen/sign/verify (percentiles, sizes,
throughput) and a crude data-dependent-timing probe. Backend: pqcrypto 1.0.0 (Rust, backbone-ml-dsa) --
the library Cairn used before V-018; kept to measure it. Release code now uses liboqs (proto/bench.py).
Run:  python -m proto.bench_m2
"""
import sys, time, statistics, platform, os
try: sys.stdout.reconfigure(line_buffering=True)
except Exception: pass
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, slh_dsa_sha2_128s

def pctile(xs, p):
    xs = sorted(xs); return xs[min(len(xs)-1, int(p/100*len(xs)))]

def bench(mod, name, n_sign, n_keygen=None):
    n_keygen = n_keygen or min(n_sign, 50)
    kg = []
    for _ in range(n_keygen):
        t=time.perf_counter(); pk,sk=mod.keygen(); kg.append(time.perf_counter()-t)
    pk, sk = mod.keygen()
    msgs = [os.urandom(100) for _ in range(n_sign)]
    sg=[]; sigs=[]
    for m in msgs:
        t=time.perf_counter(); s=mod.sign(sk,m); sg.append(time.perf_counter()-t); sigs.append(s)
    vf=[]
    for m,s in zip(msgs,sigs):
        t=time.perf_counter(); mod.verify(pk,m,s); vf.append(time.perf_counter()-t)
    def ms(xs): return (statistics.median(xs)*1000, pctile(xs,95)*1000, pctile(xs,99)*1000)
    print(f"\n{name}  (pk={mod.PUBLIC_KEY_SIZE} sk={mod.SECRET_KEY_SIZE} sig={mod.SIGNATURE_SIZE} bytes)")
    for label, xs in (("keygen",kg),("sign",sg),("verify",vf)):
        med,p95,p99 = ms(xs)
        extra = f"  -> {1/statistics.median(xs):,.0f}/s" if label!="keygen" else ""
        print(f"  {label:7} median={med:9.4f}ms  p95={p95:9.4f}ms  p99={p99:9.4f}ms{extra}")
    return sg, vf, (pk, sk, mod)

def timing_probe(pk, sk, mod, name):
    """Constant-time EVIDENCE (not proof): sign-time spread across many random msgs."""
    xs=[]
    for _ in range(300):
        m=os.urandom(100); t=time.perf_counter(); mod.sign(sk,m); xs.append(time.perf_counter()-t)
    med=statistics.median(xs); mad=statistics.median([abs(x-med) for x in xs])
    print(f"  {name}: sign median={med*1000:.4f}ms  MAD={mad*1000:.4f}ms  "
          f"spread(p99-p1)={(pctile(xs,99)-pctile(xs,1))*1000:.4f}ms")

def main():
    print("="*96)
    print("CAIRN M2 CRYPTO BENCHMARK — pqcrypto 1.0.0 (Rust, backbone-ml-dsa)")
    print(f"machine: {platform.platform()} {platform.machine()} ({platform.processor()})")
    print("NOTE: reference-C, NOT AVX2-optimized. An optimized (liboqs/AVX2) backend would be faster.")
    print("="*96)
    _,_,a = bench(ml_dsa_44, "ML-DSA-44 (consensus/tx default)", 300)
    _,_,b = bench(ml_dsa_65, "ML-DSA-65 (higher margin)", 300)
    _,_,c = bench(slh_dsa_sha2_128s, "SLH-DSA-SHA2-128s (hash-based fallback)", 20, n_keygen=10)
    print("\n[timing-variability EVIDENCE — NOT a constant-time proof]")
    timing_probe(*a, "ML-DSA-44")
    timing_probe(*b, "ML-DSA-65")
    print("\nInterpretation: verify is the consensus hot-path cost; ML-DSA verify is sub-ms.")
    print("SLH-DSA sign is ~100s of ms (break-glass only). Timing spread is EVIDENCE, not proof.")

if __name__ == "__main__":
    main()
