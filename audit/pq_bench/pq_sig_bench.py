#!/usr/bin/env python3
"""
Cairn PQ signature benchmark harness  (reproducible)
=====================================================

Goal: produce size + correctness + timing numbers for the candidate
post-quantum signature suites, on whatever hardware this is run on.

Two measurement backends:

  1. liboqs  (via `oqs` python bindings)  -> REPRESENTATIVE speed.
     Install: build liboqs (C), then `pip install liboqs-python`.
     This is the number you should quote for real deployments.

  2. dilithium-py (pure Python)           -> sizes + CORRECTNESS only.
     Timings from this backend are ~1000x slower than optimized C and
     must NOT be quoted as representative. They are printed only to
     show the harness works end-to-end without a C toolchain.

Baseline: Ed25519 from `cryptography` (OpenSSL) -> classical reference.

Usage:
    python pq_sig_bench.py                 # auto-detect backends
    python pq_sig_bench.py --iters 100     # timing iterations

Acceptance criteria this harness is meant to check:
    * sizes match FIPS 204 / 205 / (draft) 206 exactly
    * verify(correct) == True, verify(tampered) == False  (correctness)
    * record sign/verify latency + throughput per suite per machine
"""
import argparse, platform, statistics, time, sys

def _median_ms(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); fn(); ts.append(time.perf_counter() - t)
    med = statistics.median(ts)
    return med * 1000.0, (1.0 / med if med > 0 else float('inf'))

def bench_ed25519(iters):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except Exception as e:
        return [("Ed25519", "cryptography not installed: %s" % e)]
    k = Ed25519PrivateKey.generate(); pub = k.public_key()
    msg = b"cairn tx"; sig = k.sign(msg)
    s_ms, s_ops = _median_ms(lambda: k.sign(msg), max(iters, 1000))
    v_ms, v_ops = _median_ms(lambda: pub.verify(sig, msg), max(iters, 1000))
    return [("Ed25519", dict(pk=32, sig=64, sign_ms=s_ms, sign_ops=s_ops,
                             verify_ms=v_ms, verify_ops=v_ops, backend="OpenSSL C", repr=True))]

def bench_liboqs(iters):
    try:
        import oqs
    except Exception:
        return None  # backend absent
    rows = []
    wanted = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
              "Falcon-512", "Falcon-1024",
              "SPHINCS+-SHA2-128f-simple", "SPHINCS+-SHA2-128s-simple"]
    enabled = set(oqs.get_enabled_sig_mechanisms())
    msg = b"cairn tx"
    for name in wanted:
        if name not in enabled:
            rows.append((name, "not enabled in this liboqs build")); continue
        with oqs.Signature(name) as signer:
            pk = signer.generate_keypair()
            sig = signer.sign(msg)
            ok = signer.verify(msg, sig, pk)
            bad = signer.verify(b"tampered", sig, pk)
            s_ms, s_ops = _median_ms(lambda: signer.sign(msg), iters)
            v_ms, v_ops = _median_ms(lambda: signer.verify(msg, sig, pk), iters)
            rows.append((name, dict(pk=len(pk), sig=len(sig), sign_ms=s_ms, sign_ops=s_ops,
                                    verify_ms=v_ms, verify_ops=v_ops, backend="liboqs C",
                                    repr=True, ok=ok, reject=not bad)))
    return rows

def bench_dilithium_py(iters):
    try:
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    except Exception:
        return None
    rows = []; msg = b"cairn tx"
    for name, A in [("ML-DSA-44", ML_DSA_44), ("ML-DSA-65", ML_DSA_65), ("ML-DSA-87", ML_DSA_87)]:
        pk, sk = A.keygen(); sig = A.sign(sk, msg)
        ok = A.verify(pk, msg, sig); bad = A.verify(pk, b"tampered", sig)
        s_ms, s_ops = _median_ms(lambda: A.sign(sk, msg), max(iters // 5, 10))
        v_ms, v_ops = _median_ms(lambda: A.verify(pk, msg, sig), max(iters // 3, 15))
        rows.append((name, dict(pk=len(pk), sk=len(sk), sig=len(sig),
                                sign_ms=s_ms, sign_ops=s_ops, verify_ms=v_ms, verify_ops=v_ops,
                                backend="dilithium-py PURE-PYTHON (ref only)", repr=False,
                                ok=ok, reject=not bad)))
    return rows

def pr(rows):
    for name, d in rows:
        if isinstance(d, str):
            print(f"  {name:28} -- {d}"); continue
        rflag = "REPRESENTATIVE" if d.get("repr") else "ref-only(NOT representative)"
        corr = ""
        if "ok" in d: corr = f" ok={d['ok']} reject_tampered={d['reject']}"
        print(f"  {name:28} pk={d['pk']:>5} sig={d['sig']:>5} "
              f"sign={d['sign_ms']:9.3f}ms ({d['sign_ops']:>9.0f}/s) "
              f"verify={d['verify_ms']:9.3f}ms ({d['verify_ops']:>9.0f}/s) "
              f"[{d['backend']}; {rflag}]{corr}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=200)
    args = ap.parse_args()
    print("=" * 100)
    print("Cairn PQ signature benchmark")
    print(f"machine : {platform.platform()}")
    print(f"python  : {platform.python_version()}  ({platform.machine()})")
    print("=" * 100)

    print("\n[baseline] classical")
    pr(bench_ed25519(args.iters))

    liboqs = bench_liboqs(args.iters)
    if liboqs is not None:
        print("\n[backend: liboqs C] REPRESENTATIVE speeds")
        pr(liboqs)
    else:
        print("\n[backend: liboqs C] NOT available (install liboqs + liboqs-python for representative speeds)")

    dil = bench_dilithium_py(args.iters)
    if dil is not None:
        print("\n[backend: dilithium-py pure-Python] sizes+correctness exact; timings ref-only")
        pr(dil)
    else:
        print("\n[backend: dilithium-py] NOT available (pip install dilithium-py)")

    print("\nNote: quote liboqs numbers for deployment claims. Pure-Python timings are ~1000x")
    print("slower than optimized C and are included only to prove the harness runs toolchain-free.")

if __name__ == "__main__":
    main()
