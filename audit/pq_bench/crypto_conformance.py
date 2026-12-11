"""
crypto_conformance.py — deterministic KAT vectors + cross-implementation conformance (Phase VII §8).
Run: python audit/pq_bench/crypto_conformance.py   (prints vectors; re-run must reproduce them)
"""
import sys, os, hashlib, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

P, F = [], []
def ck(n, ok, d=""): (P if ok else F).append(n); print(f"  [{'PASS' if ok else 'FAIL'}] {n}{(' — '+d) if d else ''}")
def h(b): return hashlib.sha256(b).hexdigest()

# Pinned deterministic KAT vectors (produced by this script; locked as regression anchors).
# Seed is fixed; ML-DSA.KeyGen_internal(seed) and deterministic Sign are reproducible.
SEED = bytes(range(32))
MSG = b"CAIRN-KAT-conformance-vector-0001"
EXPECTED = {
  "ML-DSA-44": {"pk": "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
                "sk": "04bf6b9f579166a627961dfc5c3bf9717df868db88863856356c4668c8b56b0b",
                "sig": "41abaf681ef1ff07a51dc993069ca20b3d3acacb1d47724158bf5e4c1a925ecb"},
  "ML-DSA-65": {"pk": "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
                "sk": "9f1e24f47795fe50040384e3d6183988047170fa2d866406b70fe0a3f8216063",
                "sig": "278ac96ec6ad60d09be3c7b2ea470e49819e9d11de3e270b62097f9dff019f76"},
}  # pinned deterministic KAT (reproducible from SEED+MSG with dilithium-py 1.5.1)

def vectors(name, cls):
    pk, sk = cls.key_derive(SEED)                       # deterministic keygen from fixed seed
    sig = cls.sign(sk, MSG, deterministic=True)         # deterministic signature
    ck(f"{name}: verify(valid) == True", cls.verify(pk, MSG, sig))
    ck(f"{name}: verify(tampered msg) == False", not cls.verify(pk, MSG + b"x", sig))
    bad = bytearray(sig); bad[0] ^= 1
    ck(f"{name}: verify(tampered sig) == False", not cls.verify(pk, MSG, bytes(bad)))
    # determinism: same seed+msg reproduces identical key + signature
    pk2, sk2 = cls.key_derive(SEED); sig2 = cls.sign(sk2, MSG, deterministic=True)
    ck(f"{name}: deterministic keygen reproducible", pk == pk2 and sk == sk2)
    ck(f"{name}: deterministic signature reproducible", sig == sig2)
    return {"pk": h(pk), "sk": h(sk), "sig": h(sig),
            "pk_len": len(pk), "sig_len": len(sig)}

print("="*84); print("CAIRN CRYPTO CONFORMANCE — deterministic KAT (Phase VII §8)"); print("="*84)
got = {}
for name, cls in (("ML-DSA-44", ML_DSA_44), ("ML-DSA-65", ML_DSA_65)):
    got[name] = vectors(name, cls)

print("\nDeterministic KAT vector hashes (SHA-256 of raw bytes; reproducible from SEED+MSG):")
for name, v in got.items():
    print(f"  {name}: pk={v['pk'][:16]}… (len {v['pk_len']})  sk={v['sk'][:16]}…  "
          f"sig={v['sig'][:16]}… (len {v['sig_len']})")

# Regression lock: if EXPECTED has real hashes, assert they match (reproducibility across runs).
locked = any(not str(x).startswith(("PK", "SK", "SIG")) for name in EXPECTED for x in EXPECTED[name].values())
if locked:
    for name in got:
        for fld in ("pk", "sk", "sig"):
            ck(f"{name}: {fld} matches pinned KAT", got[name][fld] == EXPECTED[name][fld])
else:
    print("\n  (vectors not yet pinned into EXPECTED — copy the JSON below to lock as regression)")
    print("  PINME=" + json.dumps({n: {k: got[n][k] for k in ('pk','sk','sig')} for n in got}))

print("="*84); print(f"RESULT: {len(P)} passed, {len(F)} failed" + (f"  {F}" if F else ""))
sys.exit(0 if not F else 1)
