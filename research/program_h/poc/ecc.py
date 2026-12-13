"""
H-C PoC: Epoch Checkpoint Certificates (ECC) under a second, hash-only assumption, versus retaining
per-block ML-DSA finality certificates forever.

EXPERIMENTAL / TEST-ONLY KEYS / SYNTHETIC DATA / NOT INTEGRATED.

Checkpoint statement (one per epoch):
    K_e = H("cairn-ecc-v0", e, height_e, state_root_e, supply_e, vset_root_e, K_{e-1})
Certificate: SLH-DSA signatures on K_e by a set of validators holding > 2/3 of the stake of the
validator set committed in K_{e-1} (chain of custody from genesis; no ML-DSA anywhere).

MEASURED here: sizes, per-signature sign/verify time, end-to-end verification of an actual chain of
checkpoints, and per-block ML-DSA certificate size/verify time for the baseline.
EXTRAPOLATED (linear, labelled as such): 1/10/100-year totals from the measured per-unit numbers.
"""
from __future__ import annotations
import hashlib, json, platform, statistics, sys, time

from pqcrypto.sign import ml_dsa_44 as MLDSA
from pqcrypto.sign import slh_dsa_sha2_128s as SLH_S
from pqcrypto.sign import slh_dsa_sha2_128f as SLH_F

BLOCK_S = 3.0                                   # cairn/node.py BLOCK_INTERVAL_SEC
BLOCKS_PER_YEAR = int(365 * 24 * 3600 / BLOCK_S)


def H(*parts) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        h.update(len(b).to_bytes(4, "big")); h.update(b)
    return h.digest()


def ok(mod, pk, msg, sig):
    try: return mod.verify(pk, msg, sig) is not False
    except Exception: return False


def quorum(n):                                   # strict > 2/3 of equal stake
    return (2 * n) // 3 + 1


def vset_root(pks):
    return H("vset", *sorted(pks))


def build_chain(slh, keys, epochs):
    """Honest checkpoint chain; returns list of (K_e, statement, cert) and per-sign timings."""
    n = len(keys); q = quorum(n); pks = [k[0] for k in keys]
    prev = H("genesis"); chain = []; sign_t = []
    for e in range(1, epochs + 1):
        st = {"e": e, "height": e * 28_800, "root": H("state", e).hex(), "supply": 10 ** 15 + e,
              "vset": vset_root(pks).hex(), "prev": prev.hex()}
        K = H("cairn-ecc-v0", st["e"], st["height"], st["root"], st["supply"], st["vset"], prev)
        cert = []
        for i in range(q):
            t0 = time.perf_counter(); s = slh.sign(keys[i][1], K); sign_t.append(time.perf_counter() - t0)
            cert.append((i, s))
        chain.append((K, st, cert)); prev = K
    return chain, sign_t


def verify_chain(slh, pks, chain):
    """Cold-start verification from genesis: recompute each K_e, check vset continuity and > 2/3
    valid SLH signatures from the committed set. Returns True/False."""
    prev = H("genesis"); vroot = vset_root(pks); q = quorum(len(pks))
    for K, st, cert in chain:
        if st["prev"] != prev.hex() or st["vset"] != vroot.hex(): return False
        if H("cairn-ecc-v0", st["e"], st["height"], st["root"], st["supply"], st["vset"], prev) != K: return False
        good = {i for i, s in cert if 0 <= i < len(pks) and ok(slh, pks[i], K, s)}
        if len(good) < q: return False
        prev = K
    return True


def baseline(n, blocks):
    """Per-block ML-DSA finality certificates: q signatures per block (binary, no pk, no hex)."""
    keys = [MLDSA.keygen() for _ in range(n)]; q = quorum(n)
    certs = []
    for b in range(blocks):
        m = H("precommit", b)
        certs.append((m, [(i, MLDSA.sign(keys[i][1], m)) for i in range(q)]))
    t0 = time.perf_counter()
    good = all(ok(MLDSA, keys[i][0], m, s) for m, c in certs for i, s in c)
    vt = time.perf_counter() - t0
    assert good
    per_block_bytes = 1 + q * (2 + MLDSA.SIGNATURE_SIZE)          # bitmap-ish + (idx, sig)
    hexjson_per_block = 38_249                                     # MEASURED in Part I (N=7, kernfault)
    return {"n": n, "quorum": q, "blocks_verified": blocks,
            "verify_s_total": round(vt, 3), "verify_ms_per_block": round(vt / blocks * 1e3, 3),
            "bytes_per_block_binary": per_block_bytes,
            "EXTRAPOLATED_bytes_per_year_binary": per_block_bytes * BLOCKS_PER_YEAR,
            "EXTRAPOLATED_verify_hours_per_year": round(vt / blocks * BLOCKS_PER_YEAR / 3600, 2),
            "reference_hexjson_bytes_per_block_measured_N7": hexjson_per_block if n == 7 else None}


def run_ecc(slh, name, n, epochs):
    keys = [slh.keygen() for _ in range(n)]; pks = [k[0] for k in keys]
    t0 = time.perf_counter(); chain, sign_t = build_chain(slh, keys, epochs); bt = time.perf_counter() - t0
    t0 = time.perf_counter(); good = verify_chain(slh, pks, chain); vt = time.perf_counter() - t0
    assert good, "honest chain must verify"
    # tamper checks (must all be rejected)
    K, st, cert = chain[len(chain) // 2]
    bad_supply = list(chain); st2 = dict(st, supply=st["supply"] + 1); bad_supply[len(chain) // 2] = (K, st2, cert)
    bad_sig = list(chain); bad_sig[len(chain) // 2] = (K, st, [(i, bytes(len(s))) for i, s in cert])
    short = list(chain); short[len(chain) // 2] = (K, st, cert[:-1])
    rejects = {"tampered_supply": not verify_chain(slh, pks, bad_supply),
               "zeroed_signatures": not verify_chain(slh, pks, bad_sig),
               "sub_quorum": not verify_chain(slh, pks, short)}
    q = quorum(n); cert_bytes = 32 + 8 * 4 + 32 + q * (2 + slh.SIGNATURE_SIZE)   # K, fields, prev, sigs
    per_ckpt_verify = vt / epochs
    return {"scheme": name, "n": n, "quorum": q, "epochs_built_and_verified": epochs,
            "sig_bytes": slh.SIGNATURE_SIZE, "cert_bytes_per_epoch": cert_bytes,
            "sign_ms_median": round(statistics.median(sign_t) * 1e3, 1),
            "verify_ms_per_checkpoint": round(per_ckpt_verify * 1e3, 2),
            "build_s": round(bt, 2), "verify_s": round(vt, 3), "rejects": rejects,
            "EXTRAPOLATED_daily_epochs": {f"{y}y": {"bytes": cert_bytes * 365 * y,
                                                    "cold_verify_s": round(per_ckpt_verify * 365 * y, 1)}
                                          for y in (1, 10, 100)}}


if __name__ == "__main__":
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0],
                      "lib": "pqcrypto (PQClean)", "block_interval_s": BLOCK_S,
                      "note": "EXTRAPOLATED_* fields are linear extrapolations of measured per-unit costs"}))
    for n in (4, 7, 21):
        print(json.dumps({"baseline_per_block_MLDSA44": baseline(n, 2000)}), flush=True)
        print(json.dumps(run_ecc(SLH_S, "SLH-DSA-SHA2-128s", n, 12 if n <= 7 else 4)), flush=True)
        print(json.dumps(run_ecc(SLH_F, "SLH-DSA-SHA2-128f", n, 12 if n <= 7 else 4)), flush=True)
