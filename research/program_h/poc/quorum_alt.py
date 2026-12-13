"""
Alternatives to compact quorum certificates for Cairn (Program H, H5 follow-up).

EXPERIMENTAL / TEST-ONLY / NOT INTEGRATED.

1. compact_model   : expected size of a Micali et al. (IEEE S&P 2021) compact certificate as a function
                     of n, from the exact reveal count numReveals = ceil((k+q)/log2(sW/pW)) and a
                     Monte-Carlo of the coin -> distinct-signer map and of the Merkle multiproof; checked
                     against the MEASURED poc_compact_cert sizes; crossover n* vs plain concatenation.
2. committee       : exact hypergeometric failure probability of a uniformly sampled committee, and the
                     smallest committee meeting 2^-40 / 2^-64 / 2^-128, under Cairn's f < n/3 and weaker f.
3. schemes         : MEASURED sizes and sign/verify times of every signature scheme available here
                     (ML-DSA-44/65/87, SLH-DSA SHA2/SHAKE variants). Falcon is NOT available in this
                     environment; its size is quoted from its specification, labelled SPEC.
4. amortised       : per-block authentication bytes when out-of-window per-block certificates are replaced
                     by one epoch re-certification of the epoch's block-id Merkle root (inputs MEASURED).
"""
from __future__ import annotations
import json, math, os, platform, random, statistics, sys, time

SIG44, PK44 = 2420, 1312
H_LEN = 32


def multiproof_len(idxs, depth):
    known = set(idxs); cnt = 0
    for _ in range(depth):
        nxt = set()
        for i in known:
            if (i ^ 1) not in known: cnt += 1
            nxt.add(i // 2)
        known = nxt
    return cnt


def compact_size(n, frac, sig, lam=128, q=64, trials=20, seed=1):
    """Equal stake. Returns expected compact bytes (full-node variant, same encoding as compact_cert.py)
    and the plain-concatenation bytes."""
    rng = random.Random(seed)
    s = max(1, round(frac * n)); pW = (2 * n) // 3 + 1
    if s < pW: return None
    depth = max(1, math.ceil(math.log2(n)))
    plain = (n + 7) // 8 + pW * sig
    if s == pW:
        k = s; mp = multiproof_len(range(k), depth)
        return {"r": 0, "distinct": k, "compact": 42 + k * (10 + sig) + mp * 34, "plain": plain}
    r = math.ceil((lam + q) / math.log2(s / pW))
    sizes, dist = [], []
    for _ in range(trials):
        signers = rng.sample(range(n), s)
        chosen = {signers[rng.randrange(s)] for _ in range(r)}
        mp = multiproof_len(chosen, depth)
        sizes.append(42 + len(chosen) * (10 + sig) + mp * 34); dist.append(len(chosen))
    return {"r": r, "distinct": statistics.mean(dist), "compact": statistics.mean(sizes), "plain": plain,
            "distinct_analytic": round(s * (1 - (1 - 1 / s) ** r), 1)}


def compact_model():
    out = []
    measured = {}
    path = os.path.join(os.path.dirname(__file__), "..", "results", "poc_compact_cert_2026-12-12.jsonl")
    if os.path.exists(path):
        for line in open(path):
            d = json.loads(line)
            if d.get("dist") == "equal": measured[(d["n"], d["frac_sign"])] = d
    for (n, frac), d in sorted(measured.items()):
        m = compact_size(n, frac, SIG44)
        out.append({"check": "model_vs_measured", "n": n, "frac": frac, "model_compact": round(m["compact"]),
                    "measured_compact": d["compact_bytes_full"], "model_distinct": m["distinct"],
                    "measured_distinct": d["distinct_revealed"], "plain": m["plain"],
                    "measured_plain": d["naive_bytes_full"]})
    sigs = {"ML-DSA-44 (measured size)": 2420, "Falcon-512 (SPEC size, not measured)": 666,
            "SLH-DSA-SHA2-128s (measured size)": 7856}
    for name, sig in sigs.items():
        for frac in (1.0, 0.8):
            cross = None; prev = None
            for n in list(range(16, 1024, 8)) + list(range(1024, 4097, 64)):
                m = compact_size(n, frac, sig, trials=8)
                if m and m["compact"] < m["plain"]:
                    cross = n; break
            out.append({"check": "crossover", "sig": name, "sig_bytes": sig, "frac_signing": frac,
                        "smallest_n_where_compact_smaller": cross,
                        "r_at_that_n": compact_size(cross, frac, sig)["r"] if cross else None})
    for n in (4, 7, 21, 64, 100):
        m = compact_size(n, 1.0, SIG44)
        out.append({"check": "cairn_scale", "n": n, "r": m["r"], "distinct": m["distinct"],
                    "compact": round(m["compact"]), "plain": m["plain"], "ratio": round(m["compact"] / m["plain"], 2)})
    return out


def log_hyper_pmf(N, K, n, k):
    return (math.lgamma(K + 1) - math.lgamma(k + 1) - math.lgamma(K - k + 1)
            + math.lgamma(N - K + 1) - math.lgamma(n - k + 1) - math.lgamma(N - K - n + k + 1)
            - math.lgamma(N + 1) + math.lgamma(n + 1) + math.lgamma(N - n + 1))


def committee_fail(n, f, c):
    """P[#Byzantine in a uniform c-subset of n > floor((c-1)/3)], i.e. the committee itself loses the
    f < c/3 condition its own 2/3 quorum needs."""
    t = (c - 1) // 3
    lo, hi = t + 1, min(c, f)
    if lo > hi: return 0.0
    logs = [log_hyper_pmf(n, f, c, k) for k in range(lo, hi + 1)]
    m = max(logs)
    return math.exp(m) * sum(math.exp(x - m) for x in logs)


def committee():
    out = []
    for n in (7, 21, 64, 100, 256, 1024, 10_000):
        for label, f in (("f=floor((n-1)/3) (Cairn)", (n - 1) // 3), ("f=floor(n/4)", n // 4), ("f=floor(n/5)", n // 5)):
            row = {"n": n, "adversary": label, "f": f}
            for tgt in (40, 64, 128):
                best = None
                if n <= 1024:
                    for c in range(1, n + 1):
                        p = committee_fail(n, f, c)
                        if p <= 2.0 ** -tgt: best = c; break
                else:
                    lo, hi = 1, n
                    while lo < hi:
                        mid = (lo + hi) // 2
                        if committee_fail(n, f, mid) <= 2.0 ** -tgt: hi = mid
                        else: lo = mid + 1
                    best = lo
                row[f"min_committee_2^-{tgt}"] = best
            half = max(1, n // 2)
            row["P_fail_at_c=n/2"] = committee_fail(n, f, half)
            out.append(row)
    return out


def schemes():
    from pqcrypto import sign as S
    names = ["ml_dsa_44", "ml_dsa_65", "ml_dsa_87", "slh_dsa_sha2_128s", "slh_dsa_sha2_128f",
             "slh_dsa_sha2_192s", "slh_dsa_sha2_256s", "slh_dsa_shake_128s"]
    out = []
    for nm in names:
        mod = getattr(S, nm); pk, sk = mod.keygen()
        reps = 100 if nm.startswith("ml") else (20 if nm.endswith("f") else 4)
        st, vt = [], []
        for i in range(reps):
            m = os.urandom(32)
            t0 = time.perf_counter(); g = mod.sign(sk, m); st.append(time.perf_counter() - t0)
            t0 = time.perf_counter(); mod.verify(pk, m, g); vt.append(time.perf_counter() - t0)
        out.append({"scheme": nm, "sig_bytes": mod.SIGNATURE_SIZE, "pk_bytes": mod.PUBLIC_KEY_SIZE,
                    "reps": reps, "sign_ms_median": round(statistics.median(st) * 1e3, 3),
                    "verify_ms_median": round(statistics.median(vt) * 1e3, 3)})
    out.append({"scheme": "falcon_512", "sig_bytes_SPEC": 666, "pk_bytes_SPEC": 897,
                "note": "NOT available in this pqcrypto build; size from the Falcon specification (padded "
                        "signature length), not measured"})
    return out


def amortised():
    """Inputs MEASURED: SLH-DSA-128s checkpoint certificate sizes (poc_ecc), FS-ECC signature size
    (fsecc, h=16 -> 820 B), ML-DSA-44 signature size. Output: per-block bytes (derived)."""
    ecc_cert = {4: 23670, 7: 39386, 21: 117966}
    out = []
    for blocks_per_epoch, label in ((86_400, "1 s blocks (soak pace), daily epoch"),
                                    (28_800, "3 s blocks (cairn/node.py), daily epoch"),
                                    (17_280, "5 s blocks (proto/monetary.py BPY), daily epoch")):
        path = H_LEN * math.ceil(math.log2(blocks_per_epoch))
        for n, cert in ecc_cert.items():
            q = (2 * n) // 3 + 1
            fs_cert = 32 + 8 * 4 + 32 + q * (2 + 820)
            out.append({"epoch": label, "n": n,
                        "per_block_cert_binary_MLDSA44": 1 + q * (2 + SIG44),
                        "per_block_amortised_SLH128s": round(cert / blocks_per_epoch, 2),
                        "per_block_amortised_FSWOTS_h16": round(fs_cert / blocks_per_epoch, 2),
                        "inclusion_path_per_block_on_demand": path,
                        "note": "path is only needed when a specific old block/receipt is proven"})
    return out


if __name__ == "__main__":
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0]}), flush=True)
    for row in compact_model(): print(json.dumps({"run": "compact_model", **row}), flush=True)
    for row in committee(): print(json.dumps({"run": "committee", **row}), flush=True)
    for row in schemes(): print(json.dumps({"run": "schemes", **row}), flush=True)
    for row in amortised(): print(json.dumps({"run": "amortised", **row}), flush=True)
