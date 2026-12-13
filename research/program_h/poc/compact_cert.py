"""
H5 PoC: hash-based compact quorum certificates over ML-DSA-44 vs plain concatenation.

EXPERIMENTAL / TEST-ONLY KEYS / NOT INTEGRATED. See research/program_h/README.md.

Construction (after Micali, Reyzin, Vlachos, Wahby, Zeldovich, "Compact Certificates of Collective
Knowledge", IEEE S&P 2021, ePrint 2020/1568; only the abstract was read, so the parametrisation
below is OUR OWN derivation and must not be attributed to that paper):

  participants  P_i = (pk_i, w_i), committed as a Merkle root R_P (the validator-set commitment)
  signers       S subset of [n], signed weight sW = sum_{i in S} w_i, cumulative offsets L_i
  sig tree      leaf_i = H("S", i, sig_i | "", L_i); root R_S
  threshold     proven weight pW = floor(2T/3) + 1   (Cairn's strict > 2/3 rule)
  coins         c_j = H("C", R_P, R_S, sW, M, j) mod sW,  j = 0..r-1; each selects the signer whose
                interval [L_i, L_i + w_i) contains c_j
  reveal        every selected slot: sig_i, L_i, w_i (+ pk_i and participant path for light clients),
                with Merkle multiproofs for R_S (and R_P)

Soundness bound we use (our derivation, UNVALIDATED): a prover whose truly-signed weight is < pW but
who commits to sW makes each coin land on a valid signature with probability <= pW / sW. With
Fiat-Shamir and a grinding budget of 2^q hash evaluations, the success probability is
<= 2^q * (pW / sW)^r, so we set r = ceil((lam + q) / log2(sW / pW)). This holds only in the
classical random-oracle model; we make NO quantum-ROM claim.
"""
from __future__ import annotations
import hashlib, math, os, random, statistics, struct, sys, time, json

from pqcrypto.sign import ml_dsa_44 as SIG

SIG_LEN, PK_LEN, H_LEN = SIG.SIGNATURE_SIZE, SIG.PUBLIC_KEY_SIZE, 32


def H(*parts) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        h.update(struct.pack(">I", len(b))); h.update(b)
    return h.digest()


def verify(pk, msg, sig) -> bool:
    try:
        return SIG.verify(pk, msg, sig) is not False
    except Exception:
        return False


# ---------------------------------------------------------------- Merkle tree with multiproofs
class Merkle:
    def __init__(self, leaves):
        n = 1
        while n < len(leaves): n *= 2
        self.levels = [list(leaves) + [H("empty")] * (n - len(leaves))]
        while len(self.levels[-1]) > 1:
            prev = self.levels[-1]
            self.levels.append([H("N", prev[k], prev[k + 1]) for k in range(0, len(prev), 2)])
        self.root = self.levels[-1][0]

    def multiproof(self, idxs):
        """Sibling hashes needed to recompute the root from the leaves at idxs (deduplicated)."""
        known = set(idxs); proof = []
        for lvl in self.levels[:-1]:
            nxt = set()
            for i in sorted(known):
                s = i ^ 1
                if s not in known: proof.append((s, lvl[s]))
                nxt.add(i // 2)
            known = nxt
        return proof

    @staticmethod
    def verify_multi(root, depth, leaves: dict, proof) -> bool:
        nodes = dict(leaves); pi = iter(proof)
        sib = {}
        # proof was emitted level by level in sorted order; rebuild with the same walk
        for _ in range(depth):
            nxt = {}
            for i in sorted(nodes):
                s = i ^ 1
                if s not in nodes:
                    try: si, sv = next(pi)
                    except StopIteration: return False
                    if si != s: return False
                    nodes_s = sv
                else:
                    nodes_s = nodes[s]
                l, r = (nodes[i], nodes_s) if i % 2 == 0 else (nodes_s, nodes[i])
                nxt[i // 2] = H("N", l, r)
            nodes = nxt
        return nodes.get(0) == root


# ---------------------------------------------------------------- scheme
def setup(n, weights):
    keys = [SIG.keygen() for _ in range(n)]
    pleaves = [H("P", i, keys[i][0], weights[i]) for i in range(n)]
    return keys, Merkle(pleaves)


def prove(msg, keys, weights, ptree, signers, lam=128, q=64):
    n = len(keys); T = sum(weights); pW = (2 * T) // 3 + 1
    sigs = {i: SIG.sign(keys[i][1], msg) for i in signers}
    L, acc = {}, 0
    for i in sorted(signers): L[i] = acc; acc += weights[i]
    sW = acc
    if sW < pW: raise ValueError("signed weight below threshold")
    leaves = [H("S", i, sigs.get(i, b""), L.get(i, 0)) for i in range(n)]
    stree = Merkle(leaves)
    # sW == pW: no slack, sampling is impossible (r would be infinite) -> reveal every signer (r = 0),
    # which degenerates to a plain certificate plus Merkle overhead.
    r = math.ceil((lam + q) / math.log2(sW / pW)) if sW > pW else 0
    order = sorted(signers); starts = [L[i] for i in order]
    import bisect
    chosen = set(signers) if r == 0 else set()
    for j in range(r):
        c = int.from_bytes(H("C", ptree.root, stree.root, sW, msg, j), "big") % sW
        chosen.add(order[bisect.bisect_right(starts, c) - 1])
    cert = {"R_S": stree.root, "sW": sW, "r": r, "depth": len(stree.levels) - 1,
            "reveal": {i: (sigs[i], L[i]) for i in sorted(chosen)},
            "s_proof": stree.multiproof(sorted(chosen)),
            "p_proof": ptree.multiproof(sorted(chosen))}
    return cert, sigs


def verify_compact(cert, msg, ptree_root, weights_known, pks_known, T, light=False, pk_reveal=None):
    """light=False: verifier knows every (pk, w) (full node). light=True: verifier knows only R_P."""
    pW = (2 * T) // 3 + 1; sW = cert["sW"]
    if sW < pW: return False
    rev = cert["reveal"]
    # 1. sig-tree inclusion of all revealed slots
    leaves = {i: H("S", i, s, Li) for i, (s, Li) in rev.items()}
    if not Merkle.verify_multi(cert["R_S"], cert["depth"], leaves, cert["s_proof"]): return False
    # 2. participant inclusion (light clients only)
    if light:
        pleaves = {i: H("P", i, pk_reveal[i], weights_known[i]) for i in rev}
        if not Merkle.verify_multi(ptree_root, cert["depth"], pleaves, cert["p_proof"]): return False
    # 3. recompute coins; each must hit a revealed slot's interval
    r = math.ceil((128 + 64) / math.log2(sW / pW)) if sW > pW else 0
    if r != cert["r"]: return False
    if r == 0 and sum(weights_known[i] for i in rev) < pW: return False      # full-reveal mode
    ivals = sorted((Li, Li + weights_known[i], i) for i, (s, Li) in rev.items())
    for j in range(r):
        c = int.from_bytes(H("C", ptree_root, cert["R_S"], sW, msg, j), "big") % sW
        if not any(a <= c < b for a, b, _ in ivals): return False
    # 4. every revealed signature verifies
    for i, (s, Li) in rev.items():
        pk = pk_reveal[i] if light else pks_known[i]
        if not verify(pk, msg, s): return False
    return True


def size_compact(cert, light):
    k = len(cert["reveal"])
    b = H_LEN + 8 + 2                                    # R_S, sW, r
    b += k * (2 + 8 + SIG_LEN)                           # idx, L_i, sig
    b += len(cert["s_proof"]) * (2 + H_LEN)
    if light: b += k * (PK_LEN + 8) + len(cert["p_proof"]) * (2 + H_LEN)
    return b


def naive(msg, keys, weights, signers, light):
    """Plain certificate: signer bitmap + a minimal >2/3 subset of signatures (heaviest first)."""
    n = len(keys); T = sum(weights); pW = (2 * T) // 3 + 1
    chosen, acc = [], 0
    for i in sorted(signers, key=lambda i: -weights[i]):
        chosen.append(i); acc += weights[i]
        if acc >= pW: break
    b = (n + 7) // 8 + len(chosen) * SIG_LEN
    if light: b += len(chosen) * (PK_LEN + 8) + 32 * len(chosen) * max(1, math.ceil(math.log2(n)))
    return chosen, b


def weights_for(n, dist, rng):
    if dist == "equal": return [1] * n
    # synthetic skewed stake (Zipf s=1), scaled to integers
    return [max(1, int(10_000 / (k + 1))) for k in range(n)]


def bench(n, dist, frac_sign, trials=3, seed=1):
    rng = random.Random(seed)
    w = weights_for(n, dist, rng); T = sum(w)
    keys, ptree = setup(n, w)
    pks = [k[0] for k in keys]
    signers = set(rng.sample(range(n), max(1, round(frac_sign * n))))
    if sum(w[i] for i in signers) < (2 * T) // 3 + 1:
        signers = set(sorted(range(n), key=lambda i: -w[i])[: max(1, round(frac_sign * n))])
    out = {"n": n, "dist": dist, "frac_sign": frac_sign}
    pt, vt, vt_light, nv = [], [], [], []
    for t in range(trials):
        msg = H("block", n, dist, t)
        t0 = time.perf_counter(); cert, sigs = prove(msg, keys, w, ptree, signers); pt.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); ok = verify_compact(cert, msg, ptree.root, w, pks, T); vt.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); okl = verify_compact(cert, msg, ptree.root, w, pks, T, light=True, pk_reveal=pks)
        vt_light.append(time.perf_counter() - t0)
        assert ok and okl, "compact certificate failed to verify"
        chosen, _ = naive(msg, keys, w, signers, False)
        t0 = time.perf_counter()
        assert all(verify(pks[i], msg, sigs[i]) for i in chosen)
        nv.append(time.perf_counter() - t0)
    _, nb = naive(msg, keys, w, signers, False); _, nbl = naive(msg, keys, w, signers, True)
    out.update({"reveals_r": cert["r"], "distinct_revealed": len(cert["reveal"]), "signers": len(signers),
                "naive_sigs": len(chosen),
                "compact_bytes_full": size_compact(cert, False), "naive_bytes_full": nb,
                "compact_bytes_light": size_compact(cert, True), "naive_bytes_light": nbl,
                "ratio_full(compact/naive)": round(size_compact(cert, False) / nb, 3),
                "prove_ms": round(statistics.median(pt) * 1e3, 1),
                "verify_ms_compact": round(statistics.median(vt) * 1e3, 2),
                "verify_ms_naive": round(statistics.median(nv) * 1e3, 2)})
    return out


def accountability(n, e, trials=60, seed=7):
    """Fork experiment, equal weights. E = e equivocators (e > n/3 needed for a fork); the remaining
    honest validators split into disjoint halves A, B. cert1 over M1 signed by A u E, cert2 over M2 by
    B u E (each must exceed 2/3). Slashing from the two certificates ALONE needs at least one
    equivocator revealed in both; measure how often that happens. (A plain certificate always gives
    this deterministically, by quorum intersection.)"""
    rng = random.Random(seed)
    w = [1] * n; keys, ptree = setup(n, w); pW = (2 * n) // 3 + 1
    h = (n - e) // 2
    if e + h < pW:
        return {"n": n, "equivocators": e, "skipped": "no fork possible with this split"}
    hits = tot = full = 0; caught = []
    for t in range(trials):
        idx = list(range(n)); rng.shuffle(idx)
        E = set(idx[:e]); A = set(idx[e:e + h]); B = set(idx[e + h:e + 2 * h])
        c1, _ = prove(H("M1", t), keys, w, ptree, A | E)
        c2, _ = prove(H("M2", t), keys, w, ptree, B | E)
        both = set(c1["reveal"]) & set(c2["reveal"]) & E
        hits += bool(both); tot += 1; full += (c1["r"] == 0); caught.append(len(both))
    return {"n": n, "equivocators": e, "cert_signers": e + h, "quorum": pW, "trials": tot,
            "full_reveal_certs(r=0)": full, "P[>=1 common equivocator revealed]": round(hits / tot, 4),
            "mean_equivocators_provable": round(statistics.mean(caught), 2),
            "plain_cert_provable_equivocators(min)": e + h + e + h - n if 2 * (e + h) > n else 0}


if __name__ == "__main__":
    import platform
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0],
                      "sig": "ML-DSA-44 (pqcrypto/PQClean)", "lam": 128, "q_grind": 64}))
    sizes = [int(x) for x in (sys.argv[1].split(",") if len(sys.argv) > 1 else "4,7,16,64,128,256,1024".split(","))]
    for n in sizes:
        for dist in ("equal", "zipf"):
            for frac in (1.0, 0.8):
                print(json.dumps(bench(n, dist, frac, trials=3 if n <= 256 else 1)), flush=True)
    for n in [s for s in sizes if s <= 256]:
        emin = n // 3 + 1                                   # smallest coalition that can fork
        for e in sorted({emin, (emin + n) // 2, n - 2}):
            if e >= 1:
                print(json.dumps(accountability(n, e, trials=20 if n >= 128 else 60)), flush=True)
