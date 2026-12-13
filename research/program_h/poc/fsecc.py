"""
FS-ECC PoC: epoch-indexed, forward-secure hash-based checkpoint signatures (WOTS+ leaves under a
Merkle tree, XMSS-style) as a smaller alternative to SLH-DSA for the epoch checkpoint certificates
of ecc.py / mhv.py, plus a measured answer to hypothesis H-E (is equivocation attributable when
the signer uses one-time keys?).

EXPERIMENTAL / TEST-ONLY KEYS / NOT INTEGRATED. This is NOT RFC 8391 XMSS and NOT interoperable:
it is a simplified, unaudited re-implementation for size/time/behaviour measurement only.

Known constructions used (not ours): W-OTS+ (Huelsing, AFRICACRYPT 2013), XMSS and its
forward-secure key generation (Buchmann-Dahmen-Huelsing, PQCrypto 2011), tweakable hashing in the
style of SLH-DSA (FIPS 205). Leaf index = consensus epoch number, i.e. a "synchronized" signature
in the sense of the lean-Ethereum hash-based multi-signature line (Drake-Khovratovich-Kudinov-Wagner,
CiC 2025). What we measure: sizes, timings, forward security of the erasure schedule, and the
third-party forgeability created by an equivocation (two signatures under one epoch leaf).

Parameters: n = 16 bytes (as SLH-DSA-*-128*), w = 16, len1 = 32, len2 = 3 (len = 35), height h.
Hash: SHA-256 truncated to n bytes, keyed by a public seed and a 16-byte address (tweak).
"""
from __future__ import annotations
import hashlib, json, os, platform, random, statistics, struct, sys, time

N, W, LEN1, LEN2 = 16, 16, 32, 3
LEN = LEN1 + LEN2


def th(seed, adrs, x):
    return hashlib.sha256(seed + adrs + x).digest()[:N]


def prf(key, label: bytes):
    return hashlib.sha256(b"fs-prf" + key + label).digest()[:N]


def A(typ, leaf, a=0, b=0):
    return struct.pack(">IIII", typ, leaf, a, b)


def digits(md: bytes):
    d = []
    for byte in md: d += [byte >> 4, byte & 15]
    csum = sum(W - 1 - x for x in d)
    return d + [(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]


def chain(seed, leaf, k, x, start, steps):
    for p in range(start, start + steps):
        x = th(seed, A(0, leaf, k, p), x)
    return x


class Signer:
    """Forward-secure: holds only the CURRENT seed-chain state s_j (s_{j+1} = PRF(s_j, 'next')),
    plus the public Merkle nodes. Signing epoch j erases every state <= j."""

    def __init__(self, h, rng_bytes=os.urandom):
        self.h = h; self.pub = rng_bytes(N); s = rng_bytes(N)
        self.state, self.idx = s, 0
        leaves = []
        for j in range(2 ** h):
            ls = prf(s, b"leaf")
            ends = b"".join(chain(self.pub, j, k, prf(ls, bytes([k])), 0, W - 1) for k in range(LEN))
            leaves.append(th(self.pub, A(1, j), ends))
            s = prf(s, b"next")
        self.levels = [leaves]
        for lvl in range(h):
            prev = self.levels[-1]
            self.levels.append([th(self.pub, A(2, k, lvl + 1), prev[2 * k] + prev[2 * k + 1])
                                for k in range(len(prev) // 2)])
        self.root = self.levels[-1][0]

    def pk(self): return (self.root, self.pub)

    def advance_to(self, j):
        if j < self.idx: raise ValueError("forward-secure state already erased for this epoch")
        while self.idx < j: self.state = prf(self.state, b"next"); self.idx += 1

    def sign(self, msg: bytes, epoch: int, erase=True):
        self.advance_to(epoch)
        ls = prf(self.state, b"leaf")
        md = th(self.pub, A(3, epoch), self.root + msg)
        d = digits(md)
        sig = [chain(self.pub, epoch, k, prf(ls, bytes([k])), 0, d[k]) for k in range(LEN)]
        path = [self.levels[l][(epoch >> l) ^ 1] for l in range(self.h)]
        if erase: self.state = prf(self.state, b"next"); self.idx += 1
        return struct.pack(">I", epoch) + b"".join(sig) + b"".join(path)

    def leaked_state(self):
        """What an attacker learns by corrupting the signer NOW (forward security model)."""
        return {"state": self.state, "idx": self.idx, "levels": self.levels, "pub": self.pub, "root": self.root}


def sig_len(h): return 4 + LEN * N + h * N


def parse(sig, h):
    j = struct.unpack(">I", sig[:4])[0]
    vals = [sig[4 + k * N: 4 + (k + 1) * N] for k in range(LEN)]
    path = [sig[4 + LEN * N + l * N: 4 + LEN * N + (l + 1) * N] for l in range(h)]
    return j, vals, path


def verify(pk, msg, sig, h, epoch):
    root, pub = pk
    if len(sig) != sig_len(h): return False
    j, vals, path = parse(sig, h)
    if j != epoch: return False                       # leaf index MUST equal the epoch
    d = digits(th(pub, A(3, j), root + msg))
    ends = b"".join(chain(pub, j, k, vals[k], d[k], W - 1 - d[k]) for k in range(LEN))
    node = th(pub, A(1, j), ends)
    for l in range(h):
        sib = path[l]
        node = th(pub, A(2, j >> (l + 1), l + 1), (node + sib) if ((j >> l) & 1) == 0 else (sib + node))
    return node == root


# ------------------------------------------------------------------ H-E: equivocation analysis
def p_forge_from_mins(mins):
    """Exact probability that a uniformly random message digest d (32 nibbles) can be signed from
    known chain positions 'mins' (35 values): need d_i >= mins_i for the 32 message chains AND the
    3 checksum digits of sum(15-d_i) >= mins[32..34] digit-wise. Exact DP over the checksum sum."""
    dp = {0: 1}
    for i in range(LEN1):
        nd = {}
        for s, c in dp.items():
            for dv in range(mins[i], W):
                nd[s + (W - 1 - dv)] = nd.get(s + (W - 1 - dv), 0) + c
        dp = nd
    good = sum(c for s, c in dp.items()
               if ((s >> 8) & 15) >= mins[32] and ((s >> 4) & 15) >= mins[33] and (s & 15) >= mins[34])
    return good / W ** LEN1


def equivocation_study(pairs=400, seed=5):
    rng = random.Random(seed); ps = []; single = []
    for _ in range(pairs):
        a = digits(rng.randbytes(N)); b = digits(rng.randbytes(N))
        ps.append(p_forge_from_mins([min(x, y) for x, y in zip(a, b)]))
        if len(single) < 50: single.append(p_forge_from_mins(a))
    import math
    lg = sorted(math.log2(p) if p > 0 else -999 for p in ps)
    return {"pairs": pairs, "p_forge_two_sigs_median_log2": round(lg[len(lg) // 2], 2),
            "p_forge_two_sigs_p10_log2": round(lg[len(lg) // 10], 2),
            "p_forge_two_sigs_p90_log2": round(lg[9 * len(lg) // 10], 2),
            "p_forge_two_sigs_mean": statistics.mean(ps),
            "frac_pairs_p_ge_2^-20": sum(p >= 2 ** -20 for p in ps) / len(ps),
            "frac_pairs_p_ge_2^-40": sum(p >= 2 ** -40 for p in ps) / len(ps),
            "frac_pairs_p_ge_2^-64": sum(p >= 2 ** -64 for p in ps) / len(ps),
            "p_forge_one_sig_max": max(single),
            "note_one_sig": "one signature: only the identical digest dominates (checksum), p = 16^-32"}


def equivocation_demo(h=6, budget=1 << 22):
    """A real equivocation: the signer signs two different checkpoint statements for one epoch.
    A third party (no secret) grinds candidate statements until one is signable from the revealed
    chain values, then builds and verifies a forged signature."""
    s = Signer(h); pk = s.pk(); e = 3
    import copy
    s2 = copy.deepcopy(s)
    import math
    m1 = b"K_e honest"; d1 = digits(th(s.pub, A(3, e), s.root + m1))
    # The equivocator's second statement is arbitrary; to keep the pure-Python grind short we take the
    # first candidate whose pair gives p >= 2^-20 (the fraction of random pairs meeting this is
    # reported by equivocation_exact as frac_pairs_p_ge_2^-20). Reported so that the selection is visible.
    for sel in range(10_000):
        m2 = b"K_e conflicting #" + str(sel).encode()
        d2 = digits(th(s.pub, A(3, e), s.root + m2))
        if p_forge_from_mins([min(x, y) for x, y in zip(d1, d2)]) >= 2 ** -20: break
    g1 = s.sign(m1, e); g2 = s2.sign(m2, e)
    assert verify(pk, m1, g1, h, e) and verify(pk, m2, g2, h, e)
    _, v1, path = parse(g1, h); _, v2, _ = parse(g2, h)
    d1 = digits(th(s.pub, A(3, e), s.root + m1)); d2 = digits(th(s.pub, A(3, e), s.root + m2))
    known = [(v1[k], d1[k]) if d1[k] <= d2[k] else (v2[k], d2[k]) for k in range(LEN)]
    mins = [p for _, p in known]
    t0 = time.perf_counter()
    for ctr in range(budget):
        m = b"forged K_e #" + str(ctr).encode()
        d = digits(th(s.pub, A(3, e), s.root + m))
        if all(d[k] >= mins[k] for k in range(LEN)):
            forged = struct.pack(">I", e) + b"".join(chain(s.pub, e, k, known[k][0], known[k][1], d[k] - known[k][1])
                                                     for k in range(LEN)) + b"".join(path)
            return {"second_statement_selection_index": sel,
                    "forged_after_equivocation": verify(pk, m, forged, h, e), "trials": ctr + 1,
                    "grind_s": round(time.perf_counter() - t0, 2), "exact_p_for_this_pair": p_forge_from_mins(mins)}
    return {"second_statement_selection_index": sel, "forged_after_equivocation": False, "trials": budget, "exact_p_for_this_pair": p_forge_from_mins(mins),
            "grind_s": round(time.perf_counter() - t0, 2)}


def forward_security_test(h=6):
    s = Signer(h); pk = s.pk()
    sigs = {e: s.sign(b"K_%d" % e, e) for e in range(0, 4)}          # epochs 0..3 signed, state now at 4
    leak = s.leaked_state()
    # attacker re-derives keys from the leaked state for epochs >= 4 (expected to work) and tries to
    # reuse it as if it were the state of an earlier epoch (expected to fail: PRF chain is one-way)
    class Fake(Signer):
        def __init__(self, lk, h):
            self.h = h; self.pub = lk["pub"]; self.state = lk["state"]; self.idx = lk["idx"]
            self.levels = lk["levels"]; self.root = lk["root"]
    f = Fake(leak, h)
    future_ok = verify(pk, b"attacker K_5", f.sign(b"attacker K_5", 5), h, 5)
    f2 = Fake(leak, h); f2.idx = 2                                    # pretend the leaked state is epoch 2's
    past_ok = verify(pk, b"attacker K_2", f2.sign(b"attacker K_2", 2), h, 2)
    honest_ok = all(verify(pk, b"K_%d" % e, g, h, e) for e, g in sigs.items())
    try:
        s.sign(b"again K_1", 1); refuse = False
    except ValueError:
        refuse = True
    wrong_epoch = verify(pk, b"K_1", sigs[1], h, 2)
    return {"honest_sigs_verify": honest_ok, "leaked_state_forges_future_epoch": future_ok,
            "leaked_state_forges_past_epoch": past_ok, "signer_refuses_erased_epoch": refuse,
            "sig_accepted_for_wrong_epoch": wrong_epoch}


def bench(h, signs=20):
    t0 = time.perf_counter(); s = Signer(h); kg = time.perf_counter() - t0
    pk = s.pk(); st, vt = [], []
    for e in range(signs):
        m = os.urandom(32)
        t0 = time.perf_counter(); g = s.sign(m, e); st.append(time.perf_counter() - t0)
        t0 = time.perf_counter(); assert verify(pk, m, g, h, e); vt.append(time.perf_counter() - t0)
    bad = bytearray(g); bad[10] ^= 1
    return {"h": h, "epochs_capacity": 2 ** h, "sig_bytes": sig_len(h), "pk_bytes": 2 * N,
            "keygen_s": round(kg, 1), "sign_ms_median": round(statistics.median(st) * 1e3, 2),
            "verify_ms_median": round(statistics.median(vt) * 1e3, 2),
            "tamper_rejected": not verify(pk, m, bytes(bad), h, e),
            "signer_public_cache_bytes": sum(len(l) for l in s.levels) * N}


if __name__ == "__main__":
    full = not (len(sys.argv) > 1 and sys.argv[1] == "small")
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0],
                      "impl": "pure-Python WOTS+/Merkle (n=16, w=16), NOT RFC 8391",
                      "note": "MEASURED unless key starts with EXTRAPOLATED_"}), flush=True)
    for h in ((10, 16) if full else (6,)):
        b = bench(h)
        b["EXTRAPOLATED_ckpt_cert_bytes"] = {f"N={n}": ((2 * n) // 3 + 1) * (2 + sig_len(h)) for n in (4, 7, 21, 100)}
        b["EXTRAPOLATED_100y_daily_N21_bytes"] = 36500 * (15 * (2 + sig_len(h)))
        print(json.dumps({"run": "bench", **b}), flush=True)
    print(json.dumps({"run": "forward_security", **forward_security_test()}), flush=True)
    print(json.dumps({"run": "equivocation_exact", **equivocation_study(400 if full else 50)}), flush=True)
    print(json.dumps({"run": "equivocation_demo", **equivocation_demo(budget=(1 << 23) if full else (1 << 16))}), flush=True)
