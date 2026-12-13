"""
H-A PoC: Pre-committed Cross-Assumption Succession (PCAS) under a TOTAL break of ML-DSA.

EXPERIMENTAL / TEST-ONLY KEYS / SYNTHETIC DATA / NOT INTEGRATED.

Model: genesis commits, for every validator, BOTH an ML-DSA key (per-block votes) and an SLH-DSA key
(epoch checkpoints, see ecc.py). At time t_break the adversary learns EVERY ML-DSA secret key
(simulated by handing them over) but no SLH-DSA key (hash assumption intact).

Demonstrates (each line of output is a measured boolean or size, not an argument):
  1. an ML-DSA-only verifier accepts BOTH the honest chain and a forged long-range chain
     (the problem: after the break, signatures alone cannot identify history)
  2. a verifier that also requires the hash-only epoch-checkpoint chain rejects the forgery at
     every checkpointed height, including attempts to substitute adversary-chosen SLH keys
  3. the part that is NOT recoverable: a forged tail after the last pre-break checkpoint is
     indistinguishable from the honest tail to any verifier (both carry valid ML-DSA certs and
     no checkpoint covers them) -> must be resolved socially / by the next honest checkpoint
  4. succession: the honest set authorises a new primary-key set with SLH-DSA signatures only
"""
from __future__ import annotations
import json, platform, sys, time
from pqcrypto.sign import ml_dsa_44 as MLDSA
from pqcrypto.sign import slh_dsa_sha2_128s as SLH
from .ecc import H, ok, quorum, vset_root

EPOCH = 10                                        # blocks per epoch (small, synthetic)


class Validator:
    def __init__(self):
        self.ml = MLDSA.keygen(); self.slh = SLH.keygen()


def block(h, parent, tag):
    return {"h": h, "parent": parent.hex(), "root": H(tag, "state", h).hex()}


def bid(b): return H("blk", b["h"], b["parent"], b["root"])


def cert_ml(sks, m): return [(i, MLDSA.sign(sk, m)) for i, sk in sks]


def make_chain(vals, ml_sks, slh_sks, tag, upto, checkpoint_upto):
    """Blocks 1..upto with ML-DSA certs; SLH epoch checkpoints only for epochs <= checkpoint_upto."""
    q = quorum(len(vals)); chain = []; parent = H("genesis"); ckpts = []
    prevK = H("genesis-ecc")
    slh_root = vset_root([v.slh[0] for v in vals])
    for h in range(1, upto + 1):
        b = block(h, parent, tag); m = H("precommit", bid(b))
        chain.append((b, cert_ml(ml_sks[:q], m))); parent = bid(b)
        if h % EPOCH == 0 and h // EPOCH <= checkpoint_upto and slh_sks is not None:
            K = H("ecc", h // EPOCH, h, b["root"], slh_root, prevK)
            ckpts.append({"e": h // EPOCH, "h": h, "root": b["root"], "K": K,
                          "sigs": [(i, SLH.sign(sk, K)) for i, sk in slh_sks[:q]]})
            prevK = K
    return chain, ckpts


def verify_ml_only(vals, chain):
    q = quorum(len(vals)); parent = H("genesis")
    for b, c in chain:
        if b["parent"] != parent.hex(): return False
        m = H("precommit", bid(b))
        if len({i for i, s in c if ok(MLDSA, vals[i].ml[0], m, s)}) < q: return False
        parent = bid(b)
    return True


def verify_with_ecc(vals, chain, ckpts, slh_pks_committed):
    """ML-DSA chain check PLUS: every checkpointed height must match a hash-only checkpoint chain
    signed by > 2/3 of the SLH keys COMMITTED AT GENESIS. Returns (ok, last_checkpointed_height)."""
    if not verify_ml_only(vals, chain): return (False, 0)
    q = quorum(len(vals)); prevK = H("genesis-ecc"); root = vset_root(slh_pks_committed)
    by_h = {b["h"]: b for b, _ in chain}; last = 0
    for c in ckpts:
        K = H("ecc", c["e"], c["h"], c["root"], root, prevK)
        if K != c["K"]: return (False, last)
        if len({i for i, s in c["sigs"] if ok(SLH, slh_pks_committed[i], K, s)}) < q: return (False, last)
        if c["h"] not in by_h or by_h[c["h"]]["root"] != c["root"]: return (False, last)
        prevK = K; last = c["h"]
    return (True, last)


if __name__ == "__main__":
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0]}))
    N = 4; vals = [Validator() for _ in range(N)]
    ml_sks = list(enumerate(v.ml[1] for v in vals)); slh_sks = list(enumerate(v.slh[1] for v in vals))
    slh_pks = [v.slh[0] for v in vals]
    BREAK_EPOCH = 3; HEAD = 47                      # honest chain at height 47; last checkpoint h=30
    t0 = time.perf_counter()
    honest, h_ck = make_chain(vals, ml_sks, slh_sks, "honest", HEAD, checkpoint_upto=4)
    # only checkpoints finalized BEFORE the break count as pre-break anchors
    h_ck_prebreak = [c for c in h_ck if c["e"] <= BREAK_EPOCH]
    build_s = time.perf_counter() - t0

    # ---- the break: adversary has every ML-DSA secret key, no SLH secret key
    adv_ml = ml_sks
    forged_long, _ = make_chain(vals, adv_ml, None, "forged", HEAD, 0)          # long-range rewrite
    # adversary also tries its OWN SLH keys, swapping them into the "committed" set
    fake = [SLH.keygen() for _ in range(N)]
    forged_k, forged_ck = make_chain(vals, adv_ml, list(enumerate(s for _, s in fake)), "forged", HEAD, 4)
    # tail fork: identical up to the last pre-break checkpoint (h=30), forged afterwards
    tail = honest[:BREAK_EPOCH * EPOCH]
    parent = bid(tail[-1][0]); q = quorum(N)
    for h in range(BREAK_EPOCH * EPOCH + 1, HEAD + 1):
        b = block(h, parent, "forged-tail"); tail.append((b, cert_ml([x for x in adv_ml][:q], H("precommit", bid(b))))); parent = bid(b)

    res = {
        "1_ml_only_accepts_honest": verify_ml_only(vals, honest),
        "1_ml_only_accepts_forged_long_range": verify_ml_only(vals, forged_long),
        "2_ecc_accepts_honest": verify_with_ecc(vals, honest, h_ck_prebreak, slh_pks),
        "2_ecc_rejects_forged_long_range_no_ckpts": verify_with_ecc(vals, forged_long, h_ck_prebreak, slh_pks)[0] is False,
        "2_ecc_rejects_forged_with_adversary_slh_keys": verify_with_ecc(vals, forged_k, forged_ck, slh_pks)[0] is False,
        "3_tail_fork_after_last_prebreak_ckpt_ACCEPTED_too": verify_with_ecc(vals, tail, h_ck_prebreak, slh_pks),
        "3_unrecoverable_heights": f"{BREAK_EPOCH * EPOCH + 1}..{HEAD} (after last pre-break checkpoint)",
    }
    # ---- succession: new primary keys authorised by SLH signatures over the last pre-break anchor
    new_pks = [MLDSA.keygen()[0] for _ in range(N)]
    anchor = h_ck_prebreak[-1]
    S = H("succession", anchor["K"], *new_pks)
    t0 = time.perf_counter(); sigs = [(i, SLH.sign(sk, S)) for i, sk in slh_sks[:q]]; sign_s = time.perf_counter() - t0
    t0 = time.perf_counter(); good = len({i for i, s in sigs if ok(SLH, slh_pks[i], S, s)}) >= q; ver_s = time.perf_counter() - t0
    forged_S = H("succession", anchor["K"], *[MLDSA.keygen()[0] for _ in range(N)])
    adv_sigs = [(i, SLH.sign(fake[i][1], forged_S)) for i in range(q)]
    adv_good = len({i for i, s in adv_sigs if ok(SLH, slh_pks[i], forged_S, s)}) >= q
    res.update({"4_succession_valid": good, "4_adversary_succession_rejected": not adv_good,
                "4_succession_cert_bytes": 32 + q * (2 + SLH.SIGNATURE_SIZE),
                "4_succession_sign_s_total": round(sign_s, 2), "4_succession_verify_ms": round(ver_s * 1e3, 1),
                "build_s": round(build_s, 2)})
    print(json.dumps(res, indent=1))
