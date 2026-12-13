"""
MHV PoC: Minimal-History monetary Verification by epoch-tagged offline memory checking over a
hash-only epoch checkpoint chain ("ECC-OMC").

EXPERIMENTAL / TEST-ONLY KEYS / SYNTHETIC DATA / NOT INTEGRATED. Nothing here is imported by
cairn/ or proto/. See research/program_h/README.md and audit/program_h/MINIMAL_HISTORY_ARCHITECTURE.md.

Idea (the mechanism is Blum-Evans-Gemmell-Kannan-Naor offline memory checking, FOCS 1991, with a
Schwartz-Zippel multiset fingerprint; the application to monetary conservation is ours):

  record      x = (i, t, addr, bal, stake, nonce)   i = account index, t = epoch of last write
  init        genesis records (t = 0) plus zero records (i, 0, 0..0) for every index created later
  epoch delta D_e = sorted list of (old_i, new_i) for every index touched in epoch e
              local checks: old.i = new.i = i, indices distinct, old.t < e, new.t = e,
                            sum(new.bal+new.stake) - sum(old.bal+old.stake) = I_e-I_{e-1} - (B_e-B_{e-1})
  checkpoint  K_e = H(e, b_e, n_e, I_e, B_e, sigma_e, H(D_e), rho_e, vset, K_{e-1}), SLH-DSA signed
  final       snapshot F (one record per index 0..n_H-1), H(F) = rho_H
  global      multiset equality  init + U_e New_e  ==  U_e Old_e + F,  tested by
              prod (r - phi(x)) over each side in F_p, r drawn by the VERIFIER after it holds K_H

What it verifies with NO trust in any signer (only collision resistance of H and phi, and the
verifier's private coins): at every epoch boundary the memory state is consistent and its total
equals G + I_e - B_e, and I_e <= ScheduleG cumulative issuance. What it does NOT verify:
authorisation of transfers (theft), correctness of slashing/burn decisions, who received issuance,
intra-epoch behaviour. The signer layer (ECC) only selects WHICH history is canonical.

MEASURED here: sizes, verify times, attack outcomes (booleans), netting ratios of synthetic loads.
EXTRAPOLATED (labelled): per-day / per-year figures from measured per-unit costs.
"""
from __future__ import annotations
import bisect, hashlib, json, os, platform, random, secrets, struct, sys, time

from pqcrypto.sign import ml_dsa_44 as MLDSA
from pqcrypto.sign import slh_dsa_sha2_128s as SLH

P = 2 ** 255 - 19                      # prime field for the multiset fingerprint
REC = struct.Struct(">II32sQQQ")       # i, t, addr, bal, stake, nonce  (64 bytes)
ZERO_ADDR = bytes(32)

# ---- ScheduleG (re-implemented from proto/monetary.py for isolation; integer-exact) -----------
PEB = 10 ** 8; CAP_PEB = 100_000_000 * PEB; BPY = round(365.25 * 86400 / 5)


class ScheduleG:
    def __init__(self, genesis, L=128, bpy=BPY):
        self.L, self.bpy = L, bpy; self.issuable = CAP_PEB - genesis; self.tri = L * (L + 1) // 2

    def year_reward(self, y):
        return 0 if y < 0 or y >= self.L else (self.issuable * (self.L - y)) // (self.bpy * self.tri)

    def reward(self, h):
        return 0 if h <= 0 else self.year_reward((h - 1) // self.bpy)

    def cumulative(self, h):
        if h <= 0: return 0
        fy = (h - 1) // self.bpy
        return sum(self.year_reward(y) * self.bpy for y in range(fy)) + self.year_reward(fy) * (h - fy * self.bpy)


def H(*parts) -> bytes:
    h = hashlib.sha3_256()
    for p in parts:
        b = p if isinstance(p, bytes) else str(p).encode()
        h.update(len(b).to_bytes(4, "big")); h.update(b)
    return h.digest()


def ok(mod, pk, msg, sig):
    try: return mod.verify(pk, msg, sig) is not False
    except Exception: return False


def enc(rec, tagged=True):
    i, t, addr, bal, stake, nonce = rec
    return REC.pack(i, t if tagged else 0, addr, bal, stake, nonce)


def phi(rec, tagged=True):
    return int.from_bytes(hashlib.sha3_256(b"mhv-rec" + enc(rec, tagged)).digest(), "big") % P


def value(rec): return rec[3] + rec[4]


def enc_delta(delta, tagged=True):
    return len(delta).to_bytes(4, "big") + b"".join(enc(o, tagged) + enc(n, tagged) for o, n in delta)


def enc_state(recs, tagged=True):
    return b"".join(enc(r, tagged) for r in recs)


def statement_hash(st, prev):
    return H("cairn-mhv-v0", st["e"], st["b"], st["n"], st["I"], st["B"], st["sigma"], st["hD"],
             st["rho"], st["vset"], prev)


# ================================================================ synthetic honest chain
class Chain:
    """Honest synthetic Cairn-like ledger: account model, ML-DSA-44 signed transfers, per-block
    ML-DSA-44 finality certificates (quorum of N), ScheduleG issuance to the proposer, fees to the
    proposer, one slashing burn. Produces BOTH the full archive (for replay) and the MHV archive."""

    def __init__(self, n_val=4, n_genesis=400, n_pool=600, epochs=8, blocks_per_epoch=300,
                 tx_per_block=10, seed=11, tagged=True, slash_epoch=6, sign_ecc=True):
        self.rng = random.Random(seed); self.tagged = tagged
        self.n_val, self.q = n_val, (2 * n_val) // 3 + 1
        self.epochs, self.bpe, self.tpb = epochs, blocks_per_epoch, tx_per_block
        t0 = time.perf_counter()
        self.vkeys = [MLDSA.keygen() for _ in range(n_val)]            # consensus keys
        self.skeys = [SLH.keygen() for _ in range(n_val)]              # checkpoint keys (hash-only)
        self.akeys = [MLDSA.keygen() for _ in range(n_pool)]           # account keys
        self.addrs = [H("addr", pk) for pk, _ in self.akeys]
        self.keygen_s = time.perf_counter() - t0
        # genesis: accounts 0..n_genesis-1; 0..n_val-1 are validators with stake
        self.state = {}
        for i in range(n_genesis):
            self.state[i] = (i, 0, self.addrs[i], 10 ** 12, 10 ** 14 if i < n_val else 0, 0)
        self.genesis = [self.state[i] for i in range(n_genesis)]
        self.G = sum(value(r) for r in self.genesis)
        self.sched = ScheduleG(self.G)
        self.idx = {self.addrs[i]: i for i in range(n_genesis)}
        self.n_pool = n_pool; self.n = n_genesis
        self.vset = H("vset", *[pk for pk, _ in self.vkeys], *[pk for pk, _ in self.skeys])
        self.slash_epoch = slash_epoch; self.sign_ecc = sign_ecc
        self.blocks, self.deltas, self.stmts, self.certs, self.slh_sign_t = [], [], [], [], []
        self.I = 0; self.B = 0; self.h = 0

    def _touch(self, touched, i):
        if i not in touched: touched[i] = self.state.get(i, (i, 0, ZERO_ADDR, 0, 0, 0))

    def _put(self, i, addr, bal, stake, nonce, e):
        self.state[i] = (i, e, addr, bal, stake, nonce)

    def run(self):
        prevK = H("genesis", enc_state(self.genesis, self.tagged)); parent = prevK
        self.genesis_hash = prevK
        t0 = time.perf_counter()
        for e in range(1, self.epochs + 1):
            touched = {}; I0, B0 = self.I, self.B
            for _ in range(self.bpe):
                self.h += 1; prop = self.h % self.n_val
                txs = []
                for _ in range(self.tpb):
                    frm = self.rng.randrange(self.n)                   # any existing account
                    if frm >= self.n_pool: continue
                    if self.rng.random() < 0.1 and self.n < self.n_pool:
                        to_addr = self.addrs[self.n]                   # creates a new account
                    else:
                        to_addr = self.addrs[self.rng.randrange(self.n)]
                    amt, fee = self.rng.randrange(1, 10 ** 6), 1000
                    _, _, a_addr, bal, stake, nonce = self.state[frm]
                    if bal < amt + fee: continue
                    body = struct.pack(">32s32sQQQ", a_addr, to_addr, amt, fee, nonce + 1)
                    sig = MLDSA.sign(self.akeys[frm][1], H("tx", body))
                    txs.append((frm, body, sig))
                    # apply
                    self._touch(touched, frm); self._put(frm, a_addr, bal - amt - fee, stake, nonce + 1, e)
                    if to_addr not in self.idx:
                        self.idx[to_addr] = self.n; self.n += 1
                    j = self.idx[to_addr]; self._touch(touched, j)
                    _, _, _, bj, sj, nj = self.state.get(j, (j, 0, ZERO_ADDR, 0, 0, 0))
                    self._put(j, to_addr, bj + amt, sj, nj, e)
                    self._touch(touched, prop)
                    _, _, pa, pb, ps, pn = self.state[prop]; self._put(prop, pa, pb + fee, ps, pn, e)
                # issuance to proposer
                r = self.sched.reward(self.h); self.I += r
                self._touch(touched, prop)
                _, _, pa, pb, ps, pn = self.state[prop]; self._put(prop, pa, pb + r, ps, pn, e)
                slash = None
                if e == self.slash_epoch and len(self.blocks) % self.bpe == self.bpe // 2:
                    v = 1; self._touch(touched, v)
                    _, _, va, vb, vs, vn = self.state[v]; burn = vs // 2
                    self._put(v, va, vb, vs - burn, vn, e); self.B += burn; slash = (v, burn)
                hdr = struct.pack(">Q32sI", self.h, parent, prop)
                bid = H("blk", hdr, *[H("tx", b) for _, b, _ in txs], str(slash))
                cert = [(k, MLDSA.sign(self.vkeys[k][1], H("precommit", bid))) for k in range(self.q)]
                self.blocks.append({"h": self.h, "prop": prop, "txs": txs, "slash": slash,
                                    "hdr": hdr, "bid": bid, "cert": cert, "reward": r})
                parent = bid
            delta = sorted((old, self.state[i]) for i, old in touched.items())
            F = [self.state[i] for i in range(self.n)]
            st = {"e": e, "b": self.h, "n": self.n, "I": self.I, "B": self.B,
                  "sigma": self.G + self.I - self.B, "hD": H(enc_delta(delta, self.tagged)).hex(),
                  "rho": H(enc_state(F, self.tagged)).hex(), "vset": self.vset.hex()}
            K = statement_hash(st, prevK)
            cert = []
            if self.sign_ecc:
                for k in range(self.q):
                    ts = time.perf_counter(); cert.append((k, SLH.sign(self.skeys[k][1], K)))
                    self.slh_sign_t.append(time.perf_counter() - ts)
            self.deltas.append(delta); self.stmts.append((K, st)); self.certs.append(cert); prevK = K
            assert sum(value(r) for r in F) == st["sigma"], "honest conservation"
            assert self.I == self.sched.cumulative(self.h), "honest exact issuance"
        self.final = [self.state[i] for i in range(self.n)]
        self.build_s = time.perf_counter() - t0
        return self

    # ------------------------------------------------------------ sizes (binary encodings)
    def full_archive_bytes(self):
        hdr = 8 + 32 + 4 + 32 + 32 + 12                   # height, parent, proposer, roots, slash
        tx = 88 + MLDSA.SIGNATURE_SIZE
        cert = 1 + self.q * (2 + MLDSA.SIGNATURE_SIZE)
        ntx = sum(len(b["txs"]) for b in self.blocks)
        spenders = len({frm for b in self.blocks for frm, _, _ in b["txs"]})
        return {"blocks": len(self.blocks), "txs": ntx, "tx_bytes": ntx * tx, "cert_bytes": len(self.blocks) * cert,
                "hdr_bytes": len(self.blocks) * hdr, "pk_registry_bytes": spenders * MLDSA.PUBLIC_KEY_SIZE,
                "genesis_bytes": len(self.genesis) * REC.size,
                "total": ntx * tx + len(self.blocks) * (cert + hdr) + spenders * MLDSA.PUBLIC_KEY_SIZE
                         + len(self.genesis) * REC.size}

    def mhv_archive_bytes(self):
        st_bytes = 4 + 8 + 4 + 8 + 8 + 8 + 32 + 32 + 32 + 32
        ecc = len(self.stmts) * (st_bytes + self.q * (2 + SLH.SIGNATURE_SIZE))
        deltas = sum(len(enc_delta(d)) for d in self.deltas)
        return {"ecc_chain_bytes": ecc, "delta_bytes": deltas, "final_snapshot_bytes": len(self.final) * REC.size,
                "genesis_bytes": len(self.genesis) * REC.size,
                "delta_records": 2 * sum(len(d) for d in self.deltas),
                "total": ecc + deltas + len(self.final) * REC.size + len(self.genesis) * REC.size}


# ================================================================ verifiers
def verify_ecc(stmts, certs, spks, genesis_hash, q):
    """Hash-only authenticity layer: recompute every K_e, quorum of SLH-DSA signatures."""
    prev = genesis_hash
    for (K, st), cert in zip(stmts, certs):
        if statement_hash(st, prev) != K: return False
        if len({k for k, s in cert if 0 <= k < len(spks) and ok(SLH, spks[k], K, s)}) < q: return False
        prev = K
    return True


def verify_monetary(genesis, stmts, deltas, final, sched, tagged=True, coins=None):
    """Signer-agnostic monetary layer (streaming; O(1) memory apart from the current delta).
    Returns (accepted: bool, reason: str). The statements may be fully adversarial."""
    G = sum(value(r) for r in genesis); n0 = len(genesis)
    if not stmts: return (False, "empty")
    nH = stmts[-1][1]["n"]
    # verifier's PRIVATE coins, drawn after K_H is fixed (we already hold all statements)
    r = coins or [secrets.randbelow(P - 1) + 1 for _ in range(2)]
    L = [1] * len(r); R = [1] * len(r)

    def fold(acc, rec):
        f = phi(rec, tagged)
        for k in range(len(r)): acc[k] = acc[k] * (r[k] - f) % P

    for i, rec in enumerate(genesis):
        if rec[0] != i or rec[1] != 0: return (False, "bad genesis record")
        fold(L, rec)
    for i in range(n0, nH): fold(L, (i, 0, ZERO_ADDR, 0, 0, 0))
    Ip = Bp = 0; np_ = n0; bp = 0
    for (K, st), delta in zip(stmts, deltas):
        e = st["e"]
        if H(enc_delta(delta, tagged)).hex() != st["hD"]: return (False, f"delta hash e={e}")
        if st["n"] < np_ or st["n"] > nH or st["b"] <= bp: return (False, f"counters e={e}")
        if st["I"] > sched.cumulative(st["b"]): return (False, f"issuance above ScheduleG e={e}")
        if st["I"] < Ip or st["B"] < Bp: return (False, f"non-monotone I/B e={e}")
        if st["sigma"] != G + st["I"] - st["B"]: return (False, f"sigma identity e={e}")
        last = -1; dv = 0
        for old, new in delta:
            i = old[0]
            if new[0] != i or i <= last or i >= st["n"]: return (False, f"index rule e={e}")
            if tagged and not (old[1] < e and new[1] == e): return (False, f"tag rule e={e}")
            if min(old[3], old[4], new[3], new[4]) < 0: return (False, "negative")
            last = i; dv += value(new) - value(old)
            fold(R, old); fold(L, new)
        if dv != (st["I"] - Ip) - (st["B"] - Bp): return (False, f"conservation e={e}")
        Ip, Bp, np_, bp = st["I"], st["B"], st["n"], st["b"]
    if H(enc_state(final, tagged)).hex() != stmts[-1][1]["rho"]: return (False, "final snapshot hash")
    if [x[0] for x in final] != list(range(nH)): return (False, "final index set")
    if sum(value(x) for x in final) != stmts[-1][1]["sigma"]: return (False, "final sum")
    for rec in final: fold(R, rec)
    if L != R: return (False, "memory-check fingerprint mismatch")
    return (True, "accepted")


def replay(c: Chain, blocks=None, check_sigs=True):
    """Full replay from genesis: every finality certificate, every transaction signature, every
    rule (nonce, balance, ScheduleG reward, cap). Returns (ok, final_state_list)."""
    blocks = blocks if blocks is not None else c.blocks
    st = {r[0]: list(r) for r in c.genesis}; idx = {r[2]: r[0] for r in c.genesis}; n = len(c.genesis)
    apk = {c.addrs[i]: c.akeys[i][0] for i in range(c.n_pool)}
    sup = c.G; parent = c.genesis_hash
    for b in blocks:
        hdr = struct.pack(">Q32sI", b["h"], parent, b["prop"])
        bid = H("blk", hdr, *[H("tx", body) for _, body, _ in b["txs"]], str(b["slash"]))
        if bid != b["bid"]: return (False, "bid")
        if check_sigs and len({k for k, s in b["cert"] if ok(MLDSA, c.vkeys[k][0], H("precommit", bid), s)}) < c.q:
            return (False, "cert")
        for frm, body, sig in b["txs"]:
            a_addr, to_addr, amt, fee, nonce = struct.unpack(">32s32sQQQ", body)
            if check_sigs and not ok(MLDSA, apk[a_addr], H("tx", body), sig): return (False, "tx sig")
            i = idx[a_addr]; a = st[i]
            if nonce != a[5] + 1 or a[3] < amt + fee: return (False, "tx rule")
            a[3] -= amt + fee; a[5] = nonce
            if to_addr not in idx:
                idx[to_addr] = n; st[n] = [n, 0, to_addr, 0, 0, 0]; n += 1
            st[idx[to_addr]][3] += amt; st[b["prop"]][3] += fee
        if b["reward"] != c.sched.reward(b["h"]): return (False, "reward")
        st[b["prop"]][3] += b["reward"]; sup += b["reward"]
        if b["slash"]:
            v, burn = b["slash"]; st[v][4] -= burn; sup -= burn
        if sup > c.G + c.sched.cumulative(b["h"]) or sup > CAP_PEB: return (False, "cap")
        if sum(x[3] + x[4] for x in st.values()) != sup: return (False, "conservation")
        parent = bid
    return (True, [tuple(st[i][j] for j in (0, 2, 3, 4, 5)) for i in range(n)])


# ================================================================ attacks on the monetary layer
def forge(c: Chain, e_idx, mutate_delta, mutate_st=None, final=None):
    """Adversary controlling ALL signers: rewrites delta e_idx and every later statement so the
    hash chain is self-consistent. Returns (stmts, deltas, final)."""
    deltas = [list(d) for d in c.deltas]; deltas[e_idx] = mutate_delta(list(deltas[e_idx]))
    final = final if final is not None else list(c.final)
    stmts = []; prev = c.genesis_hash
    for k, ((K, st), d) in enumerate(zip(c.stmts, deltas)):
        st = dict(st); st["hD"] = H(enc_delta(d, c.tagged)).hex()
        if mutate_st: st = mutate_st(k, st)
        if k == len(deltas) - 1: st["rho"] = H(enc_state(final, c.tagged)).hex()
        K = statement_hash(st, prev); stmts.append((K, st)); prev = K
    return stmts, deltas, final


def set_rec(rec, **kw):
    i, t, addr, bal, stake, nonce = rec
    d = dict(i=i, t=t, addr=addr, bal=bal, stake=stake, nonce=nonce); d.update(kw)
    return (d["i"], d["t"], d["addr"], d["bal"], d["stake"], d["nonce"])


def attacks(c: Chain):
    X = 5 * 10 ** 8                              # 5 CRN
    out = {}
    vm = lambda s, d, f: verify_monetary(c.genesis, s, d, f, c.sched, c.tagged)
    out["honest"] = vm([x for x in c.stmts], c.deltas, c.final)
    # A1: inflate a written balance, statements unchanged except hD
    out["A1_inflate_written_balance"] = vm(*forge(c, 2, lambda d: [d[0]] + [(d[1][0], set_rec(d[1][1], bal=d[1][1][3] + X))] + d[2:]))
    # A2: inflate AND claim matching extra issuance (I, sigma bumped) -> exceeds ScheduleG
    def bump(k, st):
        if k >= 2: st["I"] += X; st["sigma"] += X
        return st
    s, d, f = forge(c, 2, lambda d: [d[0]] + [(d[1][0], set_rec(d[1][1], bal=d[1][1][3] + X))] + d[2:], bump)
    out["A2_inflate_with_claimed_issuance"] = vm(s, d, f)
    # A3: fake read (claim account had X more) and credit X elsewhere: locally conserving
    def fake_read(d):
        (o0, n0), (o1, n1) = d[0], d[1]
        return [(set_rec(o0, bal=o0[3] + X), n0), (o1, set_rec(n1, bal=n1[3] + X))] + d[2:]
    # make it persistent in the final snapshot too (inflated account keeps X if untouched later)
    s, d, f = forge(c, 2, fake_read)
    i1 = c.deltas[2][1][0][0]; f2 = list(c.final)
    if all(i1 not in [o[0] for o, _ in dd] for dd in c.deltas[3:]):
        f2[i1] = set_rec(f2[i1], bal=f2[i1][3] + X)
    s, d, f = forge(c, 2, fake_read, final=f2)
    out["A3_fake_read_inflation"] = vm(s, d, f)
    # A4: temporary inflation with later repayment (the attack that tags exist to stop)
    out["A4_temporary_inflation_repaid"] = temp_inflation_attack(c, X)
    # A5: "re-create" an index that already exists: read its zero record again instead of its live
    # record, and lower the written value so the epoch still conserves locally
    n0 = len(c.genesis)
    cand = [(k, o, n) for k in range(1, len(c.deltas)) for o, n in c.deltas[k] if o[0] >= n0 and o[1] > 0]
    if cand:
        k5, o5, n5 = cand[0]; z = (o5[0], 0, ZERO_ADDR, 0, 0, 0)
        def recreate(d):
            return [((z, set_rec(n, bal=n[3] - value(o5))) if o[0] == o5[0] else (o, n)) for o, n in d]
        if n5[3] >= value(o5):
            f6 = list(c.final)
            if all(o5[0] not in [o[0] for o, _ in dd] for dd in c.deltas[k5 + 1:]):
                f6[o5[0]] = set_rec(f6[o5[0]], bal=f6[o5[0]][3] - value(o5))
            out["A5_recreate_existing_index"] = vm(*forge(c, k5, recreate, final=f6))
        else:
            out["A5_recreate_existing_index"] = "skipped: balance too small in synthetic run"
    else:
        out["A5_recreate_existing_index"] = "skipped: no created index re-touched"
    # A6: theft in the last epoch (conservation-preserving; no signature by the victim exists)
    e = len(c.deltas) - 1; dl = c.deltas[e]
    (vo, vn), (to, tn) = dl[0], dl[1]
    steal = min(X, vn[3])
    f3 = list(c.final); f3[vn[0]] = set_rec(vn, bal=vn[3] - steal); f3[tn[0]] = set_rec(tn, bal=tn[3] + steal)
    out["A6_theft_last_epoch"] = vm(*forge(c, e, lambda d: [(vo, f3[vn[0]]), (to, f3[tn[0]])] + d[2:], final=f3))
    # A7: hidden slash (un-burn): drop the burn and keep the stake
    se = c.slash_epoch - 1; v = next((n for o, n in c.deltas[se] if n[0] == 1), None)
    burn = c.B
    def unburn_d(d): return [(o, set_rec(n, stake=n[4] + burn) if n[0] == 1 else n) for o, n in d]
    def unburn_st(k, st):
        if k >= se: st["B"] -= burn; st["sigma"] += burn
        return st
    f4 = list(c.final)
    if all(1 not in [o[0] for o, _ in dd] for dd in c.deltas[se + 1:]):
        f4[1] = set_rec(f4[1], stake=f4[1][4] + burn)
        out["A7_hidden_slash_unburn"] = vm(*forge(c, se, unburn_d, unburn_st, final=f4))
    else:
        out["A7_hidden_slash_unburn"] = "skipped: validator touched later (re-run with slash in last epoch)"
    # A8: final snapshot redistributed (sum unchanged, rho re-signed) without any delta saying so
    f5 = list(c.final); f5[0] = set_rec(f5[0], bal=f5[0][3] + X); f5[2] = set_rec(f5[2], bal=f5[2][3] - X)
    out["A8_final_snapshot_redistributed_resigned"] = vm(*forge(c, 0, lambda d: d, final=f5))
    # A8b: final snapshot inflated and sigma/I claims raised to match -> ScheduleG bound
    f7 = list(c.final); f7[0] = set_rec(f7[0], bal=f7[0][3] + X)
    def raise_claims(k, st):
        if k == len(c.deltas) - 1: st["sigma"] += X; st["I"] += X
        return st
    out["A8b_final_snapshot_inflated_claims_raised"] = vm(*forge(c, 0, lambda d: d, raise_claims, final=f7))
    # A9: duplicate an index inside one delta
    out["A9_duplicate_index_in_delta"] = vm(*forge(c, 1, lambda d: d + [d[-1]]))
    return {k: (v if isinstance(v, str) else {"accepted": v[0], "reason": v[1]}) for k, v in out.items()}


def temp_inflation_attack(c: Chain, X):
    """Epoch a: fake-read account u (claim it held +X) and credit X to account w.
    Epoch b > a: re-read u's *genuine* pre-a record and write the 'phantom' record (u, bal+X), while
    w's inflated record is debited back to its honest value. Every epoch conserves locally and the
    final snapshot is the honest one; the inflation exists only between epochs a and b.
    Untagged records: the phantom write cancels the phantom read -> expected ACCEPTED.
    Tagged records: the cancelling write must carry tag b+1, the phantom read carried u's old tag ->
    expected REJECTED by the final fingerprint check."""
    a, bb = 1, min(4, len(c.deltas) - 1)
    touched = [{o[0] for o, _ in d} for d in c.deltas]
    later = lambda i, lo, hi: any(i in touched[k] for k in range(lo, hi))
    us = [o[0] for o, _ in c.deltas[a] if not later(o[0], a + 1, len(c.deltas))]
    ws = [i for i in touched[a] & touched[bb] if not later(i, a + 1, bb) and not later(i, bb + 1, len(c.deltas))]
    ws = [w for w in ws if w not in us]
    if not us or not ws: return "skipped: no suitable accounts in synthetic run"
    u, w = us[0], ws[0]
    deltas = [list(d) for d in c.deltas]
    uo = next(o for o, _ in deltas[a] if o[0] == u)
    da = []
    for o, n in deltas[a]:
        if o[0] == u: da.append((set_rec(o, bal=o[3] + X), n))           # phantom read
        elif o[0] == w: da.append((o, set_rec(n, bal=n[3] + X)))         # inflated write
        else: da.append((o, n))
    deltas[a] = da
    w_infl = next(n for o, n in da if o[0] == w)
    db = []
    for o, n in deltas[bb]:
        db.append(((w_infl, n) if o[0] == w else (o, n)))                 # w debited back
    phantom = set_rec(uo, bal=uo[3] + X)
    db.append((uo, phantom if not c.tagged else set_rec(phantom, t=bb + 1)))  # cancelling write
    db.sort(key=lambda x: x[0][0])
    deltas[bb] = db
    stmts = []; prev = c.genesis_hash
    for k, ((K, st), d) in enumerate(zip(c.stmts, deltas)):
        st = dict(st); st["hD"] = H(enc_delta(d, c.tagged)).hex()
        K = statement_hash(st, prev); stmts.append((K, st)); prev = K
    # NOTE: u's live record stays 'un' (written in epoch a); in the untagged multiset the phantom
    # cancels, so the final snapshot (honest) matches.
    return verify_monetary(c.genesis, stmts, deltas, c.final, c.sched, c.tagged)


# ================================================================ netting at full scale (no crypto)
def netting(pop, dist, tx_per_epoch, n_val=7, seed=3):
    """Distinct accounts touched in one epoch of tx_per_epoch transfers (sender+receiver), plus
    proposers. dist: 'uniform' or 'zipf' (s=1). Pure counting; no signatures."""
    rng = random.Random(seed)
    if dist == "uniform":
        draw = lambda: rng.randrange(pop)
    else:
        cum = []; acc = 0.0
        for k in range(pop): acc += 1.0 / (k + 1); cum.append(acc)
        tot = cum[-1]; draw = lambda: bisect.bisect_left(cum, rng.random() * tot)
    seen = set(range(n_val))
    for _ in range(tx_per_epoch):
        seen.add(draw()); seen.add(draw())
    return len(seen)


if __name__ == "__main__":
    small = len(sys.argv) > 1 and sys.argv[1] == "small"
    if len(sys.argv) > 1 and sys.argv[1] == "sparse":
        # Attack suite on a SPARSE synthetic chain (not every account touched in every epoch), so that
        # attacks needing an untouched index (A4 temporary inflation) can be constructed. Appended to
        # the main results file by the runner.
        for tagged in (True, False):
            c = Chain(n_genesis=400, n_pool=450, epochs=6, blocks_per_epoch=30, tx_per_block=4,
                      tagged=tagged, slash_epoch=6, sign_ecc=False, seed=29).run()
            print(json.dumps({"run": "attacks_sparse", "tagged_records": tagged, "epochs": 6,
                              "blocks_per_epoch": 30, "tx_per_block_target": 4,
                              "delta_entries_per_epoch": [len(d) for d in c.deltas],
                              "adversary": "controls ALL checkpoint signers (statements re-signed)",
                              "results": attacks(c)}), flush=True)
        sys.exit(0)
    print(json.dumps({"machine": platform.platform(), "python": sys.version.split()[0],
                      "lib": "pqcrypto (PQClean)", "field": "2^255-19", "coins": 2,
                      "note": "MEASURED unless a key starts with EXTRAPOLATED_"}), flush=True)
    E, BPE = (4, 40) if small else (8, 300)
    results = {}
    for tagged in (True, False):
        c = Chain(epochs=E, blocks_per_epoch=BPE, tagged=tagged, slash_epoch=E,
                  sign_ecc=tagged).run()
        if tagged:
            fa, ma = c.full_archive_bytes(), c.mhv_archive_bytes()
            t0 = time.perf_counter(); okr, fin = replay(c); t_rep = time.perf_counter() - t0
            t0 = time.perf_counter(); okr2, _ = replay(c, check_sigs=False); t_rep_nosig = time.perf_counter() - t0
            spks = [pk for pk, _ in c.skeys]
            t0 = time.perf_counter(); oke = verify_ecc(c.stmts, c.certs, spks, c.genesis_hash, c.q); t_ecc = time.perf_counter() - t0
            t0 = time.perf_counter(); okm = verify_monetary(c.genesis, c.stmts, c.deltas, c.final, c.sched); t_mon = time.perf_counter() - t0
            same = fin == [(r[0], r[2], r[3], r[4], r[5]) for r in c.final]
            # ECC binding: modify a delta WITHOUT re-signing -> must be rejected by the ECC layer
            s_bad, d_bad, _ = forge(c, 2, lambda d: d[:-1])
            ecc_rejects_unsigned_change = not verify_ecc(s_bad, c.certs, spks, c.genesis_hash, c.q)
            print(json.dumps({"run": "end_to_end", "epochs": E, "blocks_per_epoch": BPE, "tx_per_block_target": c.tpb,
                              "n_validators": c.n_val, "quorum": c.q, "accounts_final": c.n,
                              "keygen_s": round(c.keygen_s, 2), "build_s": round(c.build_s, 2),
                              "slh_sign_ms_median": round(sorted(c.slh_sign_t)[len(c.slh_sign_t) // 2] * 1e3, 1),
                              "full_archive": fa, "mhv_archive": ma,
                              "ratio_full_over_mhv_bytes": round(fa["total"] / ma["total"], 1),
                              "ratio_full_over_mhv_excluding_snapshot": round(
                                  fa["total"] / (ma["total"] - ma["final_snapshot_bytes"]), 1),
                              "replay_ok": okr, "replay_s_with_sigs": round(t_rep, 3),
                              "replay_s_rules_only": round(t_rep_nosig, 3),
                              "ecc_ok": oke, "ecc_verify_s": round(t_ecc, 3),
                              "monetary_ok": okm, "monetary_verify_s": round(t_mon, 3),
                              "mhv_total_verify_s": round(t_ecc + t_mon, 3),
                              "speedup_replay_over_mhv": round(t_rep / (t_ecc + t_mon), 1),
                              "replay_final_state_equals_mhv_snapshot": same,
                              "ecc_rejects_delta_change_without_resign": ecc_rejects_unsigned_change}), flush=True)
        res = attacks(c)
        print(json.dumps({"run": "attacks", "tagged_records": tagged,
                          "adversary": "controls ALL checkpoint signers (statements re-signed)", "results": res}),
              flush=True)
        if tagged:
            # total ML-DSA break inside the replay window: the adversary holds EVERY ML-DSA key
            # (account and consensus). It appends a theft tx and re-certifies the last block.
            import copy
            def recert(b):
                hdr = b["hdr"]
                b["bid"] = H("blk", hdr, *[H("tx", body) for _, body, _ in b["txs"]], str(b["slash"]))
                b["cert"] = [(k, MLDSA.sign(c.vkeys[k][1], H("precommit", b["bid"]))) for k in range(c.q)]
                return b
            last = copy.deepcopy(c.blocks[-1]); used = {frm for frm, _, _ in last["txs"]}
            victim = next(r for r in c.final if r[0] >= c.n_val and r[0] < c.n_pool and r[0] not in used and r[3] > 10 ** 6)
            body = struct.pack(">32s32sQQQ", victim[2], c.addrs[0], victim[3] - 1000, 1000, victim[5] + 1)
            last["txs"].append((victim[0], body, MLDSA.sign(c.akeys[victim[0]][1], H("tx", body))))
            theft = replay(c, c.blocks[:-1] + [recert(last)])
            infl_b = copy.deepcopy(c.blocks[-1]); infl_b["reward"] += 5 * 10 ** 8
            infl = replay(c, c.blocks[:-1] + [recert(infl_b)])
            print(json.dumps({"run": "post_signature_break_window",
                              "model": "adversary holds every ML-DSA-44 secret key (simulated total break)",
                              "forged_theft_block_accepted_by_full_replay": theft[0],
                              "forged_reward_inflation_accepted_by_full_replay": infl[0],
                              "inflation_reject_reason": infl[1]}), flush=True)
    # netting at full Cairn soak rate: 10 tx/s, 1 epoch = 1 day
    for pop in (10 ** 4, 10 ** 5, 10 ** 6):
        for dist in ("uniform", "zipf"):
            tpe = 864_000 if not small else 20_000
            t0 = time.perf_counter(); k = netting(pop, dist, tpe)
            rec_bytes = 2 * REC.size * k
            blocks = 86_400
            full_soak = 105_000 * blocks                                # MEASURED 105 KB/block/node (soak)
            full_bin = blocks * (120 + 1 + 3 * 2422) + tpe * (88 + 2420)  # binary model, N=4
            print(json.dumps({"run": "netting", "population": pop, "activity": dist, "tx_per_epoch": tpe,
                              "distinct_touched": k, "delta_bytes_per_epoch": rec_bytes,
                              "EXTRAPOLATED_full_archive_per_day_soak_hexjson_bytes": full_soak,
                              "EXTRAPOLATED_full_archive_per_day_binary_bytes": full_bin,
                              "ratio_soak_over_delta": round(full_soak / rec_bytes, 1),
                              "ratio_binary_over_delta": round(full_bin / rec_bytes, 1),
                              "EXTRAPOLATED_delta_bytes_per_year": rec_bytes * 365,
                              "count_s": round(time.perf_counter() - t0, 2)}), flush=True)
