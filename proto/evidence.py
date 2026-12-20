"""
proto.evidence — signed consensus messages, and the proofs a block may carry about them (V-030).

Pure functions, shared by networking (bft_net), execution (consensus_min) and sync (finality), so
that all three apply ONE definition of a valid vote, a valid certificate and valid evidence.

  * vote_bytes / proposal_bytes  canonical signed preimages. On a chain with on-chain admission the
                                 preimage also binds the CHAIN ID (hash of genesis): without it, a key
                                 reused on a relaunched testnet would produce, at equal heights, vote
                                 pairs that look exactly like a double-sign (V-058).
  * block_id                     full SHA-256 of the canonical block (V-057: was cut to 96 bits).
  * check_commit                 a block's proof of who precommitted an earlier block (liveness).
  * check_evidence               two conflicting votes by one validator at one (height, round, step).

Everything inside a block uses the STRICT vote form: exact keys, lowercase hex, "" for NIL. The
signature does not distinguish a NIL vote sent as null from one sent as "", so comparing raw fields
would let anyone turn a single honest NIL vote into "two conflicting votes".
"""
from __future__ import annotations
import hashlib
from collections import OrderedDict
from . import codec
from .crypto_core import address, CONSENSUS_SUITE

SUITE = CONSENSUS_SUITE      # V-099: votes, proposals and evidence are ML-DSA-44 only
PREVOTE, PRECOMMIT = "prevote", "precommit"
VOTE_KEYS = ("h", "r", "s", "b", "v", "pk", "sig")
MAX_EVIDENCE_PER_BLOCK = 8


class EvidenceError(Exception): pass


# ---- preimages and ids ----
def vote_bytes(height, rnd, step, block_hash, chain=None, v=None):
    d = {"h": height, "r": rnd, "s": step, "b": block_hash or ""}
    if chain: d["c"] = chain                 # absent on chains without admission (RC2 preimage)
    if v: d["v"] = v                         # V-094: signed with a registered consensus key
    return codec.encode(d)

def proposal_bytes(height, rnd, bid, valid_round, chain=None, qc=None, v=None):
    # step "propose" can never be parsed as a vote; valid_round is shifted (the codec is unsigned)
    d = {"h": height, "r": rnd, "s": "propose", "b": bid, "vr": valid_round + 1}
    if chain: d["c"] = chain
    if qc: d["q"] = qc                       # V-079: the attached certificate (qc_digest), when there is one
    if v: d["v"] = v                         # V-094: signed with a registered consensus key
    return codec.encode(d)

def signer(keys, v):
    """V-094: (address the signing key must hash to, validator named in the preimage or None) for
    validator `v` under `keys`, the consensus keys in force at the message's height
    (proto.admission.keys_at). A validator with a registered consensus key signs with it, and its
    signature also covers its address: without that, an account that registered someone else's key
    could relabel that validator's votes as its own (and two accounts sharing a key could be framed
    for double-signing with each other's votes). Without a registered key the account key signs the
    old preimage."""
    k = keys.get(v) if keys else None
    return (k, v) if k else (v, None)

def qc_digest(qc, qc_sigs) -> str:
    """V-079: what a re-proposal's signature covers of the certificate attached to it (the QC and the
    signed prevotes backing it, as sent). Unsigned, anyone relaying an honest re-proposal could strip
    or thin the certificate and have that copy arrive first, so nodes saw an unproven re-proposal and
    prevoted nil: a liveness attack needing no key."""
    return hashlib.sha256(codec.encode({"qc": qc, "sigs": list(qc_sigs or [])})).hexdigest()

def block_id(blk) -> str:
    from .p2p import block_to_dict           # lazy: p2p imports consensus_min
    return hashlib.sha256(codec.encode(block_to_dict(blk))).hexdigest()


# ---- signature check with a bounded memo of successes ----
_OK: "OrderedDict[bytes, bool]" = OrderedDict(); _OK_CAP = 50_000

def verify_sig(reg, signer: str, pk_hex: str, msg: bytes, sig_hex: str) -> bool:
    """True iff pk hashes to `signer` and signed `msg`. A vote is checked on arrival, again in the
    block that carries it (twice: trial and real execution); successes are remembered, failures not."""
    try:
        pk = bytes.fromhex(pk_hex); sig = bytes.fromhex(sig_hex)
    except (ValueError, TypeError):
        return False
    key = hashlib.sha256(b"%d|%d|" % (len(pk), len(msg)) + signer.encode() + pk + msg + sig).digest()
    if key in _OK: return True
    if address(SUITE, pk) != signer or not reg.verify(SUITE, "vote", pk, msg, sig):
        return False
    _OK[key] = True
    while len(_OK) > _OK_CAP:
        try: _OK.popitem(last=False)
        except KeyError: break
    return True


def strict_vote(m: dict) -> dict:
    """The canonical in-block form of a verified wire vote. Hex is re-encoded: a relay can change its
    case without breaking the signature, and must not be able to spoil the block that carries it."""
    return {"h": m["h"], "r": m["r"], "s": m["s"], "b": m["b"] or "", "v": m["v"],
            "pk": bytes.fromhex(m["pk"]).hex(), "sig": bytes.fromhex(m["sig"]).hex()}

def _is_int(x): return isinstance(x, int) and not isinstance(x, bool) and x >= 0

# ---- V-064: shape of consensus messages as received, checked before any other use ----
_HEXCH = frozenset("0123456789abcdef")
def _hexs(x, maxlen): return type(x) is str and len(x) <= maxlen and not len(x) % 2 and _HEXCH.issuperset(x)
def _u(x, hi=(1 << 63) - 1): return type(x) is int and 0 <= x <= hi
def _s(x, maxlen=128): return type(x) is str and len(x) <= maxlen

_VOTE_WIRE = frozenset(("t", "h", "r", "s", "b", "v", "pk", "sig", "again"))
_PROP_WIRE = frozenset(("t", "r", "bid", "blk", "v", "vr", "pk", "sig", "qc", "qc_sigs"))
_QC_WIRE = frozenset(("h", "r", "bh", "vset", "voters"))

def wire_vote_ok(m) -> bool:
    """A gossiped vote: integer height and round (a string round once broke every node's vote
    tally, V-064), a known step, block id a hex string or null (NIL), lowercase hex key and signature."""
    return (type(m) is dict and m.keys() <= _VOTE_WIRE and _u(m.get("h")) and _u(m.get("r"), 1 << 20) and m.get("s") in (PREVOTE, PRECOMMIT)
            and (m.get("b") is None or _s(m.get("b"))) and _s(m.get("v"))
            and _hexs(m.get("pk"), 8192) and _hexs(m.get("sig"), 32768)
            and (m.get("again") is None or _u(m.get("again"), 1 << 20)))

def wire_prop_ok(m) -> bool:
    """A gossiped proposal's own fields (the block body is checked by p2p.block_from_dict)."""
    if not (type(m) is dict and m.keys() <= _PROP_WIRE and type(m.get("blk")) is dict and _s(m.get("bid")) and _s(m.get("v"))
            and _u(m.get("r"), 1 << 20) and _hexs(m.get("pk"), 8192) and _hexs(m.get("sig"), 32768)):
        return False
    vr = m.get("vr", -1)
    if type(vr) is not int or not -1 <= vr < (1 << 20): return False
    if "qc" in m:
        qc, sigs = m["qc"], m.get("qc_sigs", [])
        if not (type(qc) is dict and qc.keys() <= _QC_WIRE and _u(qc.get("h")) and _u(qc.get("r"), 1 << 20) and _s(qc.get("bh"))
                and _s(qc.get("vset")) and type(qc.get("voters")) is list
                and len(qc["voters"]) <= 4096 and all(_s(v) for v in qc["voters"])
                and type(sigs) is list and len(sigs) <= 4096 and all(wire_vote_ok(sv) for sv in sigs)):
            return False
    return True

def check_vote(reg, m, chain, keys=None):
    """Raise unless `m` is a strict-form vote with a valid signature (by the consensus key in `keys`,
    if the validator has one there; else by its account key)."""
    if not isinstance(m, dict) or tuple(sorted(m)) != tuple(sorted(VOTE_KEYS)):
        raise EvidenceError("vote: wrong fields")
    if not (_is_int(m["h"]) and _is_int(m["r"])) or m["s"] not in (PREVOTE, PRECOMMIT):
        raise EvidenceError("vote: bad height/round/step")
    if not all(isinstance(m[k], str) for k in ("b", "v", "pk", "sig")):
        raise EvidenceError("vote: bad field type")
    if m["pk"] != m["pk"].lower() or m["sig"] != m["sig"].lower() or " " in m["pk"] + m["sig"]:
        raise EvidenceError("vote: non-canonical hex")
    want, sv = signer(keys, m["v"])
    if not verify_sig(reg, want, m["pk"], vote_bytes(m["h"], m["r"], m["s"], m["b"], chain, sv), m["sig"]):
        raise EvidenceError("vote: bad signature")


# ---- commit record (who precommitted block `bid` at `height`) ----
def check_commit(reg, votes, height, bid, vset: dict, chain, keys=None) -> set:
    """Raise unless `votes` is a >2/3 precommit certificate for (height, bid), ALL FROM ONE ROUND,
    with no duplicate, unknown, unsorted or invalid vote in it. Returns the set of signers."""
    if not isinstance(votes, list) or not votes or len(votes) > len(vset):
        raise EvidenceError("commit: missing or oversized")
    prev = ""
    for m in votes:
        if not isinstance(m, dict) or not isinstance(m.get("v"), str) or m["v"] <= prev:
            raise EvidenceError("commit: votes not strictly sorted by validator")
        prev = m["v"]
        if m["v"] not in vset: raise EvidenceError("commit: signer not in the set")
        if (m.get("h"), m.get("r"), m.get("s"), m.get("b")) != (height, votes[0].get("r"), PRECOMMIT, bid):
            raise EvidenceError("commit: vote for another height, round, step or block")
    if sum(vset[m["v"]] for m in votes) * 3 <= sum(vset.values()) * 2:
        raise EvidenceError("commit: below quorum")
    for m in votes: check_vote(reg, m, chain, keys)
    return {m["v"] for m in votes}


# ---- double-sign evidence ----
def make_evidence(m1: dict, m2: dict) -> dict:
    a, b = sorted((strict_vote(m1), strict_vote(m2)), key=lambda m: m["b"])
    return {"a": a, "b": b}

def check_evidence(reg, ev, chain, keys=None) -> tuple:
    """Raise unless `ev` proves one key signed two different values at one (height, round, step).
    Returns (validator, height). Set membership, age, repeat checks and `keys` (the consensus keys in
    force at that height) need state: see admission."""
    if not isinstance(ev, dict) or sorted(ev) != ["a", "b"]:
        raise EvidenceError("evidence: wrong fields")
    a, b = ev["a"], ev["b"]
    for m in (a, b):
        if not isinstance(m, dict) or tuple(sorted(m)) != tuple(sorted(VOTE_KEYS)):
            raise EvidenceError("evidence: wrong vote fields")
    if any(a[k] != b[k] for k in ("h", "r", "s", "v", "pk")):
        raise EvidenceError("evidence: votes are not for the same height, round, step and validator")
    if not (isinstance(a["b"], str) and isinstance(b["b"], str)) or not a["b"] < b["b"]:
        raise EvidenceError("evidence: votes do not conflict, or are not in canonical order")
    check_vote(reg, a, chain, keys); check_vote(reg, b, chain, keys)
    return a["v"], a["h"]
