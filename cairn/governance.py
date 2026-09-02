"""On-chain governance for Cairn.

Cairn is a commons, so its rules must be able to evolve — but without letting a
whale buy the outcome (plutocracy) or freezing solid (ossification). Both are
documented failure modes. Governance therefore reuses the *exact same* weight as
consensus: capped, contribution-aware, and personhood-gated. If you can't
dominate block production, you can't dominate the vote either.

Mechanics:
  - Any active steward may submit a PROPOSE transaction. Voting power is
    **snapshotted at that moment** — so no one can shuffle stake mid-vote to swing
    it.
  - Stewards cast VOTE transactions (yes/no) during a fixed window.
  - When the window closes, the proposal is tallied and — if it clears quorum and
    a majority — **auto-enacted** at that block, deterministically.

What can be governed (extensible):
  - `set_max_weight_share` — the anti-whale influence cap itself.
  - `add_attester` / `remove_attester` — the trusted-attester set that underpins
    Sybil resistance. This is the loop-closer: the community, not a fixed genesis
    list, decides who may vouch for identities.
"""

from __future__ import annotations

from dataclasses import dataclass, field

VOTING_PERIOD = 5          # blocks a proposal stays open (short, for demonstration)
QUORUM_FRACTION = 0.34     # fraction of snapshot voting power that must participate

SET_MAX_WEIGHT_SHARE = "set_max_weight_share"
ADD_ATTESTER = "add_attester"
REMOVE_ATTESTER = "remove_attester"
PROPOSAL_KINDS = {SET_MAX_WEIGHT_SHARE, ADD_ATTESTER, REMOVE_ATTESTER}

# Bounds for governable parameters, so a passed proposal cannot brick the chain
# (e.g. setting the influence cap to 0 would halt block production).
MIN_WEIGHT_SHARE_MILLI = 100   # never below 10%
MAX_WEIGHT_SHARE_MILLI = 1000  # never above 100% (i.e. "no cap")


def validate_payload(kind: str, payload: dict) -> bool:
    """Reject structurally-invalid or out-of-range proposal payloads up front."""
    if kind == SET_MAX_WEIGHT_SHARE:
        v = payload.get("value")
        return isinstance(v, int) and MIN_WEIGHT_SHARE_MILLI <= v <= MAX_WEIGHT_SHARE_MILLI
    if kind in (ADD_ATTESTER, REMOVE_ATTESTER):
        pub = payload.get("attester_pub", "")
        if not isinstance(pub, str) or len(pub) != 64:
            return False
        try:
            bytes.fromhex(pub)
        except ValueError:
            return False
        return True
    return False


@dataclass
class GovParams:
    """Runtime protocol parameters that governance is allowed to change.

    `max_weight_share_milli` is the influence cap in per-mille (300 = 30%), an
    integer so it feeds the deterministic consensus math exactly.
    """
    max_weight_share_milli: int = 300


@dataclass
class Proposal:
    id: str
    proposer: str
    kind: str
    payload: dict
    created_height: int
    voting_end: int
    snapshot: dict[str, float]              # eligible voter -> voting weight at creation
    votes: dict[str, bool] = field(default_factory=dict)
    status: str = "pending"                 # pending / enacted / failed
    tally: dict = field(default_factory=dict)


class Governance:
    def __init__(self) -> None:
        self.params = GovParams()
        self.proposals: dict[str, Proposal] = {}

    # ---- proposal lifecycle ----------------------------------------------
    def create_proposal(self, pid: str, proposer: str, kind: str, payload: dict,
                        height: int, snapshot: dict[str, float]) -> tuple[bool, str]:
        if kind not in PROPOSAL_KINDS:
            return False, f"unknown proposal kind: {kind}"
        if pid in self.proposals:
            return False, "duplicate proposal id"
        if not snapshot:
            return False, "no eligible voters"
        self.proposals[pid] = Proposal(
            id=pid, proposer=proposer, kind=kind, payload=dict(payload),
            created_height=height, voting_end=height + VOTING_PERIOD,
            snapshot=dict(snapshot),
        )
        return True, "proposal created"

    def cast_vote(self, pid: str, voter: str, approve: bool, height: int) -> tuple[bool, str]:
        p = self.proposals.get(pid)
        if p is None:
            return False, "no such proposal"
        if p.status != "pending" or height > p.voting_end:
            return False, "voting closed"
        if voter not in p.snapshot:
            return False, "not an eligible voter (not a steward at proposal creation)"
        p.votes[voter] = bool(approve)
        return True, "vote recorded"

    def is_open(self, pid: str, height: int) -> bool:
        p = self.proposals.get(pid)
        return p is not None and p.status == "pending" and height <= p.voting_end

    # ---- finalisation (called once per block) ----------------------------
    def finalize_due(self, height: int, registry, params: GovParams) -> list[Proposal]:
        """Tally and enact any proposal whose voting window has closed."""
        enacted: list[Proposal] = []
        for p in self.proposals.values():
            if p.status != "pending" or height < p.voting_end:
                continue
            total = sum(p.snapshot.values()) or 1.0
            voted = sum(p.snapshot[a] for a in p.votes)
            yes = sum(p.snapshot[a] for a, v in p.votes.items() if v)
            no = voted - yes
            quorum_met = voted >= QUORUM_FRACTION * total
            passed = quorum_met and yes > no
            p.tally = {
                "total": round(total, 6), "voted": round(voted, 6),
                "yes": round(yes, 6), "no": round(no, 6),
                "quorum_met": quorum_met, "passed": passed,
            }
            if passed:
                self._enact(p, registry, params)
                p.status = "enacted"
                enacted.append(p)
            else:
                p.status = "failed"
        return enacted

    def _enact(self, p: Proposal, registry, params: GovParams) -> None:
        if not validate_payload(p.kind, p.payload):
            return  # defensive: never enact an out-of-range change
        if p.kind == SET_MAX_WEIGHT_SHARE:
            v = int(p.payload["value"])
            params.max_weight_share_milli = max(MIN_WEIGHT_SHARE_MILLI,
                                                min(MAX_WEIGHT_SHARE_MILLI, v))
        elif p.kind == ADD_ATTESTER:
            registry.add_trusted_attester(p.payload["attester_pub"])
        elif p.kind == REMOVE_ATTESTER:
            registry.trusted_attesters.discard(p.payload["attester_pub"])

    # ---- serialisation (for the state-root commitment) -------------------
    def snapshot_for_root(self) -> dict:
        return {
            "params": {"max_weight_share_milli": self.params.max_weight_share_milli},
            "proposals": {
                pid: {
                    "kind": p.kind, "status": p.status, "voting_end": p.voting_end,
                    "payload": p.payload,
                    "votes": {a: p.votes[a] for a in sorted(p.votes)},
                    "tally": p.tally,
                }
                for pid, p in sorted(self.proposals.items())
            },
        }
