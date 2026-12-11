"""
proto.genesis_gen — reproducible experimental-testnet genesis generator (Phase VIII §10).

Produces a canonical, deterministic genesis document from a public validator-set description and
emits a publicly verifiable checksum. Experimental tokens are explicitly labeled; NO hidden
allocations; NO permanent founder authority. This is a TESTNET genesis — it confers NO claim on
any future mainnet CRN.

Usage:
  python -m proto.genesis_gen <validators.json> [out.json]
validators.json: {"network_id":"cairn-testnet-0","validators":[{"operator":"...","address":"crn...","stake":100,"balance":0}, ...]}
"""
from __future__ import annotations
import sys, json, hashlib
from .monetary import PEB, CAP_PEB, validate_genesis_supply


def build_genesis(spec: dict) -> dict:
    net = spec["network_id"]
    assert net and net != "cairn-mainnet", "must be a distinct, non-mainnet testnet id"
    vals = spec["validators"]
    assert vals, "need at least one validator"
    allocations = []
    seen = set()
    for v in vals:
        a = v["address"]
        assert a not in seen, f"duplicate address {a}"       # no double allocation
        seen.add(a)
        bal = int(v.get("balance", 0)); stake = int(v.get("stake", 0))
        assert bal >= 0 and stake >= 0
        allocations.append({"address": a, "balance": bal, "stake": stake,
                            "operator": v.get("operator", "unknown")})
    total = sum(x["balance"] + x["stake"] for x in allocations)
    validate_genesis_supply(total)                           # <= 100M cap
    # operator-level concentration (independent operators, NOT keys)
    by_op = {}
    for x in allocations:
        by_op[x["operator"]] = by_op.get(x["operator"], 0) + x["stake"]
    tot_stake = sum(by_op.values()) or 1
    concentration = {op: round(100 * s / tot_stake, 2) for op, s in sorted(by_op.items())}
    doc = {
        "network_id": net,
        "label": "EXPERIMENTAL TESTNET — tokens have NO monetary value and confer NO claim to mainnet CRN",
        "cap_CRN": CAP_PEB // PEB,
        "genesis_supply_peb": total,
        "genesis_supply_CRN": total / PEB,
        "allocations": sorted(allocations, key=lambda x: x["address"]),   # canonical order
        "operator_stake_concentration_pct": concentration,
        "independent_operators": len(by_op),
        "validator_keys": len(allocations),
        "monetary_rules": {"hard_cap_CRN": CAP_PEB // PEB, "discretionary_mint": False,
                           "perpetual_inflation": False, "schedule": "Schedule G (PROVISIONAL)"},
        "no_hidden_allocations": True,
        "no_permanent_founder_authority": True,
    }
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    doc["genesis_checksum_sha256"] = hashlib.sha256(canonical).hexdigest()
    return doc


if __name__ == "__main__":
    spec = json.load(open(sys.argv[1]))
    doc = build_genesis(spec)
    out = sys.argv[2] if len(sys.argv) > 2 else None
    s = json.dumps(doc, indent=2)
    if out: open(out, "w").write(s)
    print(s)
    print("\nGENESIS CHECKSUM (publish this):", doc["genesis_checksum_sha256"])
    print(f"independent operators: {doc['independent_operators']} | validator keys: {doc['validator_keys']}")
    print("operator stake concentration %:", doc["operator_stake_concentration_pct"])
