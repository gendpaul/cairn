"""
acvp_conformance.py — OFFICIAL NIST ACVP validation-vector testing for ML-DSA (Phase VIII §6).

Downloads the official NIST ACVP-Server test vectors (keyGen / sigGen / sigVer, FIPS 204) and
runs the project's ML-DSA implementation against them. These are the REAL published vectors, not
internally generated deterministic tests.

Run:  python audit/pq_bench/acvp_conformance.py
(Downloads ~25 MB into audit/acvp_vectors/ on first run; cached thereafter.)
"""
import sys, os, json, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

CLS = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}
BASE = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/"
DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "acvp_vectors")
FILES = {
    "keygen_prompt": "ML-DSA-keyGen-FIPS204/prompt.json",
    "keygen_expected": "ML-DSA-keyGen-FIPS204/expectedResults.json",
    "siggen_prompt": "ML-DSA-sigGen-FIPS204/prompt.json",
    "siggen_expected": "ML-DSA-sigGen-FIPS204/expectedResults.json",
    "sigver_prompt": "ML-DSA-sigVer-FIPS204/prompt.json",
    "sigver_expected": "ML-DSA-sigVer-FIPS204/expectedResults.json",
}


def load(name):
    os.makedirs(DIR, exist_ok=True)
    path = os.path.join(DIR, name + ".json")
    if not os.path.exists(path):
        url = BASE + FILES[name]
        print(f"  downloading {name} …")
        d = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "acvp"}), timeout=60).read()
        open(path, "wb").write(d)
    return json.load(open(path))


def expected_map(e):
    return {t["tcId"]: t for gg in e["testGroups"] for t in gg["tests"]}


def run():
    print("OFFICIAL NIST ACVP conformance — ML-DSA (FIPS 204)")
    results = {}
    # keyGen: seed -> (pk, sk)
    p, e = load("keygen_prompt"), load("keygen_expected"); exp = expected_map(e)
    ok = bad = 0
    for gg in p["testGroups"]:
        cls = CLS[gg["parameterSet"]]
        for t in gg["tests"]:
            pk, sk = cls.key_derive(bytes.fromhex(t["seed"])); x = exp[t["tcId"]]
            if pk.hex() == x["pk"].lower() and sk.hex() == x["sk"].lower(): ok += 1
            else: bad += 1
    results["keyGen (all param sets)"] = (ok, bad, 0)

    # sigGen: deterministic + pure + external interface
    p, e = load("siggen_prompt"), load("siggen_expected"); exp = expected_map(e)
    ok = bad = skip = 0
    for gg in p["testGroups"]:
        if gg.get("preHash") != "pure" or gg.get("signatureInterface") != "external" or not gg.get("deterministic"):
            skip += len(gg["tests"]); continue
        cls = CLS[gg["parameterSet"]]
        for t in gg["tests"]:
            sig = cls.sign(bytes.fromhex(t["sk"]), bytes.fromhex(t["message"]),
                           ctx=bytes.fromhex(t.get("context") or ""), deterministic=True)
            if sig.hex() == exp[t["tcId"]]["signature"].lower(): ok += 1
            else: bad += 1
    results["sigGen (pure, deterministic)"] = (ok, bad, skip)

    # sigVer: pure + external
    p, e = load("sigver_prompt"), load("sigver_expected"); exp = expected_map(e)
    ok = bad = skip = 0
    for gg in p["testGroups"]:
        if gg.get("preHash") != "pure" or gg.get("signatureInterface") != "external":
            skip += len(gg["tests"]); continue
        cls = CLS[gg["parameterSet"]]
        for t in gg["tests"]:
            try: res = cls.verify(bytes.fromhex(t["pk"]), bytes.fromhex(t["message"]),
                                  bytes.fromhex(t["signature"]), ctx=bytes.fromhex(t.get("context") or ""))
            except Exception: res = False
            if bool(res) == bool(exp[t["tcId"]]["testPassed"]): ok += 1
            else: bad += 1
    results["sigVer (pure)"] = (ok, bad, skip)

    print("=" * 70)
    total_bad = 0
    for name, (ok, bad, skip) in results.items():
        total_bad += bad
        print(f"  {name:32s}: {ok:4d} match, {bad} mismatch, {skip} skipped")
    print("=" * 70)
    print("Skipped = hedged/non-deterministic sigGen (ACVP supplies rnd the library API can't inject),"
          "\n          HashML-DSA (preHash) and external-mu interfaces — documented, not failures.")
    print("SLH-DSA ACVP: NOT run here (pqcrypto reference exposes no seed-based keygen API) — pending.")
    print("RESULT:", "ALL OFFICIAL ACVP VECTORS MATCH" if total_bad == 0 else f"{total_bad} MISMATCHES")
    return total_bad == 0


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
