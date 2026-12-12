"""
Reproducible source-tree hash manifest for the release candidate.

    python audit/pq_bench/gen_source_hashes.py [REF]          # write audit/pq_bench/source_hashes.json
    python audit/pq_bench/gen_source_hashes.py --check [REF]  # verify the committed manifest, exit 1 on mismatch

CONVENTION: each hash is SHA-256 of the file's bytes AS COMMITTED in git at REF (default HEAD),
read with `git show REF:path`. Git stores text with LF endings, so the manifest is identical on
Linux, macOS and Windows regardless of local checkout settings.

Why this exists: the Phase VIII manifest was produced by an uncommitted one-off script that hashed
WORKING-TREE bytes on Windows. Some files were CRLF in the working tree and others LF, so 10 of 60
entries never matched the committed files on any LF platform (their content was correct; only the
line-ending convention differed). This script removes that dependence on the local checkout.

File set: every tracked *.py directly inside proto/ and audit/pq_bench/ (non-recursive), the same
set the Phase VIII script covered, restricted to tracked files.
Aggregate: sha256("".join(f"{path}:{hash}" for sorted entries)), the same formula as Phase VIII.
"""
import hashlib, json, subprocess, sys

MANIFEST = "audit/pq_bench/source_hashes.json"
DIRS = ("proto", "audit/pq_bench")


def _git(*args) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def build(ref: str) -> dict:
    names = _git("ls-tree", "-r", "--name-only", ref).decode().splitlines()
    files = sorted(n for n in names
                   if n.endswith(".py") and n.rsplit("/", 1)[0] in DIRS)
    entries = {p: hashlib.sha256(_git("show", f"{ref}:{p}")).hexdigest() for p in files}
    agg = hashlib.sha256("".join(f"{k}:{v}" for k, v in sorted(entries.items())).encode()).hexdigest()
    out = dict(entries)
    out["_aggregate_sha256"] = agg
    out["_count"] = len(entries)
    out["_convention"] = "sha256 of git blob bytes at _source_ref (LF); see gen_source_hashes.py"
    out["_source_ref"] = _git("rev-parse", ref).decode().strip()
    return out


def check(ref: str) -> int:
    # Compare the manifest committed at REF with the files committed at REF itself, so any code
    # change made after the manifest was generated shows up as a mismatch.
    want = json.loads(_git("show", f"{ref}:{MANIFEST}"))
    got = build(ref)
    bad = [k for k in set(want) | set(got)
           if not k.startswith("_") and want.get(k) != got.get(k)]
    agg_ok = want.get("_aggregate_sha256") == got["_aggregate_sha256"]
    print(f"manifest at {ref}: files={got['_count']} mismatches={len(bad)} aggregate_ok={agg_ok} "
          f"(manifest generated from {str(want.get('_source_ref', '?'))[:12]})")
    for k in sorted(bad):
        print("  MISMATCH", k)
    return 0 if (not bad and agg_ok) else 1


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--check"]
    ref = args[0] if args else "HEAD"
    if "--check" in sys.argv:
        sys.exit(check(ref))
    m = build(ref)
    with open(MANIFEST, "w", newline="\n") as f:
        json.dump(m, f, indent=1)
        f.write("\n")
    print(f"files: {m['_count']}  aggregate: {m['_aggregate_sha256']}  source_ref: {m['_source_ref'][:12]}")
