"""
proto.scheme_check: list accounts whose address uses a signature scheme the chain does not accept (V-099).

Since V-099 the chain accepts one scheme, ML-DSA-44. An account whose address names another scheme
(ML-DSA-65, SLH-DSA, or an unknown one) can no longer send, bond or vote. Run this on a copy of a
test network's chain before upgrading its validators, to see whether any coins would be stranded.
It only reads the database.

  python -m proto.scheme_check <node datadir | chain.db>

Exit status: 0 if every account uses ML-DSA-44, 1 if some do not (they are listed), 2 on error.
"""
import os, sqlite3, sys
from . import codec
from .crypto_core import parse_address, AddressError, is_consensus_suite
from .txmodel import ACCT


def stranded(db_path):
    """[(address, suite or None, balance, stake)] for every account the chain would not let spend."""
    uri = "file:" + os.path.abspath(db_path) + "?mode=ro"
    con = sqlite3.connect(uri, uri=True)
    try:
        rows = con.execute("SELECT key, value FROM leaves WHERE substr(key, 1, ?) = ?",
                           (len(ACCT), ACCT)).fetchall()
    finally:
        con.close()
    out = []
    for k, v in rows:
        addr = bytes(k)[len(ACCT):].decode("utf-8", "replace")
        try: suite = parse_address(addr)[0]
        except AddressError: suite = None
        if suite is not None and is_consensus_suite(suite):
            continue
        a = codec.decode(bytes(v))
        if a.get("bal", 0) or a.get("stake", 0):
            out.append((addr, suite, a.get("bal", 0), a.get("stake", 0)))
    return sorted(out)


def main(argv):
    if len(argv) != 1:
        print(__doc__); return 2
    p = argv[0]
    if os.path.isdir(p): p = os.path.join(p, "chain.db")
    if not os.path.isfile(p):
        print(f"no chain database at {p}"); return 2
    try:
        bad = stranded(p)
    except sqlite3.Error as e:
        print(f"cannot read {p}: {e}"); return 2
    if not bad:
        print("every account with a balance or stake uses ML-DSA-44"); return 0
    print(f"{len(bad)} account(s) with coins use a signature scheme the chain does not accept:")
    for addr, suite, bal, stake in bad:
        kind = "not a valid address" if suite is None else f"scheme {suite}"
        print(f"  {addr}  ({kind})  balance {bal} peb, stake {stake} peb")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
