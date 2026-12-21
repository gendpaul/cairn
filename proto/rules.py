"""
proto.rules — chain-rule activation and the database format version (U-1, U-7; RC8).

A test network relaunches to change a rule. A main network cannot: a release that changes a rule
must carry the old and the new rule and switch from one to the other at an agreed block, and new
nodes must still check every older block under the rule it was made under. This module is the one
place that decides which rule applies. A later release writes each changed rule as

    if rules.rule_active("name", state, height): <new rule>
    else:                                        <old rule>

and adds an entry for "name" to RULES. **RC8 has none: every rule applies at every height**, exactly
as before; nothing below changes a block, a state or a root while RULES is empty.

Activation (Bitcoin's two methods):
  {"height": H}  active in blocks of height H and above. For an emergency fix, H must be above the
                 highest height at which any validator has signed (docs/UPGRADES.md, "If an upgrade
                 fails"): a validator locked on a block the new rule refuses could otherwise never
                 finish that height.
  {"mtp": T}     a flag day: active from the first block whose PARENT's median time past is at or
                 after T (Unix seconds). The parent's MTP is chain state (proto.blocktime), so every
                 node switches at the same block whatever its own clock says, as with Bitcoin's
                 BIP 9 / BIP 113 timing.

`begin_block` runs at the start of every block's execution (proto.consensus_min.execute_block). In
the first block where a rule is active it records that height in the state (`sys:rules:<name>`),
so the switch is covered by the state root, and from then on the rule is active whatever the MTP
does. An entry may also name `migrate(state, height)`: a change to the state made in that same
block, before its transactions, as part of the chain rules (every node, the same block, the same
root). A migration must be deterministic and must not depend on the node's clock or files.

Validity is judged on the state BEFORE the block (the parent's state) everywhere: in
Node.check_block, in a proposer's trial of transactions, in the mempool and when syncing. All of
them pass that state (or its MTP) and the block's height, so they agree.

The node DATABASE (not the chain state) has a format number too, DB_FORMAT, kept in the node's
meta table. A release that changes the database layout raises DB_FORMAT and adds the conversion
from the previous format to DB_MIGRATIONS; Node opens an older database by converting it, and
refuses a newer one (written by a later release: an older release would misread it).
"""
from __future__ import annotations
from . import codec
from . import blocktime as bt

RULES: dict = {}                 # name -> {"height": H} | {"mtp": T}, optional "migrate"; RC8: empty
K_ACTIVE = b"sys:rules:"         # + name -> the height of the first block the rule applied in

DB_FORMAT = 1                    # the node database layout of RC7/RC8 (an unnumbered database is format 1)
DB_MIGRATIONS: dict = {}         # format f -> fn(node) converting a format-f database to f + 1


def check_table(table: dict) -> dict:
    """Refuse a malformed table (at import for RULES; a typo must not silently disable a rule)."""
    for name, ent in table.items():
        if not isinstance(name, str) or not name or not isinstance(ent, dict):
            raise ValueError(f"rules: bad entry {name!r}")
        kinds = [k for k in ("height", "mtp") if k in ent]
        if len(kinds) != 1 or type(ent[kinds[0]]) is not int or ent[kinds[0]] < 1:
            raise ValueError(f"rules: {name!r} needs exactly one of height or mtp, a whole number >= 1")
        if set(ent) - {"height", "mtp", "migrate"}:
            raise ValueError(f"rules: {name!r} has unknown fields")
        if "migrate" in ent and not callable(ent["migrate"]):
            raise ValueError(f"rules: {name!r} migrate must be a function")
    return table


check_table(RULES)


def _entry(name, table):
    t = RULES if table is None else table
    if name not in t:
        raise KeyError(f"unknown chain rule {name!r}: add it to proto.rules.RULES")
    return t[name]


def activated_at(state, name: str):
    """The height of the first block in which rule `name` applied, if recorded in `state`."""
    raw = state.t.get(K_ACTIVE + name.encode())
    return codec.decode(raw) if raw is not None else None


def rule_active(name: str, state_or_mtp, height: int, table: dict | None = None) -> bool:
    """Does rule `name` apply in the block at `height`? `state_or_mtp`: the state before that block
    (the parent's state) or the parent's median time past (None on a chain without block times)."""
    ent = _entry(name, table)
    if "height" in ent:
        return height >= ent["height"]
    if state_or_mtp is None or isinstance(state_or_mtp, int):
        mtp = state_or_mtp
    else:
        if activated_at(state_or_mtp, name) is not None:
            return True                              # recorded in the state: active from then on
        mtp = bt.median_time_past(state_or_mtp)
    return mtp is not None and mtp >= ent["mtp"]


def begin_block(state, height: int, table: dict | None = None) -> list:
    """Chain rule, first step of executing a block: record the rules that apply for the first time in
    this block and run their migrations. Returns their names. Writes nothing while the table is empty."""
    t = RULES if table is None else table
    if not t:
        return []
    out = []
    for name in sorted(t):
        if activated_at(state, name) is not None or not rule_active(name, state, height, t):
            continue
        state._w(K_ACTIVE + name.encode(), codec.encode(height))
        mig = t[name].get("migrate")
        if mig is not None:
            mig(state, height)
        out.append(name)
    return out


def open_db(node, migrations: dict | None = None, current: int | None = None):
    """Node database format (node-local, not chain state). Called by Node when it opens a database:
    a new (empty) database gets the current format; an unnumbered one with a chain in it is format 1
    (RC7 and RC8 share it); an older one is converted, one format at a time, each step recorded as it
    completes (so a conversion must be safe to run again if the node stops during it); a newer one
    is refused."""
    migs = DB_MIGRATIONS if migrations is None else migrations
    cur = DB_FORMAT if current is None else current
    v = node._meta("db_format", None)
    if v is None:
        empty = node._meta("height", None) is None and \
            node.db.execute("SELECT 1 FROM leaves LIMIT 1").fetchone() is None
        v = cur if empty else 1
        node._set_meta("db_format", v)
    if type(v) is not int or v < 1 or v > cur:
        node.db.close()
        raise ValueError(f"this chain database has format {v!r}, written by a later release; this software "
                         f"reads format {cur} and older. Use the newer release (docs/UPGRADES.md)")
    while v < cur:
        if v not in migs:
            node.db.close()
            raise ValueError(f"no conversion from database format {v} to {v + 1} in this release")
        migs[v](node)
        v += 1
        node._set_meta("db_format", v)
    return v
