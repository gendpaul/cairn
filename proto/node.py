"""
proto.node — integrated node: persistent State(JMT) + consensus, atomic block commits.

ISOLATED PROTOTYPE. Binds M1b (JMT) + M3 (txmodel) + M4 (consensus_min) with
crash-safe persistence (one SQLite transaction per block) and recovery/snapshots.
Also runnable as a standalone process for a file-gossip multi-node network (__main__).
"""
from __future__ import annotations
import sqlite3, time
from contextlib import contextmanager
from . import codec
from .crypto_core import SuiteRegistry
from .txmodel import State
from .consensus_min import Block, execute_block, proposer_for, FinalityTracker, overlay
from . import monetary
from . import admission as adm
from . import blocktime as bt
from . import rules

# V-081: library defaults for Node.genesis when a test or local tool gives no network name or genesis
# message. A public network never uses them: proto.cairn_node requires both in the network file.
DEV_NETWORK = "cairn-dev"
DEV_GENESIS_MESSAGE = "Cairn development chain (library default, not a public network)"
DEV_GENESIS_TIME = 1_767_225_600     # 2026-01-01T00:00:00Z: library default genesis time (tests, local tools)

# meta key (as older software stored the whole history in one meta value) -> table holding it now
HIST_TABLES = {"vset_transitions": "vsets", "vkey_transitions": "vkeys"}


class Node:
    def __init__(self, path: str, validators: dict[str, int], reg: SuiteRegistry | None = None,
                 policy: monetary.Policy | None = None):
        self.path = path
        self.reg = reg or SuiteRegistry()
        # the node's clock (Unix seconds): block-time policy (proto.blocktime). Tests replace it.
        self.clock = time.time
        self.validators = dict(validators)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS leaves(key BLOB PRIMARY KEY, value BLOB NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)")
        # the node's full validator-set and consensus-key history, one row per scheduled change
        # (effective height -> map), written in the block's own transaction (see _mirror_history)
        for t in HIST_TABLES.values():
            self.db.execute(f"CREATE TABLE IF NOT EXISTS {t}(eff INTEGER PRIMARY KEY, v BLOB NOT NULL)")
        self.db.commit()
        self._migrate_history()
        rules.open_db(self)                                # U-7: database format (convert older, refuse newer)
        self.state = State()
        self._batch = 0                                    # > 0 inside batch(): see there
        self.checkpoints = {}                              # V-080: {height: block id}, node policy
        self._load()
        self.finality = FinalityTracker(self.validators)
        self._explicit_policy = policy
        self.policy = policy or self._policy_from_meta()
        a = self._meta("admission", None)                  # V-031: on-chain admission, fixed at genesis
        if a: self._refuse_legacy_state(a)                  # before parsing: RC7 parameters do not parse
        self.admission = adm.AdmissionParams.from_dict(a) if a else None
        self.chain_id = adm.chain_id(self.state) if self.admission else None   # bound into votes (V-058)
        if self.admission is not None:
            self.adopt_set_for(self.height() + 1)

    def _policy_from_meta(self):
        """Reconstruct the consensus monetary policy from stored genesis supply (restart-safe)."""
        g = self._meta("genesis_supply", None)
        if g is None:
            return None               # pre-genesis; set at genesis()
        return monetary.ScheduleGPolicy(g)

    def _load(self):
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            self.state.t.update(key, value)
        self.state.drain_dirty()

    def _meta(self, k, default=None):
        if k in HIST_TABLES:                               # the history lives in its own table now
            return self._history(HIST_TABLES[k]) or default
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return codec.decode(r[0]) if r else default

    def _set_meta(self, k, v):
        if k in HIST_TABLES:
            cur = self.db.cursor(); cur.execute("DELETE FROM " + HIST_TABLES[k])
            self._insert_history(cur, HIST_TABLES[k], v or []); self.db.commit()
            self._hist_cache = {}; return
        self.db.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (k, codec.encode(v))); self.db.commit()

    # ---- validator-set and key history (node side) ----
    # The state trie keeps only the sets of the evidence window (proto.admission, "validator-set
    # history"). The node keeps every set since genesis, so it can check the certificate of any block it
    # syncs or serves: one row per scheduled change, so a change costs one row whatever the history's
    # length. Older software kept the whole list in one meta value, rewritten at every change.
    def _history(self, table) -> list:
        return [[e, codec.decode(v)] for e, v in self.db.execute(f"SELECT eff, v FROM {table} ORDER BY eff")]

    def _history_at(self, table, height):
        r = self.db.execute(f"SELECT eff, v FROM {table} WHERE eff <= ? ORDER BY eff DESC LIMIT 1",
                            (height,)).fetchone()
        if r is None: return None
        if self._hist_cache.get(table, (None,))[0] != r[0]:
            self._hist_cache[table] = (r[0], codec.decode(r[1]))
        return self._hist_cache[table][1]

    def _history_last(self, table) -> int:
        r = self.db.execute(f"SELECT MAX(eff) FROM {table}").fetchone()
        return r[0] if r and r[0] is not None else 0

    def has_set_history(self) -> bool:
        return self.db.execute("SELECT 1 FROM vsets LIMIT 1").fetchone() is not None

    def set_history(self) -> list:
        """[[effective height, {validator: weight}], ...] since genesis (or since the snapshot)."""
        return self._history("vsets")

    def key_history(self) -> list:
        """[[effective height, {validator: consensus key address}], ...], like set_history."""
        return self._history("vkeys")

    @staticmethod
    def _insert_history(cur, table, rows):
        for eff, m in rows:
            cur.execute(f"INSERT INTO {table}(eff, v) VALUES(?,?) ON CONFLICT(eff) DO UPDATE SET v=excluded.v",
                        (int(eff), codec.encode(dict(m))))

    def _migrate_history(self):
        """A database written by older software holds the history as meta values: move it to the tables."""
        self._hist_cache = {}
        for k, table in HIST_TABLES.items():
            r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
            if r is None: continue
            cur = self.db.cursor(); cur.execute("BEGIN")
            self._insert_history(cur, table, codec.decode(r[0]) or [])
            cur.execute("DELETE FROM meta WHERE k=?", (k,)); self.db.commit()

    def _mirror_history(self):
        """Entries the state scheduled since the node's history was last written: (sets, key maps),
        each [[eff, map], ...] or None. Normally at most one each, found by a search from the newest."""
        out = []
        for H, table in ((adm.H_VSET, "vsets"), (adm.H_VKEYS, "vkeys")):
            new = adm._hist_since(self.state, H, self._history_last(table))
            out.append([[e, dict(m)] for e, m in new] or None)
        return out[0], out[1]

    # ---- validator-set transitions (V-023) ----
    def validator_set_at(self, height) -> dict:
        """Historical validator-set verification: the stake map active AT `height`."""
        s = self._history_at("vsets", height)
        return dict(self.validators) if s is None else dict(s)

    def consensus_keys_at(self, height) -> dict:
        """V-094: {validator: consensus key address} in force AT `height` (full history, mirrored from
        the state like the sets). A validator not in it signs with its account key."""
        return dict(self._history_at("vkeys", height) or {})

    def adopt_set_for(self, height: int):
        """Adopt the validator set active AT `height` as the node's live set (V-031). Used during
        catch-up so execute_block's proposer-membership check uses the historically-correct set as
        sync crosses a transition. Does not affect the state root (the set lives in meta, not the
        trie), so this is safe to call before applying each synced block."""
        active = self.validator_set_at(height)
        if active != self.validators:
            self.validators = dict(active)
            self.finality = FinalityTracker(self.validators)

    def set_validator_set(self, effective_height: int, stakes: dict):
        """Schedule a validator-set transition effective from `effective_height` (deterministic)."""
        cur = self.db.cursor(); self._insert_history(cur, "vsets", [[effective_height, stakes]])
        self.db.commit(); self._hist_cache.pop("vsets", None)
        if effective_height <= self.height() + 1:          # already/next active -> adopt now
            self.validators = dict(stakes)
            self.finality = FinalityTracker(self.validators)

    def _refuse_legacy_state(self, params: dict | None = None):
        if params is not None and any(k in params for k in adm.RC7_ONLY_FIELDS):
            self.db.close()                              # RC8 (S-1): another correlated-penalty rule
            raise ValueError(adm.RC7_CHAIN_REFUSED)
        if params is not None and not all(k in params for k in adm.RC7_FIELDS):
            # V-103/V-104/V-107: new parameters and queue layout; an older chain would run other rules
            self.db.close()
            raise ValueError("this chain database was written by older software, before the time-based security "
                             "periods and the correlated double-sign penalty; this software cannot run that chain. "
                             "Relaunch the network (docs/NODE.md, \"Upgrading: security periods in time, entry cap "
                             "and correlated penalty\")")
        if params is not None and not all(k in params for k in adm.RC8_FIELDS):
            # RC8: late precommits (W-4), the halt (W-1) and the pro-rata entry cap (W-2) are other rules
            self.db.close()
            raise ValueError("this chain database was written by older software, before late precommits, the "
                             "halt without eligible validators and the pro-rata entry cap; this software cannot run "
                             "that chain. Relaunch the network (docs/NODE.md, \"Upgrading: halt, pro-rata entry "
                             "cap and late precommits\")")
        if adm.legacy_history(self.state):
            self.db.close()
            raise ValueError("this chain database was written by older software that stored the validator-set "
                             "history in one value; this software cannot run that chain. Relaunch the network "
                             "(docs/NODE.md, \"Upgrading: validator-set history storage\")")
        if bt.recent_times(self.state) is None:
            self.db.close()
            raise ValueError("this chain database was written by older software, before block timestamps; "
                             "this software cannot run that chain. Relaunch the network "
                             "(docs/NODE.md, \"Upgrading: block timestamps\")")

    def set_checkpoints(self, cps: dict):
        """V-080: trusted checkpoints {height: block id}. A block at a checkpoint height with another id
        is refused (check_block), whichever path brings it (sync, proposal, commit). Node policy: it
        changes nothing in the chain's rules or state."""
        self.checkpoints = dict(cps or {})

    def mark_checkpoint_conflict(self, height: int, bid: str):
        """V-080: record that this database's chain does not lead to checkpoint (height, bid). The node
        program refuses to start on it while that checkpoint is configured (proto.cairn_node)."""
        self._set_meta("checkpoint_conflict", [int(height), str(bid)])

    def checkpoint_conflict_mark(self):
        """[height, block id] recorded by mark_checkpoint_conflict, or None."""
        return self._meta("checkpoint_conflict", None)

    def height(self): return self._meta("height", 0)
    def stored_root(self):
        r = self.db.execute("SELECT v FROM meta WHERE k='root'").fetchone()
        return r[0] if r else self.state.root()
    def finalized_height(self): return self._meta("final_h", 0)

    # ---- block time (proto.blocktime) ----
    def median_time_past(self):
        """MTP of the newest block: the next block's time must exceed it, and the next block's
        transactions evaluate stake locks at it. None on a chain without block times."""
        return bt.median_time_past(self.state)

    def block_time(self):
        """Time of the newest block (the genesis time at height 0), or None."""
        r = bt.recent_times(self.state)
        return r[-1] if r else None

    def next_block_time(self) -> int:
        """A proposer's block time: max(clock, MTP + 1). 0 on chains without admission."""
        if self.admission is None: return 0
        return bt.next_time(self.state, self.clock())

    # ---- genesis ----
    def genesis(self, allocations: list[tuple], admission: "adm.AdmissionParams | None" = None,
                message: str | None = None, locks: list[tuple] | None = None, network: str | None = None,
                keys: dict | None = None, genesis_time: int | None = None):
        """`network`, `message`: the network name and genesis message (V-081). With admission, both
        enter the chain id, so a relaunch of an identical genesis with a new message is a new chain.
        An empty message is refused. Left out (None), they take DEV_NETWORK / DEV_GENESIS_MESSAGE: a
        library default for tests and local tools only. The node program (proto.cairn_node) always
        passes the values from the network file, which must state both.
        `admission`: enable on-chain validator admission (V-031). The parameters are fixed in the
        genesis record, and the initial set is computed from the genesis stakes, not supplied.
        `locks`: [(addr, amount, cliff, end), ...] genesis stake locks (proto.admission.locked_at);
        they need admission, enter the state (so the chain id commits to them), and cannot change.
        `keys`: {account: consensus key address} registered at genesis (V-094); needs admission.
        `genesis_time`: Unix seconds (proto.blocktime); needs admission, enters the state (so the chain
        id covers it). Block 1's time must be after it; locks must start no earlier. Left out (None), it
        is DEV_GENESIS_TIME, a library default; the node program requires it in the network file."""
        if self.height() != 0: return
        # V-059: genesis is recorded by _commit_block(0) (the 'root' row). A node reopened before its
        # first block already has the genesis state, policy, admission and set loaded from the database;
        # applying the allocations again would credit them twice (the supply check then refused to open
        # the chain, so a node stopped at height 0 could never restart).
        if self.db.execute("SELECT 1 FROM meta WHERE k='root'").fetchone(): return
        if locks and admission is None:
            raise ValueError("stake locks need on-chain admission")
        if keys and admission is None:
            raise ValueError("consensus keys need on-chain admission")
        if genesis_time is not None and admission is None:
            raise ValueError("a genesis time needs on-chain admission")
        if admission is not None:                      # V-081: refuse a bad label before writing anything
            network = DEV_NETWORK if network is None else network
            message = DEV_GENESIS_MESSAGE if message is None else message
            adm.check_genesis_label(network, message)
            bt.parse_time(DEV_GENESIS_TIME if genesis_time is None else genesis_time, "genesis_time")
        total = sum(bal + stake for _, bal, stake in allocations)
        monetary.validate_genesis_supply(total)          # V-010: genesis <= cap
        for addr, bal, stake in allocations:
            if not (type(bal) is int and type(stake) is int and bal >= 0 and stake >= 0):   # V-082
                raise ValueError(f"genesis allocation for {addr}: balance and stake must be integers >= 0")
            self.state.credit_genesis(addr, bal, stake)
        if self.state.supply() != total:
            raise ValueError("genesis supply accounting mismatch")
        # persist genesis supply so every node (and restarts) derive the same policy
        self.db.execute("INSERT INTO meta(k,v) VALUES('genesis_supply',?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (codec.encode(total),))
        self.db.commit()
        if self.policy is None:
            self.policy = self._explicit_policy or monetary.ScheduleGPolicy(total)
        hist = khist = None
        if admission is not None:
            admission.validate()
            bt.set_genesis_time(self.state, DEV_GENESIS_TIME if genesis_time is None else genesis_time)
            for addr, amount, cliff, end in (locks or ()):
                adm.set_genesis_lock(self.state, addr, amount, cliff, end)
            for addr in sorted(keys or {}):
                adm.set_genesis_key(self.state, addr, keys[addr])
            first = adm.genesis_set(self.state, admission, network, message)
            self.admission = admission; self.chain_id = adm.chain_id(self.state)
            self.db.execute("INSERT INTO meta(k,v) VALUES('admission',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                            (codec.encode(admission.to_dict()),))
            self.db.commit()                               # genesis is idempotent (height 0 re-runs)
            hist = [[1, first]]
            self.validators = dict(first); self.finality = FinalityTracker(self.validators)
            khist = [[e[0], dict(e[1])] for e in adm.key_schedule(self.state)] or None
        self._commit_block(0, self.state.root(), vset_hist=hist, vkey_hist=khist if hist else None)

    def build_block(self, txs=None) -> Block:
        """Construct the next block with the CONSENSUS-correct reward (never a chosen value)."""
        h = self.height() + 1
        return Block(h, self.stored_root(), proposer_for(h, list(self.validators)),
                     reward=self.policy.permitted_reward(h), txs=txs or [], time=self.next_block_time())

    def genesis_supply(self) -> int:
        return self._meta("genesis_supply", 0)

    # ---- block validity (V-052) ----
    def check_block(self, blk: Block, bid: str | None = None):
        """Raise unless `blk` is a valid next block: contiguous, on our root, and it
        EXECUTES (every tx, the reward, admission end-of-block, the supply invariant) on a scratch
        overlay. The real state is never touched. This is Tendermint's valid(v) predicate:
        validators prevote only blocks that pass it, so a finalized block always applies."""
        if blk.height != self.height() + 1:
            raise ValueError(f"non-contiguous block {blk.height} have {self.height()}")
        want = self.checkpoints.get(blk.height)
        if want is not None:                         # V-080: a trusted checkpoint (node policy)
            from .checkpoints import CheckpointConflict
            if bid is None:
                from .evidence import block_id
                bid = block_id(blk)
            if bid != want:
                raise CheckpointConflict(blk.height, want, bid)
            if blk.parent_root != self.stored_root():
                # the checkpoint's own block does not follow from our state: our chain below it is false
                raise CheckpointConflict(blk.height, want, bid, own=True)
        if blk.parent_root != self.stored_root():
            raise ValueError("parent root mismatch")
        # node policy (proto.blocktime): more than two hours ahead of our clock is not valid YET. Checked
        # before execution (cheap to retry); only blocks with a quorum behind them are retried
        bt.check_future(blk.height, blk.time, self.clock())
        trial = overlay(self.state)
        execute_block(self.reg, trial, blk, set(self.validator_set_at(blk.height)),
                      self.policy, self.admission, bid)  # raises the rule's own error type
        if self.policy is not None:
            monetary.check_supply_invariant(trial.supply(), blk.height, self.policy,
                                            self.genesis_supply())
        return trial

    def block_error(self, blk: Block):
        """None if `blk` is a valid next block, else the reason (string). Any exception counts
        as invalid: a block we cannot evaluate is never prevoted."""
        try:
            self.check_block(blk); return None
        except Exception as e:
            return f"{type(e).__name__}: {e}"

    # ---- apply a block (deterministic execution + atomic persist) ----
    def apply_block(self, blk: Block, final: bool = False, bid: str | None = None) -> bytes:
        """`final`: the block is finalized (it has a verified certificate). The finality record is then
        written in the block's own transaction: one durable commit per block instead of two (V-050)."""
        self.adopt_set_for(blk.height)
        # V-052: trial-execute first. A block that fails leaves the live in-memory state untouched
        # (previously a mid-block failure left it partially mutated with no way back).
        trial = self.check_block(blk, bid)           # bid: block_id(blk) if the caller has it
        # The trial ran on the same state with the same validator set (adopt_set_for above made the
        # live set the set at this height), so its writes ARE the block's effect: apply them rather
        # than executing the block a second time. The root does not depend on write order.
        for k, v in trial.t._w.items():
            self.state._w(k, v)
        # V-010: independent supply invariant (<= cap, <= scheduled ceiling)
        monetary.check_supply_invariant(self.state.supply(), blk.height, self.policy,
                                        self.genesis_supply())
        new_root = self.state.root()
        if blk.new_root and blk.new_root != new_root:
            self.state.drain_dirty()                     # discard
            raise ValueError("state root mismatch (nondeterminism or invalid block)")
        blk.new_root = new_root
        hist = khist = None
        if self.admission is not None:
            # mirror newly scheduled sets (and V-094 key maps) into the height-indexed history IN THE
            # SAME TRANSACTION as the block, so a crash can never persist the block without its schedule
            hist, khist = self._mirror_history()
        if hist is None and khist is None and not final:
            self._commit_block(blk.height, new_root)       # legacy call shape (no admission change)
        else:
            self._commit_block(blk.height, new_root, hist, final, khist)
        return new_root

    @contextmanager
    def batch(self):
        """Apply several blocks with ONE durable commit, at the end (catching up: one commit per
        reply instead of one per block). Each block's writes still go in or not as a whole (a
        savepoint per block), and blocks that applied before a failure are committed. A crash
        inside a batch loses only blocks not yet committed, which the node fetches again: the
        database always holds a complete, consistent state at some height."""
        self._batch += 1
        try:
            yield self
        finally:
            self._batch -= 1
            if self._batch == 0 and self.db.in_transaction:
                self.db.commit()

    def _commit_block(self, height, root, vset_hist=None, final=False, vkey_hist=None):
        """`vset_hist`, `vkey_hist`: NEW history rows [[eff, map], ...] to add (not the whole history)."""
        dirty = self.state.drain_dirty()
        if vset_hist or vkey_hist: self._hist_cache = {}
        cur = self.db.cursor()
        if self._batch:
            if not self.db.in_transaction:
                cur.execute("BEGIN")
            cur.execute("SAVEPOINT blk")
            try:
                self._write_block(cur, dirty, height, root, vset_hist, final)
                self._write_keys(cur, vkey_hist)
                cur.execute("RELEASE blk")
            except Exception:
                cur.execute("ROLLBACK TO blk"); cur.execute("RELEASE blk"); raise
            return
        try:
            cur.execute("BEGIN")
            self._write_block(cur, dirty, height, root, vset_hist, final)
            self._write_keys(cur, vkey_hist)
            self.db.commit()
        except Exception:
            self.db.rollback(); raise

    @classmethod
    def _write_keys(cls, cur, vkey_hist):
        if vkey_hist:                                      # V-094: in the block's own transaction
            cls._insert_history(cur, "vkeys", vkey_hist)

    @classmethod
    def _write_block(cls, cur, dirty, height, root, vset_hist, final):
        for k, v in dirty.items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    (codec.encode(height),))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        if vset_hist:
            cls._insert_history(cur, "vsets", vset_hist)
        if final:
            cur.execute("INSERT INTO meta(k,v) VALUES('final_h',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (codec.encode(height),))
            cur.execute("INSERT INTO meta(k,v) VALUES('final_root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))

    def slash(self, validator: str, amount: int) -> int:
        """Apply a deterministic, bounded equivocation slash (V-024); persists the state burn."""
        burnt = self.state.slash(validator, amount)
        root = self.state.root()                           # realize dirty nodes before draining
        cur = self.db.cursor()
        for k, v in self.state.drain_dirty().items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        self.db.commit()
        return burnt

    def record_final(self, height, root):
        self.db.execute("INSERT INTO meta(k,v) VALUES('final_h',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                        (codec.encode(height),))
        self.db.execute("INSERT INTO meta(k,v) VALUES('final_root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        self.db.commit()

    # ---- recovery / snapshot ----
    def recover_and_verify(self) -> bool:
        fresh = State()
        for key, value in self.db.execute("SELECT key, value FROM leaves"):
            fresh.t.update(key, value)
        if fresh.root() != self.stored_root():
            return False
        # V-010: recovered supply must still satisfy cap + scheduled ceiling
        if self.policy is not None:
            monetary.check_supply_invariant(fresh.supply(), self.height(), self.policy,
                                            self.genesis_supply())
        return True

    def snapshot(self) -> dict:
        return {bytes(k): bytes(v) for k, v in self.db.execute("SELECT key,value FROM leaves")}

    @staticmethod
    def verify_snapshot_against_checkpoint(snap: dict, trusted_root: bytes, trusted_height: int,
                                           policy=None, genesis_supply=0) -> bool:
        """V-015/V-017: a snapshot is trustworthy ONLY if the state it contains independently
        HASHES to a trusted root established out-of-band (weak-subjectivity checkpoint) — NOT a
        root the same peer supplied. Also re-checks the supply invariant at the trusted height."""
        fresh = State()
        for k, v in snap.items():
            fresh.t.update(k, v)
        if fresh.root() != trusted_root:
            return False                          # contents do not match the INDEPENDENT commitment
        if policy is not None:
            monetary.check_supply_invariant(fresh.supply(), trusted_height, policy, genesis_supply)
        return True

    @staticmethod
    def from_snapshot(path, validators, snap: dict, height, root, reg=None):
        n = Node(path, validators, reg)
        cur = n.db.cursor(); cur.execute("BEGIN")
        for k, v in snap.items():
            cur.execute("INSERT INTO leaves(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        cur.execute("INSERT INTO meta(k,v) VALUES('height',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (codec.encode(height),))
        cur.execute("INSERT INTO meta(k,v) VALUES('root',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (root,))
        n.db.commit()
        n.state = State()
        n._load()
        g = adm._get(n.state, adm.K_GSUP, None)
        if g is not None: n._set_meta("genesis_supply", g)   # else the node cannot know the issuance schedule
        n.policy = n.policy or n._policy_from_meta()
        p = adm.stored_params(n.state)
        if p is not None:                                # admission chain: rules, chain id and sets
            n.admission = p; n.chain_id = adm.chain_id(n.state)          # all come from the state
            n._refuse_legacy_state(adm._get(n.state, adm.K_PARAMS, None))  # U-7: the stored fields, as Node does
            n._set_meta("admission", p.to_dict())
            n._set_meta("vset_transitions", [[e[0], dict(e[1])] for e in adm.schedule(n.state)])
            n._set_meta("vkey_transitions", [[e[0], dict(e[1])] for e in adm.key_schedule(n.state)])
            n.adopt_set_for(height + 1)
        # V-010: a snapshot's supply must satisfy cap + scheduled ceiling, AND the loaded
        # state must actually hash to the claimed root (checked by caller via recover_and_verify).
        if n.policy is not None:
            monetary.check_supply_invariant(n.state.supply(), height, n.policy, n.genesis_supply())
        return n

    def close(self): self.db.close()
