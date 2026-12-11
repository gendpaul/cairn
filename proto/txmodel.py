"""
proto.txmodel — transparent keyed-object transaction model (M3) over the JMT.

ISOLATED PROTOTYPE. Model-neutral keyed objects (NOT committed to account/UTXO as a
monolith; accounts here are the transparent base, with room for notes/obligations).

Enforces:
  - value conservation (transfers never mint; only consensus issuance mints, bounded)
  - nonce replay protection
  - MODULE ISOLATION: optional modules get a scoped view of their OWN key prefix and
    CANNOT write native account/stake/supply keys or mint CRN (demonstrated in tests).
Versioned extension interface: modules declare a version; unknown versions are rejected.
"""
from __future__ import annotations
from . import codec
from .jmt import JMT
from .monetary import CAP_PEB

# key namespaces (domain-separated); native keys are off-limits to modules
ACCT = b"acct:"       # acct:<addr> -> {bal,nonce,stake}
SUPPLY = b"sys:supply"
MOD = b"mod:"         # mod:<module_id>:<key> -> bytes  (module-owned)

EXT_IFACE_VERSION = 1


class StateError(Exception): pass


class State:
    def __init__(self, tree: JMT | None = None):
        self.t = tree or JMT()
        self._dirty: dict[bytes, bytes] = {}   # key->value written since last drain

    def _w(self, key: bytes, value: bytes):
        self.t.update(key, value); self._dirty[key] = value

    def drain_dirty(self) -> dict[bytes, bytes]:
        d = self._dirty; self._dirty = {}; return d

    # ---- accounts ----
    def _get_acct(self, addr: str):
        raw = self.t.get(ACCT + addr.encode())
        if raw is None: return {"bal": 0, "nonce": 0, "stake": 0}
        return codec.decode(raw)

    def _put_acct(self, addr: str, a: dict):
        self._w(ACCT + addr.encode(), codec.encode(a))

    def balance(self, addr): return self._get_acct(addr)["bal"]
    def nonce(self, addr):   return self._get_acct(addr)["nonce"]
    def stake(self, addr):   return self._get_acct(addr)["stake"]

    def supply(self) -> int:
        raw = self.t.get(SUPPLY)
        return codec.decode(raw) if raw is not None else 0

    def _set_supply(self, v: int):
        self._w(SUPPLY, codec.encode(v))

    # ---- genesis ----
    def credit_genesis(self, addr, bal=0, stake=0):
        a = self._get_acct(addr); a["bal"] += bal; a["stake"] += stake
        self._put_acct(addr, a)
        self._set_supply(self.supply() + bal + stake)

    # ---- issuance (ONLY mint path; cap enforced INDEPENDENTLY of any schedule) ----
    def mint_issuance(self, addr, amount):
        if not isinstance(amount, int): raise StateError("non-integer issuance")
        if amount < 0: raise StateError("negative issuance")
        new_supply = self.supply() + amount
        if new_supply > CAP_PEB:                       # hard 100M ceiling, schedule-independent
            raise StateError(f"issuance would exceed hard cap: {new_supply} > {CAP_PEB}")
        a = self._get_acct(addr); a["bal"] += amount; self._put_acct(addr, a)
        self._set_supply(new_supply)

    # ---- slashing (deterministic, bounded, BURNS stake; NEVER mints) ----
    def slash(self, validator, amount) -> int:
        """V-024: burn up to `amount` pebbles of the offender's STAKE. Deterministic and BOUNDED
        (never below zero). Burning reduces total supply by exactly the burned amount, so monetary
        conservation holds and the hard cap is trivially respected (supply only decreases).
        The penalty amount/fraction is a PROVISIONAL testnet parameter (see proto.slashing)."""
        if not isinstance(amount, int) or amount < 0:
            raise StateError("invalid slash amount")
        a = self._get_acct(validator)
        burn = min(amount, a["stake"])                 # bounded: cannot slash more than staked
        a["stake"] -= burn; self._put_acct(validator, a)
        self._set_supply(self.supply() - burn)         # burn: supply strictly decreases
        return burn

    # ---- transfer (conservation-preserving; NEVER mints) ----
    def apply_transfer(self, frm, to, amount, nonce, fee, fee_to):
        if amount < 0 or fee < 0: raise StateError("negative amount/fee")
        a = self._get_acct(frm)
        if nonce != a["nonce"] + 1: raise StateError(f"bad nonce {nonce} != {a['nonce']+1}")
        if a["bal"] < amount + fee: raise StateError("insufficient balance")
        a["bal"] -= amount + fee; a["nonce"] = nonce; self._put_acct(frm, a)
        b = self._get_acct(to); b["bal"] += amount; self._put_acct(to, b)
        if fee:
            f = self._get_acct(fee_to); f["bal"] += fee; self._put_acct(fee_to, f)
        # supply unchanged (conservation)

    def root(self): return self.t.root()


class ModuleView:
    """Capability-scoped view handed to an optional module: ONLY its own prefix."""
    def __init__(self, state: State, module_id: str):
        self._s = state; self._p = MOD + module_id.encode() + b":"
    def get(self, key: bytes):
        return self._s.t.get(self._p + key)
    def put(self, key: bytes, value: bytes):
        # structurally impossible to touch ACCT/SUPPLY/other modules: always prefixed
        self._s._w(self._p + key, value)


class ModuleRegistry:
    def __init__(self): self._mods = {}
    def register(self, module_id: str, iface_version: int):
        if iface_version != EXT_IFACE_VERSION:
            raise StateError(f"unsupported extension interface v{iface_version}")
        self._mods[module_id] = iface_version
    def view(self, state: State, module_id: str) -> ModuleView:
        if module_id not in self._mods: raise StateError("module not registered")
        return ModuleView(state, module_id)
