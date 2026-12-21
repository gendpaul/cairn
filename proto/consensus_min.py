"""
proto.consensus_min — linear-stake BFT finality + deterministic execution (M4, pure logic).

ISOLATED PROTOTYPE. Linear stake is the CONSERVATIVE BASELINE (Proof-of-Stewardship
remains research). No randomness beacon is assumed secure here (see report).

  - deterministic round-robin proposer by height (documented weak-subjectivity: a new
    node must trust a recent finalized checkpoint)
  - deterministic block execution: issuance reward -> proposer, then transfers (fees->proposer)
  - stake-weighted finality: a block is FINAL when >= 2/3 of total stake precommits
  - slashing evidence: two distinct precommits by one validator at one height = double-sign
  - explicit safety/liveness assumptions documented in INTEGRATED_CONSENSUS_REPORT.md
"""
from __future__ import annotations
import hashlib
from collections import OrderedDict
from dataclasses import dataclass, field, replace
from . import codec
from .crypto_core import SuiteRegistry, address, is_address, is_consensus_suite, parse_address
from .txmodel import State
from . import admission as adm
from . import blocktime as bt
from . import rules
from .evidence import block_id


@dataclass
class Tx:
    frm: str; to: str; amount: int; nonce: int; fee: int
    suite_id: int; pubkey: bytes; sig: bytes = b""
    kind: str = adm.KIND_TRANSFER        # transfer | bond | unbond | unjail (V-031/V-030) | setkey (V-094)
    exp: int = 0                         # V-091: last block height that may include it; 0 = no limit
    def signing_bytes(self, chain=None):
        d = {"frm": self.frm, "to": self.to, "amount": self.amount,
             "nonce": self.nonce, "fee": self.fee}
        if self.kind != adm.KIND_TRANSFER:
            d["kind"] = self.kind        # transfers keep their RC2 preimage byte-for-byte; any other
                                         # kind signs a different preimage (no cross-kind replay)
        if self.exp:
            d["exp"] = self.exp          # V-091: signed, so nobody can extend or remove it
        if chain:
            d["c"] = chain               # V-058: on an admission chain every tx names the chain (hash of
        return codec.encode(d)           # genesis), so it is invalid on any other chain, relaunches included

def sign_tx(reg: SuiteRegistry, tx: Tx, sk: bytes, chain=None) -> Tx:
    """`chain`: the chain id (Node.chain_id). Required on chains with admission; None elsewhere."""
    tx.sig = reg.sign(tx.suite_id, "tx", sk, tx.signing_bytes(chain)); return tx

_VERIFIED: "OrderedDict[bytes, bool]" = OrderedDict()   # bounded memo of signature checks
_VERIFIED_CAP = 100_000

def verify_tx(reg: SuiteRegistry, tx: Tx, chain=None) -> bool:
    if tx.kind not in adm.KINDS:
        return False
    if not is_consensus_suite(tx.suite_id):            # V-099: one signature scheme (ML-DSA-44) on the chain
        return False
    if address(tx.suite_id, tx.pubkey) != tx.frm:      # address must bind the pubkey
        return False
    # V-052: blocks are now executed twice (trial before voting, then for real) and txs are
    # checked on mempool entry. A positive result is memoised by the hash of everything the check
    # covers, so each signature is verified once. Only successes are cached; nothing negative is.
    msg = tx.signing_bytes(chain)                      # the memo key covers the chain via msg
    key = hashlib.sha256(tx.suite_id.to_bytes(2, "big") + len(tx.pubkey).to_bytes(4, "big")
                         + tx.pubkey + len(msg).to_bytes(4, "big") + msg + tx.sig).digest()
    if key in _VERIFIED:
        return True
    ok = reg.verify(tx.suite_id, "tx", tx.pubkey, msg, tx.sig)
    if ok:
        _VERIFIED[key] = True
        while len(_VERIFIED) > _VERIFIED_CAP:
            try: _VERIFIED.popitem(last=False)
            except KeyError: break
    return ok


class _OverlayTree:
    """Read-through, write-buffered view of a JMT: trial execution without touching the real
    state (V-052). Only get/update are needed by block execution; root() is never computed here."""
    def __init__(self, base): self._b = base; self._w = {}
    def get(self, key):
        v = self._w.get(key)
        return v if v is not None else self._b.get(key)
    def update(self, key, value): self._w[key] = value
    def leaves(self):
        out = dict(self._b.leaves()); out.update(self._w); return out


def overlay(state: State) -> State:
    """A State whose writes go to a scratch buffer over `state` (which is never modified)."""
    return State(_OverlayTree(state.t))


def apply_tx(reg, state: State, tx: Tx, height: int, fee_to: str, admission=None):
    """Apply ONE transaction (signature already verified by the caller). Raises on any rule
    violation. Shared by block execution and block building so both apply identical rules."""
    if tx.exp and height > tx.exp:
        # V-091: a signed transaction is a bearer instrument; without a limit, one the sender gave up
        # on (or "cancelled" in a wallet) could be broadcast and included at any time later.
        raise ValueError(f"expired: valid until block {tx.exp}, this is block {height}")
    if tx.kind == adm.KIND_TRANSFER:
        # a transfer must name a well-formed (checksummed) address: a typo can never burn coins
        if not is_address(tx.to): raise ValueError("'to' is not a valid Cairn address")
        if not is_consensus_suite(parse_address(tx.to)[0]):
            # V-099: no key of another signature scheme can spend on this chain, so coins sent to such an
            # address could not move until a coordinated upgrade; refuse them instead
            raise ValueError("'to' uses a signature scheme this chain does not accept (only ML-DSA-44)")
        state.apply_transfer(tx.frm, tx.to, tx.amount, tx.nonce, tx.fee, fee_to)
    elif admission is None:
        raise ValueError(f"{tx.kind} transactions are not enabled on this chain")
    elif tx.kind == adm.KIND_SETKEY:
        # V-094: 'to' names the consensus key (its address), not a recipient; nothing moves
        adm.apply_setkey(state, tx.frm, tx.to, tx.amount, tx.nonce, tx.fee, fee_to, admission)
    elif tx.to != tx.frm:
        raise ValueError(f"{tx.kind}: 'to' must equal the sender")
    elif tx.kind == adm.KIND_BOND:
        adm.apply_bond(state, tx.frm, tx.amount, tx.nonce, tx.fee, fee_to, admission)
    elif tx.kind == adm.KIND_UNBOND:
        adm.apply_unbond(state, tx.frm, tx.amount, tx.nonce, tx.fee, fee_to, height, admission)
    elif tx.kind == adm.KIND_UNJAIL:
        adm.apply_unjail(state, tx.frm, tx.amount, tx.nonce, tx.fee, fee_to, height, admission)
    else:
        raise ValueError(f"unknown tx kind {tx.kind!r}")


@dataclass
class Block:
    height: int; parent_root: bytes; proposer: str; reward: int
    txs: list = field(default_factory=list)
    new_root: bytes = b""
    commit: list = field(default_factory=list)      # precommits of an earlier block (V-030 liveness)
    evidence: list = field(default_factory=list)    # double-sign evidence (V-030)
    time: int = 0                                    # Unix seconds, set by the proposer (proto.blocktime);
                                                     # 0 on chains without admission (no time rule there)
    late: list = field(default_factory=list)        # RC8 (W-4): precommits earlier commit records left out


def proposer_for(height: int, validators: list[str]) -> str:
    return sorted(validators)[height % len(validators)]


def execute_block(reg: SuiteRegistry, state: State, blk: Block, validators: set[str],
                  policy=None, admission=None, bid: str | None = None) -> None:
    """Deterministically apply a block to `state`. Raises on any invalid tx/mint.

    V-010: issuance is NOT trusted from the block. The node computes the permitted reward
    from `policy` (consensus params) + height; a block whose `reward` field disagrees is
    REJECTED. The hard 100M cap is enforced independently inside State.mint_issuance.
    """
    if admission is not None and adm.halted(state) is not None:
        hx, why = adm.halted(state)                  # RC8 (W-1): no block after the halting block is valid
        raise ValueError(f"chain halted at height {hx}: {why}; only a coordinated release can restart it "
                         "(docs/UPGRADES.md, Emergencies)")
    if blk.proposer not in validators:
        raise ValueError("proposer not a validator")
    if admission is not None:
        # 0) the block time must be after the median time past of the last 11 blocks (Bitcoin's rule,
        #    proto.blocktime). The two-hour future limit is node policy: Node.check_block.
        bt.check_mtp(state, blk.height, blk.time)
    # 0b) rules that apply from this block on (proto.rules, U-1): recorded, with any state migration.
    #     Nothing while proto.rules.RULES is empty (RC8)
    rules.begin_block(state, blk.height)
    # 1) issuance: compute permitted reward from consensus rules; reject mismatch
    if policy is not None:
        expected = policy.permitted_reward(blk.height)
        if blk.reward != expected:
            raise ValueError(f"illegal block reward {blk.reward} != permitted {expected}")
        if expected:
            state.mint_issuance(blk.proposer, expected)     # mint the COMPUTED amount
    elif blk.reward:
        # legacy path (no policy) retained only for isolated unit micro-tests
        state.mint_issuance(blk.proposer, blk.reward)
    # 2) transfers, fees to proposer
    seen = set()
    chain = adm.chain_id(state) if admission is not None else None
    for tx in blk.txs:
        if (tx.frm, tx.nonce) in seen:
            raise ValueError("duplicate tx in block")
        seen.add((tx.frm, tx.nonce))
        if not is_consensus_suite(tx.suite_id):
            raise ValueError(f"signature scheme {tx.suite_id!r} is not accepted on this chain (only ML-DSA-44)")
        if not verify_tx(reg, tx, chain):
            raise ValueError("invalid signature / address mismatch")
        apply_tx(reg, state, tx, blk.height, blk.proposer, admission)
    if admission is None:
        if blk.commit or blk.evidence or blk.late:
            raise ValueError("commit/evidence are not enabled on this chain")
        return
    # 3) accountability (V-030). After the txs, so building a block (which trial-applies txs on the
    #    parent state) and executing it see the same state; before the unbonding release, so evidence
    #    still reaches stake maturing in this very block.
    if blk.new_root:
        blk = replace(blk, new_root=b"")             # the voted id is that of the pre-execution form
        bid = None                                   # a given id was of the other form: recompute
    # `bid`: block_id(blk), when the caller already computed it (catching up: once per block)
    removed = adm.process_accountability(reg, state, blk, bid if bid is not None else block_id(blk),
                                         admission)
    # 4) end of block: unbonding releases and the next validator set
    adm.end_block(state, blk.height, admission, removed)
    # 5) the block's time joins the median window. Last: the block's txs evaluated locks at the
    #    parent's MTP (BIP113), which no proposer can push forward on its own
    bt.record_time(state, blk.time)


class FinalityTracker:
    """Stake-weighted precommits; finalize at >= 2/3 total stake. Detects double-signs."""
    def __init__(self, stakes: dict[str, int]):
        self.stakes = dict(stakes)
        self.total = sum(stakes.values())
        self.precommits: dict[int, dict[str, bytes]] = {}   # height -> {validator: block_root}
        self.slashable: list[tuple] = []                     # (validator, height, root_a, root_b)

    def precommit(self, height: int, validator: str, block_root: bytes):
        d = self.precommits.setdefault(height, {})
        if validator in d and d[validator] != block_root:
            self.slashable.append((validator, height, d[validator], block_root))  # double-sign
        d[validator] = block_root

    def finalized(self, height: int, block_root: bytes) -> bool:
        d = self.precommits.get(height, {})
        stake_for = sum(self.stakes.get(v, 0) for v, r in d.items() if r == block_root)
        return stake_for * 3 > self.total * 2         # STRICTLY > 2/3 (BFT safety; V-011 review)

    def finalizing_stake_fraction(self, height, block_root):
        d = self.precommits.get(height, {})
        return sum(self.stakes.get(v, 0) for v, r in d.items() if r == block_root) / self.total
