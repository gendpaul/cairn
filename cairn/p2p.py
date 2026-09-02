"""Peer-to-peer networking for Cairn.

Turns the single-process chain into a *network*: several nodes, each holding only
its own steward key, that gossip transactions and blocks and converge on one
shared chain. This is what actually makes an L1 decentralised — no node is in
charge, and every node independently validates everything it receives.

Design:
  - Each `Node` wraps a `Blockchain` and knows a set of `peers`.
  - Gossip is flood-based with de-duplication (each node remembers the tx ids and
    block hashes it has already seen, so messages don't loop forever).
  - A block received from a peer is validated against the receiver's OWN state
    (Blockchain.accept_block), so a lying peer cannot make you accept a bad block.
  - If a peer is ahead, the node SYNCs: it pulls the peer's chain and adopts it if
    it is longer and fully valid (Blockchain.try_adopt) — the fork-choice rule.

The transport is abstracted: `InProcessTransport` wires nodes together with direct
calls (used by the demo and tests, fully deterministic). An HTTP transport that
speaks between real processes/machines is a drop-in replacement implementing the
same three methods — the protocol logic here does not change.
"""

from __future__ import annotations

from . import crypto, consensus
from .blockchain import Blockchain
from .block import Block
from .transaction import Transaction
from . import transaction as txmod


class Node:
    def __init__(self, node_id: str, chain: Blockchain, keys: dict[str, str] | None = None,
                 finality: bool = False):
        self.id = node_id
        self.chain = chain
        # Steward private keys this node controls (address -> priv). In a real
        # deployment a node holds exactly one; the demo may hand it a few.
        self.keys = dict(keys or {})
        self.peers: list["Node"] = []
        self.seen_tx: set[str] = set()
        self.seen_blocks: set[str] = set()
        # BFT finality: when enabled, this node's stewards vote to finalize the tip.
        self.finality = finality
        self._fin_nonces: dict[str, int] = {}
        self._last_voted = 0

    def connect(self, peer: "Node") -> None:
        if peer is not self and peer not in self.peers:
            self.peers.append(peer)

    # ---- transaction gossip ----------------------------------------------
    def submit_local(self, tx: Transaction) -> None:
        """A client submits a transaction to this node; gossip it out."""
        self.receive_tx(tx)

    def receive_tx(self, tx: Transaction) -> None:
        if tx.txid in self.seen_tx:
            return
        self.seen_tx.add(tx.txid)
        ok, _ = self.chain.submit(tx)
        if ok:
            for p in self.peers:
                p.receive_tx(tx)

    # ---- block production & gossip ---------------------------------------
    def produce_at(self, round_no: int) -> Block | None:
        """If this node holds the round-`round_no` leader's key, build + gossip."""
        leader = self.chain.next_leader(round_no)
        if leader is None or leader not in self.keys:
            return None
        block = self.chain.produce_block(self.keys[leader], round_no)
        self.seen_blocks.add(block.hash)
        self._gossip_block(block)
        self._emit_finality_votes()
        return block

    def try_produce(self) -> Block | None:
        """Produce as the primary (round-0) leader, if that's us."""
        return self.produce_at(0)

    def _gossip_block(self, block: Block) -> None:
        for p in self.peers:
            p.receive_block(block)

    def receive_block(self, block: Block) -> None:
        if block.hash in self.seen_blocks:
            return
        self.seen_blocks.add(block.hash)
        ok, msg = self.chain.accept_block(block)
        if ok:
            self._gossip_block(block)             # propagate onward
            self._emit_finality_votes()           # vote to finalize the new tip
        elif "sync needed" in msg:
            self._sync_from_peers()               # we're behind — catch up

    def _emit_finality_votes(self) -> None:
        """This node's stewards vote to finalize the latest epoch *checkpoint*."""
        if not self.finality:
            return
        ckpt = consensus.last_checkpoint(self.chain.height, self.chain.state.params.epoch_length)
        if ckpt <= self._last_voted or ckpt <= self.chain.finalized_height:
            return
        ckpt_hash = self.chain.blocks[ckpt].hash
        for addr, priv in self.keys.items():
            if not self.chain.state.is_active_steward(addr):
                continue
            nonce = self._fin_nonces.get(addr, self.chain.state.nonce_of(addr))
            tx = txmod.new_finality_vote(crypto.public_key_hex(priv), ckpt, ckpt_hash, 0, nonce)
            tx.sign(priv)
            self._fin_nonces[addr] = nonce + 1
            self.receive_tx(tx)
        self._last_voted = ckpt

    # ---- sync / fork choice ----------------------------------------------
    def _sync_from_peers(self) -> None:
        """Adopt the longest valid chain among our peers."""
        best = self.chain.blocks
        for p in self.peers:
            if len(p.chain.blocks) > len(best):
                best = p.chain.blocks
        if len(best) > len(self.chain.blocks):
            ok, _ = self.chain.try_adopt(best)
            if ok:
                self.seen_blocks.update(b.hash for b in self.chain.blocks)

    def sync(self) -> None:
        """Explicit sync request (e.g. a node rejoining after being offline)."""
        self._sync_from_peers()

    # ---- convenience ------------------------------------------------------
    @property
    def tip_hash(self) -> str:
        return self.chain.tip.hash

    @property
    def height(self) -> int:
        return self.chain.height


class Network:
    """A set of fully-connected nodes, for demos and tests."""

    def __init__(self, nodes: list[Node]):
        self.nodes = nodes
        for a in nodes:
            for b in nodes:
                a.connect(b)

    def round(self, offline: frozenset[str] = frozenset()) -> Block | None:
        """Advance one block. The round-0 leader produces if it is online; if it is
        offline (its slot times out), the round escalates to a backup leader — this
        is the liveness mechanism. `offline` is a set of node ids to treat as down.
        """
        reference = next((n for n in self.nodes if n.id not in offline), None)
        if reference is None:
            return None
        for r in range(len(self.nodes) + 2):
            leader = reference.chain.next_leader(r)
            if leader is None:
                return None
            for n in self.nodes:
                if n.id in offline or leader not in n.keys:
                    continue
                return n.produce_at(r)   # this steward is online — it builds block r
        return None

    def converged(self) -> bool:
        """True if every node agrees on height and tip hash."""
        tips = {(n.height, n.tip_hash) for n in self.nodes}
        return len(tips) == 1
