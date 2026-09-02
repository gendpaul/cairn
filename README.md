# Cairn (CRN)

**Money built by many hands.** A from-scratch Layer-1 blockchain with its own
native token and a novel consensus mechanism, **Proof of Stewardship**.

> A cairn is a stack of stones that travelers build together, one at a time, to
> mark the safe path for whoever comes next. Cairn is designed to feel that way:
> a commons you help maintain, not a casino you gamble in.

This repository is a **working reference implementation** — a real chain that
runs on your machine, with genuine cryptography, signed transactions, block
production by elected stewards, a live block explorer, and a command-line wallet.
It is a prototype meant to prove the design end to end, not a production network
securing real value (see *Honest limitations* below).

---

## What makes Cairn different

| Property | How Cairn does it |
|---|---|
| **Sybil resistance** | Weight is gated by a **personhood score** from trusted attestations ([identity layer](cairn/identity.py)); unattested clones carry zero weight, so splitting a stake to game the √-rule is self-defeating. |
| **No whale dominance** | Block-building weight scales with **√(stake)**, not stake — *and* a hard **30% influence cap** bounds any single steward however much they hold. |
| **Contribution counts, not just capital** | A **contribution bonus** grows each time you honestly build a block — showing up earns weight. |
| **Double-signing is punished (on-chain)** | Equivocation is reported via an **on-chain evidence transaction**, applied deterministically and gossiped; the offender is **slashed** (50% of at-risk stake burned, jailed). An **unbonding delay** keeps unstaked funds slashable so they can't dodge it. |
| **Un-grindable leader election** | Seeded by a **randomness beacon** advanced by a real **ECVRF** (over edwards25519, reusing each steward's Ed25519 key) — the output is fixed by key + slot, so there's nothing to grind. |
| **Self-governing** | Stewards vote on protocol changes (the influence cap, the trusted-attester set) with the **same weight** as consensus — no whale capture, no ossification. Proposals auto-enact on-chain. |
| **A real network** | Independent node **processes gossip over HTTP**, validate everything on receipt, and converge; new nodes sync and re-verify from genesis. Not one server pretending to be a chain. |
| **Deterministic & live** | All consensus math is **integer-exact** (no floats to round differently across machines and split the chain), and a **leader-rotation** rule keeps blocks coming when the primary leader is offline. |
| **Hardened transport** | Nodes rate-limit per IP, cap request/block/mempool sizes, reject cross-network traffic by network-id, and can serve over **TLS** — a flooding or malformed peer can't break a node. |
| **Irreversible finality** | Two-phase, epoch-checkpoint finality (Casper-FFG style): a checkpoint is justified at **>⅔ weight** and finalized once its child is too; fork choice **refuses to revert a finalized checkpoint** — real settlement, not just "probably won't reorg." |
| **Value flows back to participants** | Transaction fees are paid out as a **commons dividend** to all active stewards, in proportion to their (capped) weight. |
| **Credible scarcity** | Fixed **100,000,000 CRN** hard cap with a transparent, declining block subsidy. No peg, no reflexive mint — no Terra-style death spiral. |
| **Green by design** | No Proof-of-Work mining. A block costs a signature, not a megawatt. |

Every one of these is demonstrated by an automated test that reproduces the
historical failure it defends against — see **[LESSONS.md](LESSONS.md)** and run
`python scripts/evidence.py`.

The token's smallest unit is a **pebble** — 1 CRN = 100,000,000 pebbles. Pebbles
make a cairn.

---

## Quick start

Requires Python 3.11+ and the `cryptography` package (`pip install cryptography`).

**1. Run the end-to-end demo** (creates wallets, runs stewardship rounds):

```bash
python scripts/demo.py
```

**Run the evidence harness** (tests Cairn against real historical failures):

```bash
python scripts/evidence.py
```

**Watch a network of nodes gossip and converge** (in-process):

```bash
python scripts/network_demo.py
```

**Launch a real multi-process network over HTTP** (separate node processes that
gossip over sockets and converge):

```bash
python scripts/http_network_demo.py
```

**See the whole launch lifecycle live** — a local testnet that generates a genesis,
runs founding-steward nodes, finalizes checkpoints, and onboards a brand-new steward
(fund → stake → attest → active), all over real HTTP:

```bash
python scripts/testnet.py
```

**Run the unit test suite** (standard library, no dependencies):

```bash
python -m unittest discover -s tests
```

**Fuzz the invariants** (random + hostile input, supply conservation, no crashes):

```bash
python scripts/fuzz.py
```

**2. Run a live node + block explorer:**

```bash
python -m cairn.node
```

Then open <http://localhost:8899> to watch the chain grow in real time.

**3. Use the wallet CLI** (against a running node):

```bash
python -m cairn.wallet new
python -m cairn.wallet fund <ADDRESS> 250   # dev faucet: puts test CRN in a wallet
python -m cairn.wallet balance <ADDRESS>
python -m cairn.wallet send <PRIVATE_KEY> <TO> <AMOUNT_CRN> <FEE_CRN> <NONCE>
```

A brand-new wallet is **empty** — CRN only enters a wallet via a genesis allocation,
block rewards (as a steward), or a transfer. The `fund` command is a dev-only faucet
on the local node so you can try the flow; there is no faucet or minting in a real
deployment (the 100M supply is fixed).

### Founder / team allocations (vesting)

CRN enters *your* wallet the same three ways. For a founder, the recommended,
brand-aligned structure is a **founding steward + a vested grant**:

```python
from cairn.blockchain import GenesisAllocation
# In genesis: bonded stake (you earn block rewards + the commons dividend from
# block 0) PLUS a grant that unlocks linearly and can't be dumped early.
GenesisAllocation(founder_addr, balance=grant, stake=stake, pub=founder_pub,
                  vest_blocks=vesting_period)
```

- **`stake`** makes you a founding steward — you *earn* CRN by securing the chain.
- **`balance` + `vest_blocks`** is a grant that is **locked** and vests linearly over
  `vest_blocks`; only *spendable* balance can be moved, so there's no day-one dump.
- Holding a lot of CRN never buys consensus power: block-building weight comes from
  **stake** (capped at 30%), not from how much you hold.

See it end to end:

```bash
python scripts/founder_demo.py
```

---

## How Proof of Stewardship works

1. **Stewardship Score** — `score = √(stake) × (1 + contribution_bonus)`, then
   capped so no steward exceeds **30%** of block-building weight. The square root
   makes stake *concave* (anti-whale); the bonus rewards sustained participation;
   the cap stops a supermajority-stake whale from dominating.
2. **Leader election** — the builder of block *N* is drawn by a weighted lottery
   seeded by a **randomness beacon** advanced each block by an **ECVRF** proof
   ([vrf.py](cairn/vrf.py)); the VRF output is a deterministic, unforgeable function
   of the producer's key and the slot, so it can't be ground. Anyone can verify it.
3. **Signed blocks + on-chain slashing** — producers sign their blocks; two
   conflicting signatures at one height are provable equivocation. Anyone submits an
   **evidence transaction**, which slashes the offender deterministically when
   included in a block (50% of at-risk stake burned, jailed). Unstaked funds stay
   slashable through an **unbonding period**, so a validator can't dodge the penalty.
4. **The commons dividend** — each block pays a declining subsidy to its builder,
   plus the block's fees split as a small builder's share and a majority dividend
   shared across all active stewards by (capped) weight.
5. **Independent audit** — any node can re-derive the whole chain from genesis,
   re-checking signatures, the beacon, leader election, and every state root.
6. **Deterministic & live** — every weight, election draw, and reward is computed
   in **integer** arithmetic (no float rounding to split nodes), and a **backup
   leader** (a higher election round) steps in when the primary is offline.
7. **BFT finality (two-phase, epoch checkpoints)** — stewards vote on **checkpoint**
   blocks (every `EPOCH_LENGTH`). A checkpoint is **justified** at **>⅔ of
   stewardship weight**, and **finalized** once it *and its child checkpoint* are
   both justified (Casper-FFG style). Fork choice will never revert a finalized
   checkpoint. Finality correctly lags the tip.

See [`cairn/consensus.py`](cairn/consensus.py) for the full, commented logic, and
[`WHITEPAPER`](WHITEPAPER.md) / the design artifact for the vision and psychology.

---

## Project layout

```
cairn/
  crypto.py       Ed25519 keys, addresses, signing/verification
  vrf.py          ECVRF over edwards25519 (randomness beacon), reuses Ed25519 keys
  identity.py     Sybil resistance: attestations + personhood scoring
  governance.py   on-chain proposals + stewardship-weighted voting
  transaction.py  signed txs (transfer/stake/unstake/attest/propose/vote/finalize/evidence)
  block.py        blocks, Merkle roots, hashing
  state.py        accounts, balances, nonces, steward registry, gov state
  consensus.py    Proof of Stewardship: scoring, election, rewards
  blockchain.py   genesis, mempool, block production, validation, sync
  p2p.py          peer-to-peer gossip, fork choice, node sync (in-process)
  httpnode.py     networked node: HTTP gossip, wall-clock leader rotation, sync
  node.py         JSON HTTP API + served block explorer (auto-mines a dev chain)
  wallet.py       command-line wallet
scripts/demo.py                end-to-end demonstration
scripts/evidence.py            tests Cairn against documented historical failures
scripts/network_demo.py        multiple nodes gossiping and converging (in-process)
scripts/http_network_demo.py   real multi-process network over HTTP
scripts/founder_demo.py        founder allocation: founding steward + vested grant
scripts/fuzz.py                property-based fuzz harness (hostile input vs invariants)
scripts/make_genesis.py        generate a launch genesis (allocations, vesting, network id)
scripts/join.py                one command to join a network (validate or steward)
scripts/testnet.py             full launch lifecycle live (genesis → nodes → onboard a steward)
tests/                         unit + integration tests (python -m unittest discover -s tests)
explorer/                 live block explorer (served by the node)
LESSONS.md                crypto's failures → Cairn's design responses
SECURITY_REVIEW.md        adversarial review: findings, severities, fixes
NODE_OPERATORS.md         run a node & become a steward (start here to join)
CROSS_MACHINE.md          how to run nodes on different machines/networks
```

---

## Launching (genesis)

A launch is just publishing a genesis. `scripts/make_genesis.py` turns the
finalized tokenomics into concrete artifacts:

```bash
python scripts/make_genesis.py --stewards 7 --vest-years 4 --block-seconds 10
```

It writes `launch/genesis.json` (public — allocations, public keys, the intended
launch parameters, and the resulting **network id** = genesis hash) and
`launch/keys.SECRET.json` (private keys). Anyone can load the public genesis and
re-derive the same network id, so the distribution is verifiable by all.

The consensus parameters (subsidy, halving interval, finality epoch, unbonding
period, minimum stake, round time) are written into the genesis under `params` and
**committed in the network id**, so the network runs exactly the published values —
no code changes needed. (The code's module-level constants remain fast *demo*
defaults, used only when a chain is built without params, e.g. tests.) Nodes join
with `scripts/join.py` (see [NODE_OPERATORS.md](NODE_OPERATORS.md)).

One hard rule before a real launch:

- **Regenerate the keys on your own air-gapped machine.** Keys generated anywhere
  you don't fully control (including an AI session) must be treated as compromised.

## Honest limitations (what "prototype" means here)

- **Networked over HTTP, single machine by default.** [httpnode.py](cairn/httpnode.py)
  runs independent node processes that gossip over HTTP with wall-clock leader
  rotation; the demo binds them to localhost ports, but the peer list is just URLs,
  so real machines work by pointing peers at their addresses. It is **hardened**
  against abuse — per-IP rate limiting, request-body size caps, a network-id check
  that rejects misdirected/cross-network traffic, bounded mempool and block size,
  optional TLS, and an optional peer-IP allowlist — but has not had adversarial
  pen-testing, and peer *authentication* is by network-id, not per-peer keys.
- **Finality has no weak-subjectivity / dynamic-validator-set proofs yet.** The
  two-phase epoch-checkpoint gadget (justify → finalize) works and is irreversible
  under fork choice, but it doesn't yet produce portable finality proofs for a
  syncing node or handle large validator-set churn across epochs specially.
- **Beacon randomness: real ECVRF, but no VDF.** Leader election uses a genuine
  ECVRF ([vrf.py](cairn/vrf.py)), so per-block randomness is unforgeable and
  un-grindable. The residual **"last-revealer" withholding bias** — a producer
  skipping their slot to reroll the next election — is inherent to single-leader
  RANDAO-style beacons and would need a VDF or committee randomness to remove; that
  is noted, not yet built. (The VRF itself is a self-contained reference
  implementation, not a side-channel-hardened library.)
- **Sybil resistance is isolated, not fully solved.** The [identity layer](cairn/identity.py)
  gates weight by attestations so unattested clones carry zero weight — splitting is
  self-defeating. Attestations are earned **live, on-chain** via signed `ATTEST`
  transactions from trusted attesters (replayed and audited like any other state).
  What remains is the cost of obtaining independent trusted attestations (i.e. real
  proof-of-personhood) and how the trusted-attester set is governed — Cairn depends
  on this rather than reinventing it. See [LESSONS.md](LESSONS.md) §5.
- **Not security-audited, not for real value.** This is an educational reference
  client — the consensus math is deterministic and tested, but it has not had a
  professional security review.

These are the well-understood gaps between a design that *runs* and a network that
*secures billions* — named explicitly rather than hidden.

---

## License & contributing

Cairn is open source under the [MIT License](LICENSE). Contributions of code, review,
docs, and node operation are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For
security issues, follow the responsible-disclosure process in [SECURITY.md](SECURITY.md).

Cairn is a commons: its protocol parameters are governed on-chain by stewards, not by
any single maintainer.
