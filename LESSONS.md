# Lessons from history — what Cairn learned from crypto's failures

Cairn is designed *backwards from the wreckage*. Every major cryptocurrency
disaster taught a specific lesson; this document maps each one to a concrete design
decision, and points to the code and the test that demonstrates it.

The automated evidence for these claims lives in
[`scripts/evidence.py`](scripts/evidence.py) — run it: `python scripts/evidence.py`.

---

## 1. 51% capture — *GHash.io, 2014*

**What happened.** The mining pool GHash.io briefly exceeded 51% of Bitcoin's
hashpower, and later linear Proof-of-Stake chains reproduced the same problem in
economic form: the richest holders simply dominate block production.

**Cairn's response.** Two layers.
- **Concave weighting:** block-building weight is `√(stake) × (1 + contribution)`,
  so 40× the money buys roughly 6× the influence, not 40×.
- **A hard influence cap:** no single steward may exceed **30%** of block-building
  weight, no matter how much they stake ([`consensus.effective_weights`](cairn/consensus.py)).

**Evidence.** Scenario 1: a whale with 89% of all stake is held to ~30% of weight
and produced 31% of blocks over 500 rounds.

---

## 2. Nothing-at-stake / equivocation — *the PoS problem Ethereum slashes for*

**What happened.** A naive PoS validator loses nothing by signing several
conflicting histories at once, which makes long-range reorgs and double-spends
cheap. Ethereum's Casper introduced **slashing** precisely to punish it.

**Cairn's response.** Every block is **signed by its producer**
([`block.py`](cairn/block.py)). Two validly-signed blocks at the same height are
self-verifying proof of equivocation. Anyone submits an **on-chain `EVIDENCE`
transaction** carrying the two blocks; it is applied deterministically inside block
execution ([`State.apply_transaction`](cairn/state.py)) and gossiped like any
transaction, so every node slashes identically — **burning half** the offender's
at-risk stake and jailing them. Slashed stake is *burned*, not paid to the accuser,
so there is no incentive to fabricate accusations. An **unbonding period**
([`consensus.UNBONDING_PERIOD`](cairn/consensus.py)) keeps unstaked funds slashable
so a validator can't unstake to escape the penalty.

**Evidence.** Scenario 3: a double-signer is slashed *on-chain* (half stake burned,
jailed, chain audits clean); unit tests cover the unbonding-still-slashable case.
*(This closed security findings H1 and H2 — see [SECURITY_REVIEW.md](SECURITY_REVIEW.md).)*

---

## 3. Stake-grinding / manipulable randomness — *why VRF beacons exist*

**What happened.** If block-producer selection is seeded by a value the current
proposer controls, they can "grind" — try many variations to steer who gets chosen
next. Algorand and Cardano adopted verifiable random functions (VRFs) to stop this.

**Cairn's response.** Leader election is seeded by a **randomness beacon** advanced
each block by a real **ECVRF** ([`cairn/vrf.py`](cairn/vrf.py)) — implemented over
edwards25519 and reusing each steward's existing Ed25519 key as the VRF key
(RFC 9381 style), so no extra keys are needed. The VRF output is a *deterministic,
unforgeable* function of the producer's key and the slot: there is exactly one
possible output, nobody else can forge it, and reshuffling the block's contents
does not change it.

**Evidence.** Scenario 2: the beacon is bit-identical on re-derivation, immune to
block-content changes, verifies under the producer's key, and cannot be forged by
any other key. `tests/test_vrf.py` checks the curve matches Ed25519 exactly plus
prove/verify/tamper.

**Honest gap.** The VRF removes *grinding*, but the residual **"last-revealer"
withholding bias** — a producer skipping their slot to reroll the next election —
is inherent to any single-leader RANDAO-style beacon and needs a **VDF** or
committee randomness to remove. That is documented, not yet built.

---

## 4. Algorithmic death spiral — *TerraUST / LUNA, 2022 (~$40B lost)*

**What happened.** An algorithmic stablecoin backed by a sister token with an
unbounded mint function entered a reflexive loop: as confidence fell, the protocol
minted ever more LUNA, hyperinflating it to zero.

**Cairn's response.** There is **no reflexive mint path and no peg**. Supply is a
fixed **100,000,000 CRN** cap with a transparent, declining subsidy that can only
*fall* to zero. The invariant `supply == genesis + issuance − burned` holds every
block, and issuance can never exceed the cap.

**Evidence.** Scenario 4: 200 blocks of simulated panic activity leave the supply
invariant intact and issuance under the cap.

---

## 5. Sybil attacks — *the load-bearing assumption behind all stake weighting*

**What happened.** Every stake-weighted system rests on identities being costly to
create. This is the deepest lesson, and the one most projects gloss over.

**The uncomfortable math.** Under a *concave* weight like `√(stake)`, a whale is
**better off splitting** one large stake across many wallets: `k` identities of
`stake/k` each yield `√k ×` the total weight of a single identity. So the anti-whale
√-rule *only works if identities are Sybil-resistant.*

**Cairn's response — an identity layer** ([`cairn/identity.py`](cairn/identity.py)).
Because no stake-only rule can be both anti-whale *and* split-proof, Cairn gates
stewardship weight with a **personhood score** from trusted attestations:

```
weight = personhood × √(stake) × (1 + contribution)
```

- Recognised **attesters** (in production: proof-of-personhood networks or a
  governed web-of-trust) sign that an address is a distinct steward.
- An address with no trusted attestations scores **personhood = 0**, so Sybil
  clones carry **zero weight**. Splitting a fixed stake across unattested wallets
  now *destroys* power instead of multiplying it.
- Founding validators are verified at genesis; later stewards earn personhood
  **live, on-chain**, through signed `ATTEST` transactions from trusted attesters
  (replayed and committed in the state root like any other change). A per-identity
  `MIN_STAKE` bond and the 30% cap remain as additional friction.

Sybil resistance thus reduces to **the cost of obtaining independent
attestations** — which is exactly where it belongs, made explicit and tunable
rather than hidden. Cairn does not claim to have solved proof-of-personhood; it
isolates the dependency to one clearly-labelled layer.

**Evidence.** Scenario 5 now shows the whole arc: *without* identity, splitting
90,000 stake into 30 wallets yields **5.5× more** weight (the exploit); *with* the
identity gate, the 30 unattested clones carry **0 weight**, so splitting is
strictly worse — and the residual attack cost (60 independent attestations) is
asserted, not hidden.

---

## 6. Value that never reaches holders — *the L2 fee-leak problem*

**What happened.** On chains where activity moved to Layer-2s, transaction fees
stopped flowing to the people securing the base layer, weakening the token's
value-capture even as usage grew.

**Cairn's response.** The **commons dividend**: a block's fees are split into a
small builder's share and a majority dividend distributed to *all* active stewards
by (capped) weight. Real usage pays the people who keep the chain healthy
([`consensus.distribute_rewards`](cairn/consensus.py)).

---

## 7. Energy cost — *Proof-of-Work's climate bill*

**What happened.** Bitcoin's PoW draws nation-scale electricity, a persistent
reputational and regulatory liability.

**Cairn's response.** No mining. Leader election is a verifiable weighted lottery;
producing a block costs a signature, not a megawatt.

---

## 8. Governance: ossification vs. capture — *Bitcoin's gridlock, DAO plutocracy*

**What happened.** Bitcoin struggles to evolve; many token-vote DAOs are instead
captured by whales. Both extremes are failures.

**Cairn's response (implemented).** Governance is **stewardship-weighted**, using
the *same* capped, contribution-aware, personhood-gated weight as consensus — so you
cannot buy a vote you couldn't buy a block with. Any active steward may submit a
`PROPOSE` transaction; voting power is snapshotted at that moment (no mid-vote stake
shuffling); stewards cast `VOTE` transactions during a window; and proposals
**auto-enact** at a block boundary if they clear quorum and a majority
([`cairn/governance.py`](cairn/governance.py)). Governable today: the influence cap
and — the loop-closer — the **trusted-attester set** that underpins Sybil
resistance, so the community, not a fixed genesis list, decides who may vouch for
identities. **Evidence.** Scenario 7 passes a proposal to add an attester, shows it
auto-enact, and shows a no-quorum proposal correctly fail.

---

## 9. Centralisation dressed up as a chain — *"decentralised" projects run by one server*

**What happened.** Plenty of "blockchains" are really one company's database. Without
independent nodes that gossip and re-validate everything, there is no
decentralisation — just marketing.

**Cairn's response (implemented).** Cairn runs as a **peer-to-peer network** of
independent node *processes* that gossip over **HTTP**
([`cairn/httpnode.py`](cairn/httpnode.py)): each node holds only its own steward
key, gossips blocks and transactions to peer URLs, and **independently validates
everything it receives** against its own state — a lying peer cannot make you
accept a bad block. Nodes converge by fork choice (longest chain, then fewest
skipped rounds — `blockchain.chain_work`), and a new node can **sync** the whole
chain from peers and re-verify it from genesis. **Evidence.** Scenario 8 and the
in-process/HTTP demos (`scripts/network_demo.py`, `scripts/http_network_demo.py`)
show nodes producing, gossiping, and converging; `tests/test_http.py` spins up two
real processes and asserts they converge over sockets.

## 10. Consensus that splits on a rounding difference — *Bitcoin's March 2013 fork*

**What happened.** Bitcoin briefly forked in March 2013 because two versions of the
software disagreed about a block — a *nondeterminism* bug. If nodes can compute
even slightly different results from the same data, the network splits.

**Cairn's response (implemented).** Every number that decides consensus — every
stewardship weight, the influence-cap redistribution, the election draw, and each
reward share — is computed in **integer arithmetic** (fixed-point per-mille;
`math.isqrt` is exact). Floating point is used *only* for human-readable display,
never to decide election or rewards. **Evidence.** Scenario 10 builds the same
chain twice and confirms identical beacons and state roots, and unit tests assert
scores are integers.

## 11. Chains that halt — *Solana's repeated outages*

**What happened.** Solana suffered multiple multi-hour outages. A chain that stops
producing blocks is failing at its one job, and a naive "one leader per slot"
design halts the moment that leader is offline.

**Cairn's response (implemented).** Leader election takes a **round number**: if the
round-0 leader doesn't produce, the network escalates to a round-1 backup leader
(a different, still-verifiable steward), and so on — so blocks keep coming. A
returning leader simply syncs the blocks it missed. **Evidence.** Scenario 9 takes
the primary leader offline and shows a backup produce the block, with every online
node converging. *(A production build would gate round advancement on wall-clock
slot timeouts and add explicit finality.)*

## 12. History rewritten by a reorg — *Ethereum Classic's 2019/2020 51% reorgs*

**What happened.** Ethereum Classic suffered deep chain reorganizations in which
already-"confirmed" transactions were undone and exchanges were double-spent for
millions. Longest-chain rules give only *probabilistic* settlement — with enough
weight you can rewrite recent history.

**Cairn's response (implemented).** Cairn adds a **two-phase BFT finality gadget**
in the Casper-FFG style ([`state.check_finality`](cairn/state.py),
[`cairn/consensus.py`](cairn/consensus.py)): stewards vote on **epoch checkpoints**
(every `EPOCH_LENGTH` blocks, so far fewer votes) with the same capped,
personhood-gated weight as consensus. A checkpoint is **justified** at a
**strictly-greater-than-two-thirds** supermajority, and **finalized** once it *and
its direct child checkpoint* are both justified — the two-consecutive-justified-
checkpoints rule that gives accountable safety. Fork choice then *refuses* any chain
that would revert a finalized checkpoint ([`blockchain.try_adopt`](cairn/blockchain.py)),
so finalized history is irreversible, not merely improbable to change. **Evidence.**
Scenario 11 shows justification leading finalization (both lagging the tip), all
nodes agreeing, and a reorg rewriting a finalized checkpoint being rejected; the
HTTP demo shows checkpoints finalizing across real processes.

## 13. The founder rug-pull — *instant-unlock premines across the 2021 token boom*

**What happened.** Countless tokens gave founders/teams a large allocation that was
*liquid immediately*. The predictable result: founders dumped on retail at launch —
the "rug pull." And where founder holdings also equalled votes, they controlled the
project outright.

**Cairn's response (implemented).** A founder allocation is a **vested grant**
([`state.locked_of`](cairn/state.py)): it is counted in the balance but **cannot be
spent** until it unlocks linearly over a chosen number of blocks — no day-one dump.
The recommended founder structure is a **founding steward** (bonded stake that
*earns* CRN through block rewards and the commons dividend) *plus* a modest vested
grant, so most of the founder's allocation is **earned, not granted**. And because
block-building weight comes from **stake (capped at 30%)** rather than holdings,
holding a large allocation can never translate into control. **Evidence.** Scenario
12 shows the grant locked at genesis, an early dump rejected, rewards accruing as
spendable, the grant fully vesting, and the founder's capped weight; `founder_demo.py`
walks the whole timeline.

## 14. Nodes flooded off the network — *spam floods, RPC DoS, oversized-payload attacks*

**What happened.** Public nodes are constantly hit with transaction spam, oversized
payloads, and request floods designed to exhaust memory or CPU and knock validators
offline.

**Cairn's response (implemented).** The consensus layer already can't be *forged*
(every block/tx is self-validating), so hardening targets **abuse**, not safety:
per-IP **rate limiting** (429), request **body-size caps** (413), a **network-id
check** that rejects cross-network/misdirected gossip (409), a **bounded mempool**
and a **capped block size**, optional **TLS**, and an optional peer-IP allowlist
([`cairn/httpnode.py`](cairn/httpnode.py)). **Evidence.** Scenario 13 floods a node
with malformed, foreign, and oversized input and shows it rejects all of it and
keeps producing valid blocks; `tests/test_hardening.py` spins up real processes and
asserts the 413/409/429 responses and a working TLS endpoint.

## 15. Custody & key loss — *Mt. Gox, QuadrigaCX, countless lost keys*

**What happened.** The largest losses in crypto history were custodial and
key-management failures, not protocol breaks.

**Cairn's response (scope note).** This is a wallet/UX layer, not a consensus
matter; the reference wallet uses standard Ed25519 keys. Social-recovery and
threshold custody are noted as roadmap, not claimed as built.

---

## How to read this document

Where a lesson is **implemented and tested**, it cites the code and an evidence
scenario. Where it is **design intent** or a **known gap** (governance voting,
true VRF, proof-of-personhood, social recovery), it says so plainly. The point of
"the most ideal cryptocurrency, based on evidence" is not to claim perfection — it
is to make every trade-off explicit and to let the honest limits show.
