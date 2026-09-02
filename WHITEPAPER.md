# Cairn: A Commons Currency Built on Proof of Stewardship

**Version 1.0**

## Abstract

We propose Cairn, a Layer-1 cryptocurrency whose consensus rewards the people who
keep the network healthy, and whose design resists domination by wealth. The core
mechanism, Proof of Stewardship, weights the right to produce blocks by a concave
function of stake combined with sustained contribution, gated by an identity signal
and bounded by a hard influence cap — so that committing more capital yields less
than proportional power, and no single participant can control the chain. Transaction
fees are returned to active stewards as a *commons dividend*, so the token captures
the value its network creates rather than leaking it away. Supply is fixed at 100
million units, most of it earned over time rather than allocated at genesis. The
result is a chain that behaves less like a casino and more like a commons that its
participants tend.

## 1. Motivation

Existing cryptocurrencies tend to fail in one of two ways. Economically, a network
can generate real value while its token fails to capture it: fees drain to
higher-layer systems or to application builders rather than accruing to the
participants who secure the base chain. Psychologically, the strongest communities
are often bonded by speculation or grievance — emotions that decouple price from
usage and eventually unwind.

Cairn addresses both with a single idea: make securing the chain the thing that
earns, and make earning depend on contribution rather than on wealth alone.

## 2. Proof of Stewardship

A steward is a participant who secures the network by producing and validating
blocks — the analogue of a miner or validator. The right to produce the next block,
and the rewards that follow, are earned by a **stewardship score**:

```
score = personhood · √(stake) · (1 + contribution_bonus)
```

- **√(stake)** makes influence *concave* in wealth. Committing four times the stake
  yields roughly twice the score, not four times. This is a deliberate anti-whale
  property that ordinary stake-weighting lacks.
- **contribution_bonus** grows with the number of blocks a steward has honestly
  produced (capped), so consistent participation earns weight — not just capital. A
  smaller, reliable steward outranks a larger, absent one.
- **personhood** is a factor in [0, 1] from the identity layer (Section 4). It is
  what makes the concave rule genuinely anti-whale: without it, a large holder could
  split stake across many wallets to *gain* weight, since a concave function rewards
  subdivision. Personhood gates unattested clones to zero.

All of this arithmetic is integer-exact. Consensus never uses floating point,
because two honest nodes on different hardware could otherwise round differently and
split the chain.

### 2.1 Leader election

The producer of each block is chosen by a verifiable weighted lottery seeded by a
randomness beacon. Each block advances the beacon with an **ECVRF** proof
(implemented over edwards25519, reusing the producer's existing key), whose output is
a deterministic, unforgeable function of the producer's key and the slot. A producer
has exactly one possible output and cannot bias it, so leader selection cannot be
ground. There is no proof-of-work: producing a block costs a signature, not energy.

### 2.2 The influence cap

The square-root rule bends the curve against large holders but cannot, alone, stop
an entity that acquires a supermajority of supply. Cairn therefore imposes a hard
ceiling: no single steward may wield more than a fixed share (initially 30%) of
block-building weight, regardless of stake. Excess weight is redistributed to
everyone else. The cap is a governable parameter, bounded so it can never be set to a
value that would halt the chain.

## 3. The commons dividend

Each block pays:

- a **declining block subsidy** (new issuance, within the fixed cap) to the block's
  producer, and
- the block's **transaction fees**, split into a small builder's share for the
  producer and a majority **dividend distributed to all active stewards** in
  proportion to their (capped) weight.

Real usage therefore pays the people maintaining the network. Holding the token is
not passive speculation; it is participation that is rewarded from genuine activity.
After the subsidy fades toward the supply cap, stewards are paid entirely from the
fee dividend.

## 4. Identity and Sybil resistance

No purely stake-based rule can be both anti-whale and resistant to wallet-splitting:
a concave weight rewards subdivision, a linear weight favours whales, and a convex
weight favours them more. Anti-whale weighting therefore requires distinguishing
real participants — an identity signal from outside the token graph.

Cairn models this as **attestations**. Recognised attesters — in production, a
proof-of-personhood network or a governed web of trust — sign that an address is a
distinct steward. A steward's personhood score derives from how many independent
trusted attesters vouch for it. Attestations are cast on-chain and are governed:
the community, through stewardship-weighted voting, decides who may attest.

We are explicit that this reduces Sybil resistance to the cost of obtaining
independent attestations, rather than eliminating it. That is where the problem
honestly lives; Cairn isolates the dependency to one clearly-defined layer rather
than pretending the weighting rule solves it.

## 5. Finality

Longest-chain rules give only probabilistic settlement; with enough weight, recent
history can be rewritten. Cairn adds a two-phase finality gadget in the Casper-FFG
tradition. Stewards vote on epoch checkpoints. A checkpoint becomes *justified* when
it collects a supermajority (strictly greater than two-thirds) of stewardship weight,
and *finalized* once it and its direct child checkpoint are both justified. Fork
choice then refuses any chain that would revert a finalized checkpoint. Finalized
history is irreversible, not merely improbable to change.

## 6. Governance

Cairn's protocol parameters are changed on-chain by stewardship-weighted voting,
using the same capped, personhood-gated weight as consensus — so no one can buy a
vote they could not buy a block with. Any active steward may propose a change; votes
are cast during a fixed window with voting power snapshotted at proposal creation;
and proposals that clear quorum and a majority enact automatically. Governable items
include the influence cap and the trusted-attester set. This lets the chain evolve
without a single maintainer, and without being captured by whales.

## 7. Monetary policy

The supply is fixed at **100,000,000 CRN**, divisible to 10^-8 (a *pebble*). It is
deliberately earn-heavy:

- **10% is allocated at genesis** — the minimum needed to bootstrap an initial
  validator set, a modest vested founder allocation, a community distribution, and a
  governed treasury.
- **90% is emitted over decades** via the block subsidy, which halves on a fixed
  schedule and tapers toward the cap. Genesis plus all emission are provably bounded
  by the 100M cap.

The founder allocation is small (a few percent), vested over years, and its holder is
also an ordinary steward — so most of the founder's stake, like everyone else's, must
be earned by securing the chain. Because block-building weight comes from stake and
not from holdings, no allocation — including the founder's — can be converted into
control of the chain. Wealth and power are decoupled by design.

## 8. Security posture

Cairn takes an open approach to security. The code is published for anyone to
scrutinise. The consensus core is covered by an extensive test suite and a
property-based fuzz harness that asserts core invariants — supply conservation, no
reversal of finalized blocks, bounded issuance — under sustained hostile input, and
an internal review has closed every issue found so far, including several real ones.

We make no claim that the code is free of bugs; no non-trivial consensus code has
ever been. We claim that there are no *known* outstanding vulnerabilities, that the
design has defence in depth, and that we would rather have the world find our
remaining bugs, cheaply and early, than discover them the hard way. Vulnerability
disclosure and a bug bounty are documented separately. Notably, the ECVRF is a
self-contained reference implementation and is not constant-time; a production
deployment should use an audited, constant-time library.

## 9. Conclusion

Cairn fuses a technical mechanism — concave, contribution-weighted, personhood-gated
consensus with a fee dividend and irreversible finality — to a simple social idea:
that a currency should reward the people who keep it running, and should resist being
owned. Neither half is decoration for the other. The economics make the idea true;
the idea recruits the participation the economics need. It is money built by many
hands.

---

*Cairn is free and open-source software (MIT). It is young and experimental. Read the
code, run a node, and try to break it — that is the point.*
