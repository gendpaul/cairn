# Cairn — Security Review

*Manual adversarial review of the reference implementation. Scope: the `cairn/`
package (consensus, state, blockchain, p2p/httpnode, vrf, identity, governance,
finality) and the transaction model. This is a design/implementation review of a
prototype, not a substitute for a professional audit of a production build.*

## Severity summary

| # | Severity | Finding | Status |
|---|---|---|---|
| H1 | **High** | Slashing is not consensus-integrated (no on-chain evidence tx, not gossiped, mutates state out-of-band) | **Fixed** |
| H2 | **High** | No unbonding delay — a validator can unstake immediately and escape slashing | **Fixed** |
| M1 | Medium | Round number isn't time-bound — a steward can grind `round_no` to self-elect | **Fixed** |
| M2 | Medium | Governance parameters aren't range-validated — a passed proposal can halt the chain | **Fixed** |
| M3 | Medium | No transaction chain-id — cross-network replay if a wallet is reused across Cairn networks | **Fixed** |
| L1 | Low | Hand-rolled ECVRF isn't constant-time; decoded points aren't subgroup-checked | **Partly fixed** |
| L2 | Low | `/blocks` serves the whole chain (no pagination) — DoS amplification | **Fixed** |
| L3 | Low/Info | Weak subjectivity — a fresh node trusts the longest valid chain from genesis | **Fixed** |
| L4 | Info | 160-bit truncated addresses (~2⁸⁰ collision grind) | Accepted |
| D1 | Medium | Supply-conservation broke while funds were unbonding (`total_supply` ignored the unbonding queue) — found by the fuzz harness | **Fixed** |

---

## Findings

### H1 — Slashing is not consensus-integrated  *(Fixed)*
**Where:** `blockchain.submit_equivocation_evidence`, `state.slash`.
**Was:** Equivocation slashing was a *local method* that mutated `self.state`
directly — outside block application. There was no `EVIDENCE` transaction type, and
evidence was never gossiped or committed in the state root. **Impact:** on a live
multi-node network, equivocation would never actually be slashed (nothing triggers
it), and if one node called it locally its state would diverge from its peers
(different state root → chain split). A core security mechanism was effectively
inert.
**Fix:** added an on-chain `EVIDENCE` transaction (`transaction.new_evidence`) that
carries the two conflicting signed block headers. It is validated and applied
deterministically inside block execution (`state.apply_transaction`), committed in
the state root, and gossiped like any transaction — so every node slashes
identically. See `tests/test_chain.py::TestSlashing`.

### H2 — No unbonding delay lets a validator escape slashing  *(Fixed)*
**Where:** `state.apply_transaction` (UNSTAKE).
**Was:** UNSTAKE returned bonded stake to spendable balance **immediately**. A
steward could equivocate and, in the very next block, unstake to zero — so even a
correct slash would burn nothing.
**Fix:** UNSTAKE now moves stake into an **unbonding queue** locked for
`UNBONDING_PERIOD` blocks before it becomes spendable, and **slashing burns from
both bonded stake and unbonding funds**. Recently-unstaked stake therefore stays at
risk long enough for evidence to land. Unbonding is committed in the state root.
See `tests/test_chain.py::TestUnbonding`.

### M1 — Round number is not time-bound  *(Fixed)*
**Where:** `blockchain.produce_block` / `_execute_block`, `httpnode.on_block`.
**Was:** a block claimed a `round_no` and validation only checked the producer was
the elected leader *for that round*. Since `election_seed(beacon, round)` is public,
a steward could grind `round_no` until it elected them, producing out of turn.
**Fix (two parts):**
- **Deterministic (audit-safe):** `_execute_block` now rejects any block whose
  timestamp is earlier than `parent.timestamp + round_no · ROUND_DURATION` — so a
  higher round must be backed by proportionally more claimed elapsed time.
- **Networked (reception):** `httpnode` rejects blocks timestamped more than
  `FUTURE_TOLERANCE_SEC` in the future, so a grinder can't fabricate a future
  timestamp to claim a high round immediately.
Together they force a would-be grinder to actually wait real time, and the existing
fork-choice fewest-rounds rule still favours honest round-0 production. See
`tests/test_chain.py::TestRoundBinding`.

### M2 — Governance parameters aren't range-validated  *(Fixed)*
**Where:** `governance` proposal creation / `_enact`.
**Was:** `SET_MAX_WEIGHT_SHARE` set `max_weight_share_milli` to any integer. A passed
proposal with value `0` caps every steward's weight to 0 → `elect_leader` returns
`None` → the chain halts; a value `>1000` is meaningless.
**Fix:** proposal creation now rejects out-of-range values, and `_enact` clamps
defensively: `max_weight_share_milli` must be within
`[MIN_WEIGHT_SHARE_MILLI, PERMILLE]` and attester keys must be well-formed. See
`tests/test_chain.py::TestGovernance`.

### M3 — No transaction chain-id (cross-network replay)  *(Fixed)*
**Where:** `transaction.Transaction`, `state.can_apply`.
**Was:** a transaction carried no network identifier, so one signed on network A
(matching nonce/balance) could be replayed on network B.
**Fix:** transactions now carry a `chain_id` (the genesis hash), included in
`signing_bytes` so it is covered by the signature; `Transaction.on_chain(id)` sets
it before signing. A chain constructed with `require_chain_id=True` rejects any
transaction whose `chain_id` ≠ its own network id — so a tx signed for one network
is invalid on another. **Networked nodes (`httpnode`) enforce this by default**; the
in-process reference demos leave it off for convenience (it is a genesis-level rule,
so all nodes on a network agree). See `tests/test_chain.py::TestChainId`
(cross-network replay blocked).

### L1 — Hand-rolled ECVRF hardening  *(Partly fixed)*
**Where:** `cairn/vrf.py`.
**Fixed:** `verify` now rejects a `Gamma` that is the identity or **outside the
prime-order subgroup**, rejects a non-subgroup public key, and rejects non-canonical
scalars (`c`,`s` ≥ L) — closing small-subgroup and malleability corners. See
`tests/test_vrf.py::test_rejects_low_order_gamma`.
**Still open (documented):** pure-Python big-integer arithmetic is **not
constant-time**, so it can leak timing about the secret scalar. Closing this needs a
native, audited, constant-time ECVRF library — the right production step, not
something pure Python can honestly provide.

### L2 — `/blocks` has no pagination  *(Fixed)*
**Where:** `httpnode` GET `/blocks`.
**Fix:** `/blocks` now returns at most `MAX_BLOCKS_PER_REQUEST` blocks per request,
and `_sync` pages through (`from=`) to assemble the full chain — so one request can
no longer force serialization of the entire chain.

### L3 — Weak subjectivity on fresh sync  *(Fixed)*
**Where:** `blockchain.try_adopt`, `httpnode` config.
**Fix:** a node can be given a **weak-subjectivity anchor** `(height, hash)` (via
`Blockchain.weak_subjectivity` / the node's `weak_subjectivity` config). `try_adopt`
refuses any candidate chain that disagrees with the anchor, so a freshly-synced node
can't be fooled by a long-range fork. A running node also retains fork-choice
finality safety. See `tests/test_network.py::test_weak_subjectivity_rejects_conflicting_fork`.

### L4 — 160-bit truncated addresses  *(Accepted)*
Addresses are `crn1` + the first 20 bytes of `sha256(pubkey)`. Grinding a colliding
public key is ~2⁸⁰ work — the same trade-off Bitcoin makes. Accepted for a
reference client; documented for completeness.

---

## Positive observations (what holds up)

- **Blocks and transactions are self-validating.** A peer cannot forge a valid
  block (needs the elected steward's key) or transaction (needs the sender's key);
  every node re-executes and checks the state root. Network-level trust is not part
  of the security model.
- **Value is conserved.** `distribute_rewards` is integer-exact; supply only grows
  by capped issuance and only shrinks by burns (verified by evidence scenario 4 and
  the supply invariant test).
- **Consensus math is deterministic** (integer / fixed-point), removing the
  cross-machine rounding splits that have forked real chains.
- **Spend controls are enforced on-chain**: vesting locks are checked against
  *spendable* balance and committed in the state root; nonces prevent same-chain
  replay; mempool and block sizes are bounded.
- **Finality is irreversible** under fork choice, and the influence cap +
  personhood gating bound both block production and governance weight.

### D1 — Supply conservation broke during unbonding  *(Fixed)*
**Where:** `state.total_supply`. **Found by:** the fuzz harness (`scripts/fuzz.py`).
**Was:** `total_supply` summed only `balance + stake`. The unbonding queue (funds
between an UNSTAKE and its maturation) was counted in neither, so the supply-
conservation invariant `supply == genesis + issued − burned` broke for the duration
of every unbonding — undetectable until something actually unstaked, which no
earlier scenario did.
**Fix:** `total_supply` now also counts unbonding funds (they still exist and return
to the owner unless slashed). The fuzz harness asserts the invariant every block and
now passes across thousands of random unstakes.

## Fuzz / property-based testing

`scripts/fuzz.py` throws long sequences of random and hostile transactions at the
chain — malformed signatures, negative/huge amounts, wrong nonces, garbage
governance/finality/evidence payloads, random unstakes and slashes — and asserts
the core invariants never break and nothing crashes: **supply conservation, no
negative balances/stake, issuance ≤ cap, finality monotonic and never reverting**,
plus a deterministic independent replay and full audit at the end. It has run
clean across many seeds and tens of thousands of hostile transactions (a bounded
version, `tests/test_fuzz.py`, runs in CI). This is what surfaced D1.

## Final review pass (after fixes)

A second, deeper pass — including a property-based fuzz campaign — confirmed the
fixes hold, and surfaced one new invariant bug (D1, supply conservation during
unbonding), now fixed. All checks are green: 71/71 evidence checks, 67
unit/integration/fuzz tests, and thousands of hostile fuzz transactions across many
seeds; every demo audits clean.
Two honest nuances worth recording:

- **Round-time binding is weakest at block 1.** The deterministic check compares a
  block's timestamp to its *parent's*. Genesis has a fixed timestamp of 0, so at
  height 1 the binding barely constrains the round. This is bounded by the
  fork-choice fewest-rounds rule (a block-1 grind produces a heavier-round chain
  that loses), and the binding is fully effective from height 2 on, where parent
  timestamps are real. A launch genesis with a real timestamp would close even the
  block-1 gap.
- **Chain-id enforcement is a genesis-level policy**, on by default for networked
  (`httpnode`) deployments and off for the in-process reference demos. All nodes on
  a network share the genesis, so they agree — but an operator must not mix
  enforcing and non-enforcing nodes on the same network.

## Overall assessment

The consensus core is sound and, importantly, **does not rely on trusting the
network layer** — its guarantees come from re-validation and deterministic
execution. Every **High** and **Medium** finding is fixed and tested: slashing is
now on-chain and un-dodgeable (H1/H2), round-grinding is time-bound (M1), governance
can't set a chain-halting parameter (M2), and transactions can't be replayed across
networks (M3). Of the low-severity items, `/blocks` pagination (L2) and
weak-subjectivity anchors (L3) are fixed, and the VRF now validates adversarial
inputs (L1) — the only remaining item being that pure-Python crypto isn't
constant-time, which is a "use an audited native library for production" note, not a
design flaw. **No open High or Medium findings remain.** The honest pre-launch
checklist is now: a professional third-party audit, a constant-time VRF library, a
real proof-of-personhood source for the identity layer, and a VDF (or committee
randomness) if the last-revealer withholding bias must be closed.
