# Validator-set transition invariants

Status: review specification for release candidate 7 (RC7, `rc7-phase10`), written for the
pre-publication review (workstream 3). It states what the validator-set rules are meant to
guarantee, which of those guarantees BFT safety actually needs, where the code enforces each one,
and which test checks it. It is not a proof. Findings W-1 to W-5 refer to the review report.

**RC8 update.** W-1 (with S-5 of workstream 1), W-2 and W-4 are fixed in release candidate 8: the
chain halts when no member of the latest set is eligible (H1 below), incumbents' increases share
the entry cap by weight, and absences from commit records stay open for `late_blocks` so later
blocks can fill them (with `min_signed_bps` 500 on the main-network proposal). W-3 and W-5 are
documented, not changed. The tables below give the RC8 status; the RC7 status is noted where it
differed.

Code: `proto/admission.py` (`select`, `end_block`, `process_accountability`, `apply_*`, history
rings), `proto/consensus_min.py` (`execute_block`, the order of a block's steps), `proto/bft_net.py`
(the set and keys each height uses). Checks: `proto/test_vset_transitions.py`.

## 1. Model

Parameters (network file, `admission`): epoch `E`, delay `d` (1 <= d < E), `min_bond`,
`max_validators`, `max_candidates`, `unbond_delay`, `evidence_max_age` (ema), `commit_every`,
`commit_lag`, `live_window`, `min_signed_bps`, `jail_blocks`, `double_sign_bps`, `corr_mult`,
`corr_window`, `late_blocks` (RC8), and the time periods `unbond_time`, `evidence_max_age_time`,
`jail_time`.

Per account `a` after block `x`: stake `s_x(a)`, unbonding queue `q_x(a)` (sum of pending
withdrawals), registered consensus key `k_x(a)`, jailed (until a height and a time), tombstoned.

`a` is **eligible** after block `x` if it is in the candidate list, not jailed or tombstoned, and
`s_x(a) >= min_bond`.

Sets: `L_x` is the most recently scheduled set after block `x` (`latest_set`). `V_h` is the set in
force at height `h` (`set_at`), a map from validator to voting weight; `W(V)` is its total.
`K_h` is the consensus-key map in force at `h` (`keys_at`).

Block `x` is executed in this order (`consensus_min.execute_block`):

1. median-time-past check, issuance;
2. transactions in order: `bond`, `unbond` (exit limit), `unjail`, `setkey`, transfers;
0. (RC8) if the state records a halt, the block is invalid;
3. accountability: evidence (base burn, tombstone, V-107 record and hold), then late precommits
   (RC8: each closes one open absence), then the commit record (present validators counted; with
   `late_blocks` > 0 absent ones are recorded as open absences, else counted as misses), then
   absences open for `late_blocks` count as misses (downtime jailing). The jailed and tombstoned
   validators form `removed`;
4. `end_block`: time mark, correlated settlement, queue release, then, if `x mod E = 0` or
   `removed` is not empty:
   - (RC8) if no member of `L_{x-1}` outside `removed` is eligible, the halt `[x, reason]` is
     recorded and nothing is scheduled;
   - if `x mod E = 0`: `new = select(state, L_{x-1})`;
   - else: `new = L_{x-1}` without `removed`, weights unchanged;
   - if `new != L_{x-1}`, `new` is scheduled from `x + d`; the key map of `new` is scheduled from
     `x + d` if it changed;
5. the block's time joins the median window.

A **transition** is a pair of consecutive scheduled entries. An **epoch transition** is scheduled
at a block `x` with `x mod E = 0`; a **removal transition** at any other block.

Overlap of two sets: `ov(V, V') = sum over a of min(V(a), V'(a))`.

## 2. What BFT safety needs across set changes

Each height is decided by its own set: a block at `h` is final with precommits from more than
`2/3 W(V_h)`. Two conflicting final blocks at `h` need more than `1/3 W(V_h)` to sign both. So:

- **Per-height safety** needs, at every `h`, (a) every honest node uses the same `V_h` and `K_h`,
  and (b) faulty weight in `V_h` stays below `W(V_h)/3`. Nothing about the overlap of consecutive
  sets is needed for (a) or (b): nodes verify every block's certificate against the set the chain
  itself scheduled. This is why N1, D1, D2 and K1 below are the safety-critical invariants.
- **Accountability** (a safety violation must cost the signers their stake) needs J1 and W1: whoever
  can sign at `h` must still have stake that evidence can reach, and a tombstoned key must stop
  counting.
- **Assumption (b) is stated on voting weight.** RC7's white paper stated it on bonded stake. With
  V-103, weight and stake differ while increases wait, and W-2 showed a coalition below a third of
  the bonded stake holding more than two thirds of the weight. RC8 states it on voting weight
  (white paper 11.1) and shares increases by weight, so E4 holds for increases; how fast a
  coalition's weight can still grow is T1.
- **Rate limits** (entry cap, exit limit) do not make a set safe. They bound how fast a coalition's
  share of the weight can grow (T1), which matters for (b) when new stake arrives, and for how old
  a trusted checkpoint may be. They are *not* a substitute for the unbonding delay: the set can be
  completely replaced in a few epochs (Section 4).

## 3. Invariants

"Enforced by" names the code that makes the invariant true. "Checked" names the check in
`proto/test_vset_transitions.py` (the `Chain` checker runs after every block; the hypothesis state
machine and the explorer drive it).

### Safety-critical

| Id | Invariant | Enforced by | Checked | Status |
|---|---|---|---|---|
| N1 | `V_h` is never empty, every weight is a positive integer, `|V_h| <= max_validators`. | `end_block` (halts instead of scheduling an empty or unbacked set), `select` (cap on size) | `EMPTY_OR_BAD`, `TOO_MANY` | holds |
| H1 | (RC8) The chain halts at block `x` exactly when `x` is an epoch boundary or removes validators and no member of `L_{x-1}` outside `removed` is eligible; no block after a halt is valid. | `end_block`, `consensus_min.execute_block` | `HALT`, `HALT_WITH_ELIGIBLE`; the driver produces no block after a halt; `TestRC8Halt`, `TestFindingsOnRealNode` (real node refuses) | holds |
| D1 | An entry scheduled in block `x` takes effect at `x + d`; at most one per block, so effective heights strictly rise. | `end_block`, `_hist_append` | `DELAY`, `KEY_DELAY` | holds |
| D2 | `V_h` and `K_h` are functions of the state after block `h - d`: once that block is final they never change. Honest nodes that agree on the final chain agree on every set and key map they will need. | D1, the state root covers the rings | `SET_CHANGED_AFTER_FIXED` | holds |
| K1 | `K_h` names only members of `V_h`; `K_h(a)` is the key `a` had registered at the last key refresh before `h - d` (refresh: an epoch boundary with a non-empty selection, or a block with a removal that leaves someone); votes, commit records and evidence of height `h` are checked against `K_h`; a vote signed with a registered key also signs the validator's address. | `_set_keys`, `keys_at`, `evidence.signer` | `KEY_MAP`, `KEY_FOR_NON_MEMBER`; commit records and evidence in the simulation are signed with the modelled key; scenario tests for old-key framing and shared keys | holds |
| J1 | A validator jailed or tombstoned in block `x` is not in `V_h` for any `h >= x + d` that can still have a valid block (until an unjail; never again after a tombstone). | `end_block` removal path; H1 | `JAILED_IN_SET` | holds (RC8). RC7: **failed (W-1)** when every remaining member of `L` was removed at once (the removal was skipped, and an epoch selection with nobody eligible kept `L`); now that block halts the chain |
| W1 | Every member of `V_h` that is not jailed has `V_h(a) <= s(a) + q(a)`, and nothing it holds is released while evidence of a vote at `h` can still be included (`unbond_delay >= E + d + ema` blocks; `unbond_time > evidence_max_age_time`). | `select` (weight <= stake at boundaries), `validate`, `_queue_release`, V-107 hold; H1 | `WEIGHT_NOT_BACKED`, `HELD_HAS_QUEUE`, `HELD_UNBOND` | holds (RC8). RC7: **failed (W-1)**: a member that unbonded everything in the window where all other members were tombstoned kept its weight after its queue was released; now the removal halts the chain while that queue is still held |

### Rate limits and accounting

| Id | Invariant | Enforced by | Checked | Status |
|---|---|---|---|---|
| E1 | Entry cap. At an epoch transition, `3 * entering < W(V')`, where `entering = sum over a of (V'(a) - min(V'(a), V(a)))` (newcomers whole, incumbents' increases). | `select` | `ENTRY_CAP`, `ENTRY_CAP_NO_INCUMBENT` | holds (RC8: with no eligible incumbent the chain halts; `select` returns nothing). RC7: failed under W-1 (the ranked set was taken uncapped) |
| E2 | At an epoch transition every member has `V'(a) <= s(a)`, is eligible; a newcomer enters with exactly its stake; an incumbent keeps at least `min(s(a), V(a))`. | `select` | `WEIGHT_ABOVE_STAKE_AT_BOUNDARY`, `JAILED_SELECTED`, `NEWCOMER_PARTIAL`, `INCUMBENT_CUT` | holds |
| X1 | Exit limit. In exit window `k` (heights `kE+1 .. (k+1)E`), the weight that unbonds take out of the latest set stays below a third of its total at the time of each unbond. | `apply_unbond`, `exit_room` | `EXIT_LIMIT` | holds. It counts only unbonds (see O2; kept so in RC8, W-3) |
| R1 | A removal transition removes members and changes no other weight. | `end_block` | `REMOVAL_CHANGED_WEIGHTS` | holds |
| O1 | Overlap with the new set: `ov(V, V') > 2/3 W(V')` at an epoch transition (from E1), `= W(V')` at a removal. | E1, R1 | via E1, R1 | holds except under W-1 |
| O2 | Overlap with the old set: **no lower bound**. Unbonds remove less than a third; replaced members, downtime jailing (each event below a third, else the chain halts) and tombstones are not counted. | (none) | `test_one_epoch_turnover_without_slashing` (50 % of the old weight gone in one transition, no double-sign) | by design; W-3. RC8 keeps it and corrects the documents (white paper 7.2): removals cannot be refused, so counting them would only refuse honest exits after a punishment; safety needs per-height agreement on the set (N1, D1, D2, K1), not overlap; a checkpoint's protection comes from the unbonding delay; and the case where nothing eligible remains now halts (H1) |
| S1 | Supply: balances + stake + queue = recorded supply; supply + burned = genesis + issuance. | `burn_bonded`, queue functions | `SUPPLY` | holds |
| S2 | While a V-107 record is unsettled the offender has no queue entries and cannot unbond. | `_hold_for_penalty`, `apply_unbond` | `HELD_HAS_QUEUE`, `HELD_UNBOND` | holds |
| J2 | A validator whose precommits reach every proposer is never jailed for downtime. | (RC8) open absences and late precommits (`process_accountability`, `_check_late`; honest proposers: `bft_net._late_votes`) | `test_W4_*`, `TestRC8LatePrecommits`, `TestRC8LateOnRealNode` | holds (RC8) whenever, within `late_blocks` after each record, an honest proposer's block is finalized. A coalition with a third or more of the weight can stop honest blocks; it must then keep that up for `1 - min_signed` of the window (95 % with 500) to jail anyone, visibly slowing the chain. RC7: **failed (W-4)** when a coalition proposed more than `1 - min_signed` of the records |
| E4 | A coalition's share of the voting weight does not rise above both its previous share and its share of the eligible bonded stake. | (RC8) `select`: incumbents' increases shared pro rata to weight (`_prorata`; rounding dust to the smallest) | `test_W2_*`, `TestRC8ProRata` | holds (RC8) among incumbents. Residual: an incumbent's increase takes the room no other incumbent wants, before newcomers, so when honest new stake arrives only as newcomers a coalition grows at T1 (`test_residual_honest_stake_arriving_only_as_newcomers`: 0.556, 0.704, 0.802). RC7: **failed (W-2)** |

### Takeover speed (T1)

Let `alpha` be a coalition's share of `W(V)` and `alpha'` its share one epoch transition later.
Only E1 limits it; the attacker's budget is unlimited.

- Honest weight unchanged, set not full: `alpha' < (1 + 2 alpha) / 3`. From 0: below 1/3, 5/9,
  19/27 (0.704), 65/81 after 1, 2, 3, 4 transitions. More than 1/2 needs 2 transitions, more than
  2/3 needs 3. Simulated with the real `select`: 0.333, 0.556, 0.704, 0.802.
- Full set (newcomers replace the smallest members, the replaced weight does not count as an exit):
  `alpha' < alpha + 1/3` roughly. Simulated: 0.30, 0.60, 0.90, 1.00. Every honest validator is gone
  after 4 transitions.
- Honest validators unbonding at the exit limit at the same time: simulated 0.333, 0.667, 0.913.
- RC7 under W-1: 0 to 1 in one transition (RC8: the chain halts instead). RC7 under W-4 (above
  50 % with the then main-network `min_signed_bps` 5000): 0.55 to 0.79 within one liveness window,
  with no new stake (RC8: no honest validator jailed at 55 % or 65 % with late precommits, nor at
  55 % with `min_signed_bps` 500 alone).

On the main network an epoch is 720 blocks (one hour at 5 s blocks): more than 2/3 three hours
after the first bond, with enough stake.

## 4. Consequences for operators and documents

- A checkpoint's safety comes from the unbonding delay (stake that could sign a false history can
  still be burned), not from the rate limits: the set can turn over completely in about four
  epochs.
- The white paper's assumption now reads "less than one third of the voting weight" (RC8; W-2).
- If every validator double-signs (a shared software defect), the chain halts in the block that
  tombstones the last eligible member (RC8; RC7 kept the tombstoned validators voting and handed
  the next epoch to whoever had bonded `min_bond`). The recovery is a coordinated release
  (`docs/UPGRADES.md`, "If the chain halts because no validator is eligible").
- W-5 (unchanged, within "a third offline halts"): a newcomer that enters just under the cap and
  never signs uses up the margin for honest outages until it is jailed a liveness window later.

## 5. Appendix: TLA+ sketch (not model-checked)

No TLA+ tools were available on the review machine, so this module was not run. It fixes the
state and the actions at the level of `proto/admission.py`, with time abstracted away and the
selection written as a fold over the candidates in rank order. Bounds for a first TLC run:
3 validators and 1 newcomer, stakes in `{0, 100, 200, 300, 400}`, `E = 2`, `d = 1`, depth 12.

```tla
---------------------------- MODULE VsetTransitions ----------------------------
EXTENDS Integers, FiniteSets, Sequences
CONSTANTS Acct, Stakes, E, D, MinBond, MaxVal
VARIABLES h, stake, jailed, tomb, tombAt, sched, offline
\* sched: sequence of [eff |-> n, set |-> [Acct -> Nat]] (weight 0 = not a member)

W(S) == LET F[X \in SUBSET Acct] == IF X = {} THEN 0
                                     ELSE LET a == CHOOSE y \in X : TRUE IN S[a] + F[X \ {a}]
        IN F[Acct]
Members(S) == {a \in Acct : S[a] > 0}
Latest == sched[Len(sched)].set
SetAt(n) == LET i == CHOOSE i \in 1..Len(sched) : sched[i].eff <= n /\
                       \A j \in 1..Len(sched) : sched[j].eff <= n => j <= i
            IN sched[i].set
Eligible(a) == stake[a] >= MinBond /\ ~jailed[a] /\ ~tomb[a]
Entering(S, T) == W([a \in Acct |-> T[a] - (IF S[a] < T[a] THEN S[a] ELSE T[a])])
Overlap(S, T) == W([a \in Acct |-> IF S[a] < T[a] THEN S[a] ELSE T[a]])

\* Select(L): RankOrder(stake), incumbents start at min(stake, L[a]), increases and newcomers
\* granted in rank order while 3 * came < total (admission.select, lines 893-938). Placeholder
\* below: incumbents only (no entries); the rank-order fold is left to the first TLC run.
Select(L) == [a \in Acct |-> IF Eligible(a) /\ L[a] > 0 THEN (IF stake[a] < L[a] THEN stake[a] ELSE L[a]) ELSE 0]

Init == /\ h = 0 /\ jailed = [a \in Acct |-> FALSE] /\ tomb = [a \in Acct |-> FALSE] /\ tombAt = [a \in Acct |-> 0]
        /\ stake \in [Acct -> Stakes] /\ offline = {}
        /\ sched = << [eff |-> 1, set |-> [a \in Acct |-> IF stake[a] >= MinBond THEN stake[a] ELSE 0]] >>

Bond(a, x)   == stake' = [stake EXCEPT ![a] = @ + x] /\ UNCHANGED <<h, jailed, tomb, tombAt, sched, offline>>
Tombstone(a) == a \in Members(SetAt(h + 1)) /\ ~tomb[a] /\ tomb' = [tomb EXCEPT ![a] = TRUE]
                /\ tombAt' = [tombAt EXCEPT ![a] = h + 1]   \* evidence in the next block
                /\ UNCHANGED <<h, stake, jailed, sched, offline>>
EndBlock == LET x == h + 1
                new == IF x % E = 0 THEN Select(Latest)
                       ELSE [a \in Acct |-> IF tomb[a] \/ jailed[a] THEN 0 ELSE Latest[a]]
            IN /\ h' = x
               /\ sched' = IF W(new) = 0 \/ new = Latest THEN sched
                           ELSE Append(sched, [eff |-> x + D, set |-> new])
               /\ UNCHANGED <<stake, jailed, tomb, tombAt, offline>>
Next == \/ EndBlock \/ \E a \in Acct : Tombstone(a) \/ \E a \in Acct, x \in {100} : Bond(a, x)

N1 == W(SetAt(h + 1)) > 0
J1 == \A a \in Acct : tomb[a] /\ tombAt[a] + D <= h + 1 => SetAt(h + 1)[a] = 0   \* fails: W-1
E1 == \A i \in 2..Len(sched) : (sched[i].eff - D) % E = 0 =>
        3 * Entering(sched[i-1].set, sched[i].set) < W(sched[i].set)
==================================================================================
```

The Python explorer in `proto/test_vset_transitions.py` (`explore`) is the bounded model check that
was actually run: it executes the real `proto/admission.py` code on every sequence of actions up
to a depth (see the review report for the bounds and results).
