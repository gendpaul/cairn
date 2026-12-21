# Main network parameters (proposal)

This is a proposal for the main network's network file. It is not yet a decision. The code's
defaults (`proto/admission.py`) stay test-network values; a network sets its own values in its
[network file](NETWORK_FILE.md), and the chain ID commits to them.

**The owner decides** the starting allocations and stake locks (whose cliff and end are dates),
the genesis message, the network name, the seeds and the launch date (`genesis_time`). Nothing
here proposes any of those. The minimum
bond of 1,000 CRN is already the owner's decision.

## The values

```json
{
  "block_interval": 5.0,
  "admission": {
    "epoch": 720,
    "delay": 2,
    "min_bond": 100000000000,
    "max_validators": 100,
    "max_candidates": 400,
    "unbond_delay": 362880,
    "max_unbonding": 7,
    "evidence_max_age": 362158,
    "double_sign_bps": 500,
    "commit_every": 10,
    "commit_lag": 2,
    "live_window": 720,
    "min_signed_bps": 500,
    "downtime_bps": 0,
    "jail_blocks": 720,
    "unbond_time": 1814400,
    "evidence_max_age_time": 1810800,
    "jail_time": 3600,
    "corr_mult": 3,
    "late_blocks": 40
  }
}
```

At 5 seconds a block there are 17,280 blocks a day. `proto/test_vset_history.py` reads the block
above, checks that the parameters are valid, and checks that a node's weak-subjectivity guard
refuses (below) with them.

| Field | Value | Time at 5 s | Why |
|---|---|---|---|
| `block_interval` | 5 s | | The issuance schedule (`proto/monetary.py`, `BPY`) counts 6,311,520 blocks a year, which is 5 s blocks. Another interval would stretch or squeeze every year of it. |
| `epoch` | 720 blocks | 1 hour | The set changes at most hourly, so a validator joins or leaves within the hour. The exit limit (less than a third of the stake per epoch) then needs at least an hour to move a third. |
| `delay` | 2 blocks | 10 s | Every node knows the next set two finalized blocks before it takes over. Finality is immediate, so more buys nothing. |
| `min_bond` | 1,000 CRN | | Owner's decision. |
| `max_validators` | 100 | | Each vote carries a 2,420-byte ML-DSA-44 signature and a 1,312-byte key, and there is no aggregation. 100 keeps one block's votes near 0.4 MB per round. |
| `max_candidates` | 400 | | Bounds the work of each set selection; must exceed `max_validators`. |
| `unbond_delay` | 362,880 blocks | 21 days | The weak-subjectivity window: unbonded stake stays slashable this long. Long enough that a checkpoint a week or two old still protects a new node. |
| `max_unbonding` | 7 | | Pending withdrawals per account; bounds per-account state. |
| `evidence_max_age` | 362,158 blocks | 21 days less 722 blocks | As long as the rule `unbond_delay ≥ epoch + delay + evidence_max_age` allows: a double-sign can be punished for as long as the stake that signed it is still held. |
| `double_sign_bps` | 500 | 5 % | Burned from the offender's largest voting weight in the evidence window when its evidence is included; the key is also tombstoned for good. |
| `commit_every` / `commit_lag` | 10 / 2 | every 50 s | One block in ten records who signed the block two heights earlier. |
| `live_window` | 720 records | 7,200 blocks, 10 hours | The liveness window. Long enough that a restart, an upgrade or a short outage is never punished. |
| `min_signed_bps` | 500 | 5 % | Owner's decision (RC8), the Cosmos Hub's value. A validator absent from more than 95 % of a window is jailed: after 9.5 to 19 hours down, depending on where in its window the outage starts. RC7 proposed 50 %; a coalition proposing more than half of the records could then leave online validators' precommits out until they were jailed (review finding W-4). Now it would have to keep them out of more than 95 % of the records, and late precommits (next row) take even that away from it unless it also stops every honest block. The cost: a dead validator keeps its weight longer before it is removed (with 50 %: 5 to 10 hours). |
| `late_blocks` | 40 | 200 s, 4 records | A validator missing from a commit record counts as absent only if no block in the next 40 carries its precommit for that height (RC8). Honest proposers add the precommits they hold. Also what a network file gets if it leaves the field out. |
| `downtime_bps` | 0 | | Downtime burns nothing; the validator only leaves the set. A Bitcoin miner that goes offline loses nothing but the blocks it does not find. |
| `jail_blocks` | 720 | 1 hour | Earliest `unjail` after a downtime jailing. |
| `unbond_time` | 1,814,400 s | 21 days | The unbonding delay in time. Stake comes back when both 362,880 blocks and 21 days of median time past have passed, so faster blocks cannot shorten it. The days count from the set change that stops the stake voting, so at 5 s blocks the release comes up to an hour after the block count. |
| `evidence_max_age_time` | 1,810,800 s | 21 days less 1 hour | Evidence is refused only when both its blocks and this time have passed. The rule is `unbond_time > evidence_max_age_time` (the release clock starts after the stake stopped voting, so no epoch margin is needed); the hour mirrors the one-epoch margin of the block values. |
| `jail_time` | 3,600 s | 1 hour | `unjail` needs both `jail_blocks` and this. |
| `corr_mult` | 3 | | Correlated double-sign penalty: 3 times the share of the voting weight punished with evidence included within the correlation window, at least the 5 % base, at most all. Ethereum's `PROPORTIONAL_SLASHING_MULTIPLIER` is 3. The window is not a parameter: it is `evidence_max_age + epoch + delay` blocks (362,880, 21 days) or `evidence_max_age_time` seconds, whichever is longer, counted between inclusions. Every double sign at one height falls in one window, whichever evidence of it is included, so validators that held a third of the weight at that height lose all of it (see [Becoming a validator](VALIDATOR.md#penalties) for the exact rule and its limits). The correlated part is settled about 21 days after the inclusion; until then the offender's stake is held. |

### Block time rules

These are fixed in the code (`proto/blocktime.py`), not in the network file. The median rule is
Bitcoin's; the future limit is shorter than Bitcoin's (RC8):

| Rule | Value | Why |
|---|---|---|
| Median time past | median of the last 11 block times | A block's time must be later than it (chain rule). Stake locks are judged by it. Bitcoin uses 11 blocks. |
| Future limit | 600 s (10 minutes) | A node waits for a block more than this far ahead of its clock (node rule, not a chain rule). Bitcoin uses 2 hours, twelve of its blocks; with 5 s blocks and NTP-synchronized validators 10 minutes is ample, and every bound below shrinks with it. |

At 5 s blocks the median time past trails the clock by about 30 seconds. A proposer can push it
at most 10 minutes ahead of the honest validators' clocks, which bounds how early a dated lock can
end, and how much a time period can be shortened (about 10 minutes; [Block times](NODE.md#block-times)
says who can reach that bound). A burst of blocks as fast as the rules allow reaches the limit
after at most 3,600 blocks and then goes no faster than six blocks a second. A node's trusting
period for checkpoints is `unbond_time` less 30 minutes and 11 block intervals: 21 days less
about 31 minutes. The unbonding, evidence and jail periods have
a length in blocks and one in time, and both must pass, as Bitcoin's relative lock times
(BIP68) are in blocks or in median time past. Nothing makes blocks come every 5 s; without the
time half, validators producing blocks at 1 s would shrink 21 days of unbonding to 4.2. The
epoch stays in blocks: it is how often the set may change, not a protection period.

### Comparison

| | Cairn (proposal) | Cosmos Hub | Ethereum | Bitcoin |
|---|---|---|---|---|
| Block time | 5 s | about 6 s | 12 s slots | 10 minutes |
| Unbonding | 21 days | 21 days | exit queue, then about 27 hours; longer after a slashing | none |
| Evidence age | 21 days less one epoch | equal to the unbonding period | until the validator has withdrawn | none |
| Double-sign penalty | 5 % burned at once and tombstoned; about 21 days later raised to 3 × the share whose evidence was included within 21 days of its own, up to 100 % | 5 %, tombstoned | at least 1/4096 of the stake at once, ejected; about 18 days later a correlation penalty of 3 × the share slashed in the surrounding 36 days, up to 100 % | none |
| Security periods | blocks and time, the longer applies | time (unbonding 21 days) | epochs (fixed 12 s slots) | blocks (coinbase maturity), time for time locks (BIP68/113) |
| Downtime | jailed, no burn | jailed, 0.01 % | small penalties, larger while finality stalls | none |
| Set size | 100 | about 200 (set by governance) | no fixed limit (signatures are aggregated) | none |
| Set changes | hourly | every block | every epoch (6.4 min), rate-limited | none |

Bitcoin has no equivalent for most of these: it has no validators, stake or unbonding, and
proof of work needs no weak-subjectivity window. Its closest counterparts are the 10-minute
block interval, the 2,016-block difficulty period (a kind of epoch) and the checkpoints that
Bitcoin Core used to ship (see [Running a node](NODE.md#checkpoints-and-the-weak-subjectivity-period)).
Cairn finalizes every block, so it has no orphaned blocks and no reason for a 10-minute interval.

## What the long windows mean for a node

**The weak-subjectivity guard refuses.** With these values the window is 362,880 blocks, 21
days. A node's `"weak_subjectivity": "auto"` setting refuses when the window lasts at least a
day, so on this network it refuses to sync past the window's edge from a point it does not
trust. (On test networks with the code's default of 300 blocks it only warns.)

**What a new node's operator must do.** In plain words:

1. Get the network file from the official source, and check its chain ID through a second
   channel (the website, for example).
2. If the network is more than 21 days old, get a **checkpoint**: a recent block's height and
   ID, written `HEIGHT:BLOCKID`. Ask someone you trust: your own other node, a friend's node,
   or the network's website. Two sources that agree are better. Any running node shows it as
   `latest_block` in its `status`. It must be less than 21 days old.
3. Start the node with it: `init --checkpoint HEIGHT:BLOCKID` (or `run --checkpoint ...`). The
   node keeps it in its `config.json`.
4. A node that was switched off for more than 21 days needs a new checkpoint the same way.

Without a checkpoint, such a node stops syncing at the edge of the window and says why. It does
not follow a chain it cannot check. Releases of the network file can carry a recent checkpoint.

## Cost of the long windows

The validator-set history used to be one state value rewritten at every set change. With a
21-day window it passed the state's 1 MiB value limit after about 80 set changes, which
would have stopped the chain within a day. It is now stored one entry per change (see
"Upgrading: validator-set history storage" in [Running a node](NODE.md)). Measured with 100
validators, each with a consensus key, and a set and key change every epoch
(`proto.test_vset_history`, and the measurement in its commit):

- Each set change writes about 21 KB of state, the same after 4,000 changes as after one.
- Looking up the set at any height in the window takes about 0.2 ms.
- The state holds the window's sets: at most one per epoch, plus one per jailing. At
  `epoch` 720 that is about 504 hourly entries, at most about 10 MB.
- Each node also keeps every set since genesis (to check old certificates): one row per change,
  at most about 180 MB a year if the set changed every hour.
- The evidence window also counts time (`evidence_max_age_time`). If validators produced blocks
  faster than 5 s, the window would hold more epochs, and so more sets. At the fastest pace the
  chain rules allow (the median time past must rise a second every six blocks) that is up to
  about 15,000 entries (one per epoch), about 300 MB of state. At the planned pace nothing changes.
- The time marks are one small value per epoch, at most 15,093 kept (sized for that fastest
  pace), well under 1 MB.

**Certificate storage.** Each block is stored with its certificate, the signed votes of more than
2/3 of the stake. It used to be JSON with every key and signature in hex: about 7.7 KB per vote,
0.85 MB per block at 100 validators with every validator voting, 14.6 GB a day at 5 s blocks.
It is now binary, with each key stored once and old certificates cut to a minimal quorum (see
"Upgrading: certificate store format and pruning" in [Running a node](NODE.md)). Measured
with `python -m proto.bench_certstore`, blocks without transactions:

| Validators | Per block | Per day | 21 days (pruned node) | A year (archive node) |
|---|---|---|---|---|
| 21 | 43 KB | 0.74 GB | 16 GB | 270 GB |
| 100 | 190 KB | 3.3 GB | 69 GB | 1.2 TB |

What is left is signatures (2,420 bytes each, no aggregation), so `max_validators` sets the
cost. A node keeps the 21-day window by default and drops older blocks; `"archive": true` keeps
everything. New nodes sync from the first block, so the network needs archive nodes: the seeds
should run as archive nodes, with about 1.2 TB a year of disk at 100 validators.
