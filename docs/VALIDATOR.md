# Becoming a validator

Validators propose blocks and vote on them. A block is final once validators holding more
than two thirds of the bonded stake have signed it. Each validator proposes blocks in
proportion to its stake and receives that block's new CRN and its fees.

Anyone can become a validator by **bonding** CRN on-chain. Nobody approves you: the chain
recomputes the validator set from bonded stake at fixed intervals.

## What it takes

| You need | Why |
|---|---|
| CRN of at least the network's **minimum bond**, plus a little for fees | the stake the chain selects by, and can penalize |
| a [node](NODE.md) that stays online and reachable | validators that stop signing are removed |
| a **consensus key** on that node, registered by the address that bonds | your votes are signed with it |

### The minimum bond

The minimum is a parameter of each network (`min_bond` in its [network file](NETWORK_FILE.md)),
so it is whatever the network you join sets. Two further rules can make the practical
minimum higher:

- **Set size.** The set holds at most `max_validators` validators (100 by default). When it is
  full, you must bond more than the smallest validator in the set, and you take its place
  only if the entry cap below still holds.
- **Entry cap.** Stake joining the set in one step must stay below one third of the new total.
  On a young network with little stake, a large newcomer is therefore deferred until the set
  has grown. The `stake` command says when this applies to you.

The code's default is 1,000 CRN (100,000,000,000 pebbles); a network file can set another
value, and test networks often use a much smaller one. Faucet grants are deliberately smaller than a useful bond:
the faucet is for trying Cairn out, not for becoming a validator.

## Steps

### 1. Have a wallet with CRN

Create a wallet ([Wallet](WALLET.md)) and get CRN into it.

### 2. Run a node with its own consensus key

The node signs votes with a **consensus key** of its own. Your wallet's key (the **account
key**) holds your balance and your stake, and it never goes on the server.

```sh
python -m proto.cairn_node init ~/cairn-validator network.json --validator <your address>
python -m proto.cairn_node run ~/cairn-validator
```

`init` makes a new key for the node and prints its address (`consensus key : crn1qqq…`). The
node does not need your wallet or its password. Wait until `status` shows the node has caught
up (`syncing: False`).

Then register the node's key from your wallet. The wallet can stay on another computer: give
it any node folder (or `chain.db`) of the network to read and send through, and the node's
key address:

```sh
python -m proto.wallet setkey my-wallet.json ~/cairn-node <consensus key address> <fee>
```

On the node's own machine, the node folder can stand in for the key address
(`setkey my-wallet.json ~/cairn-validator ~/cairn-validator <fee>`): the wallet reads the
public key from `node.pub.json`.

The key takes effect at the **next validator-set change**: the next epoch boundary plus the
activation delay (or earlier, if a validator is jailed before that). Until then, the key in
force before keeps signing for your account. Registering before you bond is the simplest
order: the key is then in force from the moment you join the set.

`status` on the node shows `registered_key`, `key_in_force` and `key_matches`; `stake` in the
wallet shows the registered key and, until it takes effect, the one in force now.

What a compromised server can and cannot do:

- It can sign votes for your account: it can double-sign (your stake is then burned and the
  account tombstoned) or stop signing (your account is jailed).
- It cannot move your balance, bond, unbond or unjail: those need the account key.
- Rotate a key you no longer trust with another `setkey` (a new key from `python -m
  proto.cairn_node keygen` or a new node folder). The old key stays valid until the next
  set change, so take the old node offline first.

Older setup, not recommended: `init --key my-wallet.json` runs the node with the account key
(`run` asks for its password, or reads `CAIRN_NODE_PW`). Anyone who takes over that machine can
then move your balance and your stake. If your account later registers a consensus key, such a
node stops signing when that key takes effect.

#### Genesis validators

A network file can name the starting validators' consensus keys (`consensus_keys`, see
[Network files](NETWORK_FILE.md)). Each operator makes a key with
`python -m proto.cairn_node keygen <file>`, sends the printed address to whoever writes the
file, and sets up the node with `init --key <file> --validator <address>`.

#### Bitcoin comparison

Bitcoin has no validators: miners sign nothing with the keys that hold coins, and a block's
payout address can belong to a wallet that never touches the mining machine. Cairn's validators
must sign every block, so the closest equivalent is this split: a server key that can only
vote, and an account key kept offline that alone moves funds. As with Bitcoin addresses, the
chain records the hash of the key (its address), and the key itself travels with each vote.

### 3. Bond

```sh
python -m proto.wallet bond my-wallet.json ~/cairn-validator <amount> <fee>
```

The wallet first checks the bond against the chain's rules (for example, the minimum), so a
bond that would be refused costs nothing.

### 4. Watch it take effect

```sh
python -m proto.wallet stake my-wallet.json ~/cairn-validator
```

shows your bonded stake, the next epoch boundary, and your status:

| Status | Meaning |
|---|---|
| `candidate: considered at height N` | bonded; the set is recomputed at block N |
| `admitted: joins the set at a scheduled height` | selected; you join a few blocks later |
| `VALIDATING, weight …` | in the set: your node now votes and proposes |
| `JAILED for downtime …` | removed for not signing; see below |
| `TOMBSTONED …` | permanently banned for double signing |

The set is recomputed every `epoch` blocks and takes effect `delay` blocks after that.

**Voting weight and stake.** A newcomer joins with its whole stake as voting weight. A validator
already in the set that bonds more does not get all of it at once: weight entering the set in
one recomputation, from newcomers and top-ups together, must stay below a third of the new total.
Top-ups are granted in order of stake, largest first, and may be granted in part; the rest joins
at the following recomputations. Until then your voting weight is below your stake, and `stake`
shows how much is waiting. Your weight is never above your stake: if your stake falls, your
weight falls with it at the next recomputation. Voting, proposer turns, rewards and penalties all
follow the voting weight.

## Staying in good standing

### Liveness

Some blocks carry a record of which validators signed an earlier block. Over a window of
these records, each validator must appear in a minimum share of them (by default 5 % of the
last 100 records). A validator below that is **jailed**: removed from the set. By default no
stake is burned for downtime.

The proposer of a record chooses which signatures it carries, and could leave yours out. So a
missing signature is not counted at once: for `late_blocks` blocks any later block may carry it,
and other validators' nodes add it when they propose (they received it when you sent it). Only a
signature still missing after that counts as a miss. Your node does not have to do anything for
this; it only has to be online and signing. A proposer that left you out of every record and
also stopped every block that would add you back needs a third or more of the voting weight
and slows the chain visibly; with a 5 % minimum it must keep that up for 95 % of the window. After the jail period (600 blocks by default, and on networks
with a `jail_time`, also that many seconds of chain time) send:

```sh
python -m proto.wallet unjail my-wallet.json ~/cairn-validator <fee>
```

and you become a candidate again.

### Keep your clock right

Your node stamps each block it proposes with its clock, and refuses blocks more than 10 minutes
ahead of it ([Block times](NODE.md#block-times)). Run NTP (`timedatectl` on Linux shows
whether the clock is synchronized). A validator whose clock is behind by more than 10 minutes
votes against honest proposals and stalls while it waits for them; one whose clock is ahead
proposes blocks the other validators refuse until their clocks catch up, and loses those slots.
`status` shows how far other validators' proposals are from your clock (`clock`), and warns
when it is more than a minute.

### Penalties

**Double signing** (signing two different blocks at the same height and round) is punished in
two parts, after Ethereum's design:

- At once, when a block includes the evidence: 5 % (`double_sign_bps`) of your **peak voting
  weight** is burned from your stake (destroyed, not given to anyone). The peak is the largest
  voting weight you had at any height the evidence could be from, that is in the evidence window
  (about 21 days). The key is **tombstoned**: it can never validate again.
- Later, the **correlated** part. Offences are counted by the block that included their evidence.
  Two offences count together if their evidence was included at most
  `evidence_max_age + epoch + delay` blocks apart (21 days at the planned values), or, when blocks
  come faster, at most `evidence_max_age_time` seconds apart (counted from the time mark after the
  earlier inclusion). This window is not a parameter: it follows from the evidence window.
- About 21 days after your evidence was included, when no more evidence can join yours, the chain
  adds up the peak weights of everyone who counts with you, you included (S). It divides that by
  the set's total weight (T): the smaller of the totals at your infraction and at the inclusion,
  with the validators counted in S that had already left the set added back. Your total penalty
  becomes 3 (`corr_mult`) times S / T of your peak weight, at least the 5 % and at most all of it.
- Until then your stake is **held**: anything you were unbonding returns to your stake, and you
  cannot unbond. After that, the rest can be unbonded as usual.

What this means, in shares of the voting weight:

| Situation | Total burned |
|---|---|
| a validator with 1 % double-signs alone | 5 % of its weight |
| a validator with 10 % double-signs alone | 30 % |
| validators holding 20 % double-sign together | 60 % each |
| validators holding a third or more double-sign together | 100 % each |

An accident by one small validator stays cheap. An attack on the chain's safety needs more than
a third of the voting weight to double-sign, and then costs all of it. A large validator pays more
for the same mistake, because its mistake alone matters more. The burn applies to voting weight;
stake waiting to join the set (above) did not vote and is not counted. Unrelated double signs
whose evidence is included within 21 days of each other also count together, as in Ethereum
(which uses 36 days).

What exactly is guaranteed, and what is not:

- Double signs at one height always count together, whichever evidence of them is included: the
  real evidence, or evidence the offenders signed themselves for other heights (a "decoy"). A
  validator still in the set at that height cannot have been punished more than `delay` blocks
  earlier, and evidence of that height is included while it is still accepted, so every inclusion
  falls inside one window. Choosing the height of the included evidence changes neither the weight
  charged (the peak) nor, normally, T.
- It needs the evidence to be included before it expires (about 21 days). Nodes keep, for each
  offender, the evidence that stays acceptable longest, pass it on, and announce it again to new
  and existing connections; any honest proposer includes it in its next block.
- T can be larger than the total at the double sign in one case: weight joined the set at a set
  change between the double sign and the inclusion, and the evidence that was included first is
  one the offender signed for a height after that change (a coalition proposer can include such
  evidence if its turn comes before an honest one). The entry cap limits new weight to less than
  a third of the new total, so validators that held a third at the double sign then lose at least
  3 × 2/9, two thirds, each.
- Burns are taken from what the offender holds (stake and unbonding entries). Stake that voted at
  a height stays held at least as long as evidence of that height is accepted.

The common cause of double signing is running the same validator twice, for example a backup
started while the original still runs. Nodes that see both votes share them as evidence, and a
block records it: the two signed votes are the proof. The node refuses to sign a
conflicting vote, including after a crash and restart, using a record kept in its folder.
That protection is per folder, so **never run two copies of a validator's folder or key** at
the same time. Votes made with a registered consensus key also sign your account's address, so
they can never count for another account, even one that registered the same key. Do not give
two validators the same consensus key all the same: one leaked key then puts both at risk.

## Locked stake

A network's starting file can lock stake given at the start, for example a founder's allocation.
The chain then refuses any unbond that would take that account's stake below the locked amount:

- nothing is released before the lock's **cliff** date;
- from there to its **end** date, the lock releases evenly second by second;
- from the end date on, nothing is locked.

The chain judges these dates by its median time past, the median time of the last 11 blocks
([Block times](NODE.md#block-times)), as Bitcoin judges time locks. At one block per second
it trails the clock by about six seconds. Producing blocks faster does not move it faster
than the clock, so a lock cannot be shortened that way; at most it ends about 10 minutes early.

Everything else works as usual. Locked stake counts for validating, the validator proposes and
is paid, and its rewards go to its ordinary balance, which is not locked. Stake bonded on top
of the lock can be unbonded at any time. Penalties still apply: a double-signing burn comes out
of locked stake too, and the lock then simply leaves less to unbond.

Locks exist only in the starting state. No transaction can create, change or remove one, and
the chain ID commits to them, so a network with a different lock is a different chain.
`stake` shows any lock on your address, its release dates (UTC), the chain's median time past,
and how much you can unbond now.

## Leaving

```sh
python -m proto.wallet unbond my-wallet.json ~/cairn-validator <amount> <fee>
```

- If your remaining stake falls below the minimum, you leave the set at the next
  recomputation.
- **Exit limit.** Within one epoch, unbonds may lower the validator set's stake by less than
  a third of its total. When that much has already left, the chain refuses further unbonds
  from validators until the next epoch, and the wallet says how much can still leave and
  from which height. Stake you bonded above your current voting weight is not counted. In
  a small set this can mean leaving over several epochs: the last validator can never
  withdraw everything, and in a set of three equal validators none can leave fully until
  others join. This keeps unbonding from emptying the set at once. It does not stop the set
  changing in other ways: validators jailed or tombstoned, or replaced by larger newcomers in a
  full set, leave without counting.
- Unbonded CRN returns to your balance after the unbonding delay: `unbond_delay` blocks (300
  by default) and, on networks with an `unbond_time`, that many seconds of chain time counted
  from the set change that stops it voting. Both must pass, so faster blocks cannot shorten it.
  Until then it can still be burned for double signing committed while it was bonded. `stake`
  shows the height and the earliest chain time for each withdrawal.
- At most 7 withdrawals can be pending per account.

Keep the node running until you have left the set, or you may be jailed on the way out.

## Defaults

The values above are the code's defaults (`proto/admission.py`). Each network sets its own in
its network file; `stake` shows the ones in force.

| Parameter | Default |
|---|---|
| `min_bond` | 1,000 CRN (100,000,000,000 pebbles) |
| `max_validators` | 100 |
| `epoch` / `delay` | 100 / 2 blocks |
| `live_window` / `min_signed_bps` | 100 records / 5 % |
| `late_blocks` | 0 in the code (for tests). A network file always has it: left out, the next 4 commit records ([Network files](NETWORK_FILE.md#liveness)) |
| `jail_blocks` | 600 |
| `downtime_bps` | 0 (no burn) |
| `double_sign_bps` | 500 (5 %) |
| `corr_mult` | 3 (the correlation window follows the evidence window: `evidence_max_age + epoch + delay` blocks) |
| `unbond_delay` | 300 blocks |
| `unbond_time`, `evidence_max_age_time`, `jail_time` | 0 in the code (no time limit, for tests). A network file always has them: left out, they are the block counts times `block_interval` ([Network files](NETWORK_FILE.md)) |
