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
| that node running **with the key of the address that bonds** | your votes are signed with it |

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

### 2. Run a node with that wallet's key

```sh
python -m proto.cairn_node init ~/cairn-validator network.json --key my-wallet.json
python -m proto.cairn_node run ~/cairn-validator
```

`run` asks for the wallet's password (or reads it from `CAIRN_NODE_PW`). Wait until
`status` shows the node has caught up (`syncing: False`).

> **Your validator's key is also your account key.** While it runs, the node holds the
> decrypted key in memory, so anyone who takes over that machine can move your balance and
> your stake. Keep only the bond and a small amount for fees in the validator's address. A
> separate key for voting does not exist yet; this is a known limitation.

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

## Staying in good standing

### Liveness

Some blocks carry a record of which validators signed an earlier block. Over a window of
these records, each validator must appear in a minimum share of them (by default 10 % of the
last 100 records). A validator below that is **jailed**: removed from the set. By default no
stake is burned for downtime. After the jail period (600 blocks by default) send:

```sh
python -m proto.wallet unjail my-wallet.json ~/cairn-validator <fee>
```

and you become a candidate again.

### Penalties

**Double signing** (signing two different blocks at the same height and round) is punished:

- 5 % of its voting weight at the time is burned from its stake (destroyed, not given to
  anyone), and
- the key is **tombstoned**: it can never validate again. The remaining stake can be unbonded.

Nodes that see both votes share them as evidence, and a block records it: the two signed
votes are the proof. The node refuses to sign a
conflicting vote, including after a crash and restart, using a record kept in its folder.
That protection is per folder, so **never run two copies of a validator's folder or key** at
the same time.

## Locked stake

A network's starting file can lock stake given at the start, for example a founder's allocation.
The chain then refuses any unbond that would take that account's stake below the locked amount:

- nothing is released before the lock's **cliff** height;
- from there to its **end** height, the lock releases evenly block by block;
- from the end height on, nothing is locked.

Everything else works as usual. Locked stake counts for validating, the validator proposes and
is paid, and its rewards go to its ordinary balance, which is not locked. Stake bonded on top
of the lock can be unbonded at any time. Penalties still apply: a double-signing burn comes out
of locked stake too, and the lock then simply leaves less to unbond.

Locks exist only in the starting state. No transaction can create, change or remove one, and
the chain ID commits to them, so a network with a different lock is a different chain.
`stake` shows any lock on your address and how much you can unbond now.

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
  others join. This keeps the set from being emptied or swapped out at once.
- Unbonded CRN returns to your balance after the unbonding delay (300 blocks by default).
  Until then it can still be burned for double signing committed while it was bonded.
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
| `live_window` / `min_signed_bps` | 100 records / 10 % |
| `jail_blocks` | 600 |
| `downtime_bps` | 0 (no burn) |
| `double_sign_bps` | 500 (5 %) |
| `unbond_delay` | 300 blocks |
