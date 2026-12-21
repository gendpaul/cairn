# Running a node

A node keeps a full copy of the chain and checks every block with the chain's own rules. It
relays transactions, serves history to nodes that are catching up, and gives your wallet
something to read and send through. If its key has stake in the validator set, it also votes
and proposes blocks: see [Becoming a validator](VALIDATOR.md).

The program is `python -m proto.cairn_node`. It needs the [install steps](INSTALL.md) and a
**network file** published by the network you are joining. No public network file exists yet.

## 1. Set up a node folder

```sh
python -m proto.cairn_node init ~/cairn-node network.json
```

This creates `~/cairn-node` (readable only by you) with:

| File | What it is |
|---|---|
| `network.json` | a copy of the network file |
| `config.json` | listening address, port, disk thresholds, minimum fee |
| `node.key` | the node's key: its identity and, for a validator, its consensus key (secret; mode 0600) |
| `node.pub.json` | the public part of `node.key` (for the wallet's `setkey`) |
| `tls.cert`, `tls.key` | the node's TLS certificate and key (`tls.key` is secret) |

and prints the node's identity (`crn1qqq…`). Options:

| Option | Default | Meaning |
|---|---|---|
| `--port N` | 7200 | TCP port to listen on |
| `--host ADDR` | 0.0.0.0 | address to listen on (`127.0.0.1` = this computer only) |
| `--advertise HOST` | none | public IP or DNS name other nodes should use to reach you |
| `--validator ADDR` | none | the bonded account this node votes for, with its own consensus key ([details](VALIDATOR.md)) |
| `--key FILE` | new key | use this key file (from `keygen`) as the node key; or, not recommended, a wallet keystore |
| `--local` | off | accept private and local addresses from other nodes, and count each local address as a separate peer group (single-machine and LAN tests only) |
| `--checkpoint HEIGHT:BLOCKID` | none | a block the node treats as final; may be repeated ([Checkpoints](#checkpoints-and-the-weak-subjectivity-period)) |

A node without `--key` gets a new key. It holds no funds. It names the node on the network and,
with `--validator`, signs that account's votes once the account has registered it. `init`
refuses to touch a folder that is already a node folder.

`python -m proto.cairn_node keygen <file>` writes a new key file (mode 0600) and prints its
address, for a key that must be known before the node folder exists (a genesis validator's).

`init` also checks the network file. The file must state its `chain_id`, and the file's
contents must produce that ID; otherwise `init` refuses, because the file was altered or is
incomplete. `init` prints the chain ID: **compare it with the one the network publishes**
(on its website, for example). The file sets everyone's starting balances and the rules, so a
substituted file means a different chain. The desktop wallet shows the chain ID during setup
and on its Node tab.

## 2. Open the port

To accept connections from other nodes, allow incoming TCP on the port (7200 by default) in
your firewall and, at home, forward it on your router. A node that cannot accept connections
still works: it connects out to others.

## 3. Run it

```sh
python -m proto.cairn_node run ~/cairn-node
```

On start it:

1. checks free disk space, then opens the chain, creating the starting state from the
   network file the first time;
2. checks the chain's ID against the network file, and **refuses to start** if they differ
   (wrong network file, or a folder from another network);
3. connects to the network's seed nodes over TLS 1.3, proves its identity with its ML-DSA
   key, agrees on extra post-quantum encryption keys (ML-KEM-768; see "Upgrading:
   post-quantum transport"), finds more peers through them, and catches up. While catching up it accepts only
   blocks carrying a valid finality certificate from the validators.

   It asks up to four peers at once for different ranges of blocks and applies them strictly
   in height order. If a peer is down, busy, slow or sends a block that fails its checks,
   that range is asked of another peer. History is sent compressed (about half the size).
   Each reply's blocks are saved together in one write; if the node stops part way, it keeps
   every block saved before that and fetches the rest again.
   On a node set up with `--local`, peers on the same machine or local network count as
   separate, so it can find more than one of them.

It prints a line every minute:

```
2026-12-17T23:50:00Z height 1834 (final 1832) peers 9 full node
```

and stops cleanly on Ctrl+C or `SIGTERM`. Exit codes: `0` stopped normally, `1` could not
start (the message says why), `4` stopped because disk space ran low, `5` stopped because the
chain contradicted a checkpoint ([below](#checkpoints-and-the-weak-subjectivity-period)).

`run` also takes `--checkpoint HEIGHT:BLOCKID` (repeatable). It is saved in `config.json`, so
later starts keep it.

## 4. Check on it

```sh
python -m proto.cairn_node status ~/cairn-node
```

shows whether it is running, its height and finalized height, the time of its newest block and
the chain's median time past (`block_time_utc`, `median_time_past_utc`; [below](#block-times)),
the best height seen among peers, whether it is catching up, its peers, and whether it is a
validator. For a validator it
also shows the account (`validator_account`), the key the chain has registered for it
(`registered_key`), the key that signs at the next height (`key_in_force`), and whether the
registered key is this node's (`key_matches`). It also shows `latest_block` (the newest
finalized block it holds, as `HEIGHT:BLOCKID`), the checkpoints in force, the newest one the
node has passed, the weak-subjectivity check (below), and signs that its clock is off (`clock`,
[below](#block-times)). `halted` names a reason if this node
stopped itself (for example its disk is full); `chain_halted` shows the height and the reason if
the chain itself has halted because no validator is eligible any more (see "If the chain halts"
in [Upgrades and emergencies](UPGRADES.md#if-the-chain-halts-because-no-validator-is-eligible)).
The node updates `status.json` in its folder every 5 seconds.

For upgrades and emergencies ([Upgrades and emergencies](UPGRADES.md)) it also shows:

- `REFUSED` (`refused_block` in `status.json`): the last block the network finalized that this
  node refused, with the reason. The node then stays at its height: it probably runs other rules
  than the network. Check for a release. The counters `apply_fail`, `sync_apply_fail`,
  `prop_invalid` and `hs_wrong_version` (peers refused for a different greeting version) are
  shown when not zero.
- `peer_versions`: the software versions its peers announced, with how many connections each.
  Peers state their own version; the count is per connection, not per stake.
- `signed_height`: the highest height at which this validator has signed, and `lock`: the block
  it is locked on at the current height, if any. An emergency rule change must take effect
  above every validator's `signed_height`.

## Block times

Every block carries a time: whole seconds since 1970 (Unix time, UTC), set by its proposer
from its clock. Two rules apply, the same kind as Bitcoin's:

- **Chain rule:** a block's time must be later than the **median time past**, the median of the
  times of the 11 blocks before it (fewer near the start, counting the network file's
  `genesis_time`). Every node checks this the same way. Times need not increase from one block
  to the next, but the median only moves forward.
- **Node rule:** a node does not accept a block whose time is more than 10 minutes (600 seconds,
  `MAX_FUTURE`) ahead of its own clock. Such a block is not invalid, only early: a validator votes
  against it as a proposal, and a node that receives it already finalized waits and tries again
  (at least every 30 seconds) until its clock is within 10 minutes of it. It does not blame the
  peer that sent it. `status.json` counts these waits in `future_deferred`, and the log says
  `WAITING`. A time that no clock can reach (not whole seconds, or after the year 9999) makes the
  block invalid, not early.

Why 10 minutes, not Bitcoin's 2 hours: Bitcoin's limit is twelve of its 10-minute blocks. Cairn's
blocks come every 5 seconds and its validators run NTP, so 10 minutes is still generous for honest
clocks, and every bound below shrinks with it.

Stake locks are judged by the median time past ([Network files](NETWORK_FILE.md#stake-locks)).
Fast blocks do not move it faster than the clock: with times that only creep forward, the
median gains about one second per six blocks, and a proposer cannot go more than 10 minutes
past the clocks of the validators whose votes it needs. Validators holding more than two thirds
of the stake could finalize blocks with later times anyway; honest nodes then stop at the first
such block and wait for their clocks to reach it, so those blocks do not take effect early for
anyone who runs an honest node.

What this means in numbers:

- **A lock, unbonding or jail period can end up to about 10 minutes early** by honest clocks. With
  honest validators' votes this needs most of the eleven blocks before it to be stamped near the
  limit, which proposers below a third of the stake reach only when honest proposers' rounds fail
  often (the review measured about 9 minutes with a fifth of the stake and one honest round in ten
  failing). Validators holding between a third and two thirds can reach it by withholding votes
  on honest proposals.
- **Bursts are bounded.** The median rises at least one second per six blocks, so a run of blocks
  as fast as the rules allow stops at the limit after at most 6 × 600 = 3,600 blocks, and after
  that goes no faster than six blocks per second of real time.
- **Counts of blocks are not times.** The epoch, `delay`, the liveness window, the exit limit's
  window and a transaction's `exp` count blocks, so a burst shortens them in real time (see the
  list below). The security periods count time as well.

**Keep your clock right.** Run NTP (on Linux, `systemd-timesyncd` or `chrony`; check with
`timedatectl`). A clock that runs behind by more than 10 minutes makes your node wait at the
first block it sees as early, and a validator whose clock is behind votes against honest
proposals. A clock that runs ahead makes a validator propose blocks that others refuse until
their clocks catch up.

`status` shows the signs under `clock`: `prop_future` (proposals refused as too far ahead),
`future_deferred` (finalized blocks waited for), `proposal_offset_s` (the median, over recent
proposals by other validators, of the proposal's time minus this node's clock: about the
other validators' clock offset from yours, like Bitcoin Core's peer time offset) and
`clock_minus_block_time_s`. When the median offset is more than a minute (from at least five
proposals), or blocks keep arriving ahead of a slow clock, `status` shows a warning and the log
says `CLOCK:` (at most every 10 minutes).

**Security periods count blocks and time.** Nothing makes blocks come every 5 seconds. If the
periods that protect the chain counted only blocks, faster blocks would shorten them: at one
block a second, 21 days of unbonding would last 4.2 days. So each of them also has a length in
seconds of median time past, like Bitcoin's relative lock times (BIP68, judged by the median
since BIP113), and the longer of the two applies:

- Unbonded stake comes back after `unbond_delay` blocks and `unbond_time` seconds. The seconds
  count from the first time mark after the set change that stops the stake voting (see below).
- Proof of double-signing is accepted for `evidence_max_age` blocks or `evidence_max_age_time`
  seconds after the infraction, whichever lasts longer.
- A jailed validator can unjail after `jail_blocks` blocks and `jail_time` seconds.

The chain reads these times from **time marks**: at every height `k × epoch + delay` it records
the median time past in its state. The time of an infraction is taken as the next mark after
it, which is never earlier than the real time, so evidence is never refused too early. The
marks kept cover the evidence window even at the fastest pace the rules allow (the median rises
at least one second every six blocks), so the state stays bounded.

Other things still count blocks: the epoch (how often the set can change, not a protection
period), `delay`, the liveness window, the exit limit's window, and a transaction's `exp`. Like
Bitcoin's coinbase maturity (100 blocks), they follow the chain's own steps.

## Checkpoints and the weak-subjectivity period

**The problem.** In proof of stake, keys that once held stake and have since withdrawn it
(unbonded) can sign a different version of the chain's past at no cost to them, and their
signatures on it are valid. A node that knows only the starting state cannot tell that version
from the real one by its signatures. This is a *long-range attack*. Rewriting Bitcoin's past
costs electricity; rewriting a proof-of-stake chain's past costs only old keys.

**Checkpoints.** A checkpoint is a block height and block ID that your node treats as final,
like the checkpoints Bitcoin releases carry. The node:

- refuses any block at that height with another ID, and bans the peer that sent it;
- stops (exit code 5) if the checkpoint's real block does not follow from the blocks it already
  has: it was given a false history below the checkpoint. It then refuses to start on that
  chain. Delete `chain.db` and `chain.db.certs` and start again. A validator keeps
  `chain.db.votes`: it stops the validator signing twice, and only makes it wait until it has
  synced past the heights it signed. The node's own message says the same;
- refuses to start if its stored chain has a different block at a checkpoint height.

Checkpoints come from three places, used together: the network file's `checkpoints`
([Network files](NETWORK_FILE.md)), `config.json`'s `checkpoints`, and `--checkpoint` on `init`
or `run`. If two of them name different blocks for one height, the node refuses to start:
one is wrong, and you must remove it.

**Getting a checkpoint.** Ask a node you trust: its `status` shows `latest_block` as
`HEIGHT:BLOCKID`, ready for `--checkpoint`. Good sources are your own other node, a friend's
node, or the network's website, ideally two that agree. A checkpoint is only as good as its
source: a false one would make your node follow a false chain.

**The weak-subjectivity period.** Keys that signed blocks recently are still bonded for the
network's `unbond_delay` (in blocks), so signing a second history would be double-signing,
which the chain punishes. After that, nothing holds them. So a node needs a point it trusts
(its own stored chain, or a checkpoint) no more than `unbond_delay` blocks behind the
network's tip. A new network is inside the period: everyone starts from the starting state.

When it starts, the node makes two checks of the newest point it trusts (its own height, or
its newest checkpoint):

- **By its own clock.** If that block's median time past is older than the **trusting
  period**, the node is out of date, whatever its peers say. The trusting period is the
  network's `unbond_time` (21 days in the main-network proposal) less a margin of
  3 × `MAX_FUTURE` (30 minutes) and 11 block intervals: block times may run up to 10 minutes
  ahead of honest clocks, and so may this node's clock error. The margin makes the check err on
  the safe side: it calls the node out of date before any stake that signed at that point can
  have been withdrawn, never after. (Before RC8 it allowed two hours more than the unbonding
  period, on the unsafe side.) Cosmos light clients likewise trust for less than the unbonding
  period. For a checkpoint above the node's height, the time is known only when the node has the
  checkpoint's block (its ID is the checkpoint's, so its times are the ones the checkpoint
  vouches for). In `"refuse"` mode the node syncs up to the checkpoint, checks its time, and only
  then goes further. A network whose unbonding period is under about half an hour (test
  networks) has no trusting period left, and only the next check applies.
- **By its peers.** It compares that point with the highest tip its peers report in the first
  30 seconds. If the gap is larger than `unbond_delay` blocks less one epoch and `delay` (stake
  that stops voting at a set change can have been unbonding since up to that many blocks
  before), it is out of date.

If either check finds it out of date, then, by `config.json`'s `"weak_subjectivity"`:

- `"refuse"`: it stops syncing where it is and waits. Restart it with a recent `--checkpoint`.
  (During the first 30 seconds it may sync up to `unbond_delay` blocks past its trusted point,
  so restarts inside the period are not delayed; the checkpoint confirms or refutes those
  blocks when the node reaches it.)
- `"warn"`: it syncs anyway, logs a warning every minute, and `status` shows it.
- `"auto"` (the default): refuse when the period lasts at least a day at the network's
  `block_interval`, otherwise warn.

**A new network's `genesis_time` must be its launch time.** A fresh node's trusted point is the
starting state, whose time is the network file's `genesis_time`. If that date lies more than
the trusting period before the clock, every new node is out of date on its first day and needs a
`--checkpoint` to sync, although the network is young: a node cannot tell an old genesis time
from an old chain. So `network-id` and `init` warn when `genesis_time` is more than a day in the
past, and `run` warns a fresh node whose genesis time is older than the trusting period. Set
`genesis_time` when you publish the network file, to the launch time.

Why `auto` warns on short periods: the default `unbond_delay` is 300 blocks, about 5 minutes at
one block per second. A checkpoint would be out of date minutes after it was taken, so refusing
would stop every new node and every node restarted after a short outage. A network with such a
short period gives new nodes little protection against this attack. A main network should use
a long `unbond_delay` (days or weeks); it is set at genesis and is part of the chain ID.
[Main network parameters](MAINNET_PARAMETERS.md) proposes 21 days, with which `auto` refuses,
and says what a new node's operator must do.

**What remains.**

- A checkpoint moves the trust to its source; it does not remove it.
- Below the checkpoint, the node checks every block's certificate but can recognise a false
  history only when it reaches the checkpoint height. Until then its balances may be false.
- The tip is what peers report. A node connected only to attackers can be shown a low tip.
  The clock check catches a node whose trusted point is old by its own clock, but it trusts
  that clock: a node whose clock was set back (for example by a false time server) can be
  fooled too.
- The clock check judges age by wall time, not by how many blocks the network produced. A
  network that stopped for longer than the unbonding period makes the check fire although no
  stake could have been withdrawn meanwhile; the remedy is the same, a recent checkpoint.
- The chain accepts proof of double-signing only for `evidence_max_age` blocks (100 by
  default) or `evidence_max_age_time` seconds, whichever lasts longer. A false history older
  than that goes unpunished even while its signers are still bonded. A main network should
  raise both together with `unbond_delay` and `unbond_time` (the proposal sets the evidence
  window to 21 days less one epoch, and 21 days less one hour).
- The window above is counted in blocks. Unbonded stake now also waits `unbond_time`, so it
  stays slashable at least that long; when blocks come faster than planned, the protection
  lasts longer than the window in blocks suggests, never shorter.

**Not a chain rule.** Checkpoints and this check change only what your node accepts. They do
not change the chain ID, blocks or messages, and nodes from before them ignore the network
file's `checkpoints`. Each node can upgrade on its own; no network-wide upgrade is needed.

## Keeping it running

The node runs in the foreground. On Linux, a systemd service keeps it running and restarts it
after a crash. Example `/etc/systemd/system/cairn-node.service` (adjust user and paths):

```ini
[Unit]
Description=Cairn node
After=network-online.target
Wants=network-online.target

[Service]
User=cairn
WorkingDirectory=/home/cairn/cairn
ExecStart=/home/cairn/cairn/.venv/bin/python -m proto.cairn_node run /home/cairn/cairn-node
Restart=on-failure
RestartSec=10
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cairn-node
journalctl -u cairn-node -f          # its log
```

On macOS, run it in a terminal you leave open, or under `tmux`.

## Disk space

`config.json` holds two thresholds, in GB of free space on the node folder's disk:

- `disk_warn_gb` (10): the node warns.
- `disk_critical_gb` (2): the node stops signing, shuts down cleanly and leaves a marker.

After such a stop it starts again only once free space is back above twice the stop level
and the stored chain re-verifies. Free some space, then start it again.

### How much the chain takes

Almost all of it is the block history in `chain.db.certs`: every block with its finality
certificate, the signed votes of more than 2/3 of the validators' stake. An ML-DSA-44 signature
is 2,420 bytes and signatures cannot be combined, so each vote costs about 2.5 KB. Measured with
`python -m proto.bench_certstore` (blocks without transactions, every validator voting, a commit
record in every tenth block; transactions add to this):

| Validators | Per block | Per day at 5 s blocks | 21 days | A year |
|---|---|---|---|---|
| 4 | 9.5 KB | 0.16 GB | 3.4 GB | 60 GB |
| 21 | 43 KB | 0.74 GB | 16 GB | 270 GB |
| 100 | 190 KB | 3.3 GB | 69 GB | 1.2 TB |

The node keeps every vote it received for the newest 64 blocks, then only the fewest votes that
still hold more than 2/3 of the stake. A certificate cut that way proves the same thing.

### Pruned and archive nodes

- **Pruned** (the default). The node keeps the newest blocks and drops older ones, in small
  steps. On a network with validator admission it keeps the weak-subjectivity window
  (`unbond_delay`: 362,880 blocks, 21 days, in the [proposed main network values](MAINNET_PARAMETERS.md)).
  It also keeps the blocks at its [checkpoints](#checkpoints-and-the-weak-subjectivity-period).
  Its disk use then stops growing: about 69 GB at 100 validators. It serves catch-up to nodes
  that were offline for less than the window. It tells its peers the lowest block it has, and
  refuses a request below that at once, so the peer asks another node.
- **Archive**: `"archive": true` in `config.json`. The node keeps every block. Its disk use grows
  by the per-day figure above for as long as it runs. A new node syncs from the network's first
  block, so **some nodes must be archive nodes**. The network's seeds should be.
- `"prune_keep_blocks": N` keeps another number of blocks (at least 1,000).

A network without validator admission has no such window, and its nodes keep every block unless
`prune_keep_blocks` is set. `status` shows the setting as `history`.

Blocks a pruned node has dropped do not come back. To turn a pruned node into an archive node,
set up a new node folder with `"archive": true` and let it sync from an archive node.

Bitcoin Core keeps every block unless it is started with `-prune`; a pruned Bitcoin node keeps
recent blocks only and does not serve old ones. Cairn is pruned by default because its blocks
are much larger: at 100 validators an archive node adds about 1.2 TB a year, mostly signatures.

A node checks every block's certificate when it syncs, as a Bitcoin node checks every block's
proof of work. Checking only the certificates at validator-set changes, and trusting the blocks
in between through their hash links, would need far less history. It is not done, for two
reasons. The set at a height is computed from the state before it, so the node would have to
run blocks it has not yet checked and undo them if the final certificate failed. And a false
history would then need signatures only at its last height: validators that have since left the
set signed nothing there in the real chain, so their signatures would contradict nothing and
could not be punished. With a certificate for every block, a false history needs more than 2/3
of the set to sign a second block at a height where they already signed the real one, which is
evidence against each of them.

## Updating

Stop the node, update the code (`git pull`, or check out the new release), reinstall
requirements if they changed, and start it again. The chain and keys stay in the node folder.

Read the release notes first: a change to the chain rules or the network protocol must be
installed by every validator together, by a set time. See [Upgrades and emergencies](UPGRADES.md).

Never delete `chain.db.votes` when you update, or when you go back to an earlier release: it is
what stops a validator signing twice. Keep `chain.db.pol` too: it holds the proof for the block
the validator is locked on, if any, so that after a restart that block can be proposed again
and the height finished (without it, a restart while validators holding more than a third of
the stake are locked can stop the chain at that height). It holds only the current height (one
block and its votes).

A node that refuses blocks the rest of the network has finalized (it runs other rules) stays at
its height and keeps asking for them. It logs `REFUSED finalized block H (...)` with the reason,
once per height and then every 10 minutes, and `status` shows it (`REFUSED`), with `height`
staying behind `best_peer_height`.

## Backups and moving

- Back up `node.key` (or `node.keystore.json` on a node set up with a wallet keystore). A lost
  consensus key is replaced with a new one and `setkey`. The chain itself can always be
  downloaded again from the network.
- **Never run two copies of the same node folder** at the same time. For a validator this
  signs two different votes for one block, which the chain punishes by burning stake and
  banning the key permanently (see [Becoming a validator](VALIDATOR.md#penalties)). To move a
  node, stop it first, then copy the whole folder.

## Using it with the wallet

Give the wallet the node folder:

```sh
python -m proto.wallet balance my-wallet.json ~/cairn-node
python -m proto.wallet send my-wallet.json ~/cairn-node <to> <amount> <fee>
```

The wallet reads this node's copy of the chain and sends through this node, requiring its
network, chain ID and identity. See [Wallet](WALLET.md).

## Waiting transactions

A node keeps transactions that are not in a block yet only if they can be included soon. It
refuses, and does not pass on, a transaction:

- whose number (nonce) the account has already used;
- whose nonce is more than 64 ahead of the account's last used one;
- that the account cannot pay, together with its other waiting transactions (amount plus fee);
- that costs nothing (amount and fee both 0) from an account that holds nothing;
- that pays less than the node's minimum fee (below);
- that has expired (its signed "valid until" block has passed);
- that transfers 0 CRN to someone else's address: such transfers only serve address poisoning
  (a transfer to the sender's own address is still accepted);
- that is signed with a signature scheme other than ML-DSA-44, or sends to an address of another
  scheme (a chain rule, below).

### Minimum fee

A node passes on and includes only transactions that pay at least `min_fee_per_byte` pebbles per
byte, set in `config.json`. The default is **25**. The bytes counted are the public key, the
signature and 128 for the other fields: 3,860 bytes for a standard (ML-DSA-44) transaction, so
the default minimum is **96,500 pebbles (0.000965 CRN)**. A node set up before this setting
existed uses the default.

This is each node's own policy, not a chain rule: a block that holds a cheaper transaction is
still valid, and an operator may set any amount, including 0. A node tells wallets its minimum
when they connect, and `status` shows it. It exists so that filling blocks costs something:
spam that fills every block of a network with 5-second blocks costs about 3,300 CRN a day at the
default. The amount is a testnet value, to be reviewed before any mainnet.

It keeps at most 10,000 waiting transactions. When full, a new one gets in only by paying a higher
fee than the cheapest one waiting at the end of another account's queue. A waiting transaction is
dropped after 30 minutes; the wallet sends it again. A transaction with the same nonce as a waiting
one replaces it if its fee is at least as high, at most three times.

A validator fills its blocks by fee, highest first, then in order of arrival. One account gets at
most an eighth of a block (25 transactions), so a few accounts cannot fill every block.

## Upgrading: restart safety and rule activation

RC8 changes how a validator restarts, and adds the switch a later release needs to change a
chain rule on a running network. None of this changes a chain rule, a block, a vote, a message or
the chain ID. Nodes with and without it work together, so each node can update on its own
(RC8 as a whole still relaunches networks, for its other changes).

- **Lock journal.** Before a validator precommits a block (and so locks on it), it writes the
  block and the signed prevotes of more than two thirds for it to a new file, `chain.db.pol`, and
  forces it to disk. After a restart it reads them back, checks the signatures, and can propose
  the block again with that proof, which is what releases the validators locked on it. Before,
  a restart kept the lock (from `chain.db.votes`) but lost the proof: if validators holding more
  than a third of the stake were locked on an unfinished block and restarted, as in an emergency
  stop, that height could never be finalized. The file holds one height. Keep it with
  `chain.db.votes`.
- **Proposals in the vote log.** A validator records each proposal in `chain.db.votes` before it
  signs it, and after a restart it continues in the round after the last one it signed in. A
  restarted proposer therefore never signs two different proposals for one round. Older
  releases ignore these records.
- **Valid value.** A validator that sees more than two thirds prevote a block after its own
  prevote timed out now remembers that block for its next proposal, as Tendermint specifies.
- **Rule activation.** `proto/rules.py` holds the table of rules that switch at a height or at
  a time judged by the median time past, and the format number of the node database
  (`db_format`, written on first start; a database of a newer format is refused). The table is
  empty: every rule applies at every height, as before. See
  [Upgrades and emergencies](UPGRADES.md#how-a-chain-rule-upgrade-is-done).
- **Status and log.** Refused finalized blocks are logged and shown in `status`, with peers'
  versions, `signed_height` and `lock` ([Check on it](#4-check-on-it)). The node's checkpoint
  messages no longer say to delete `chain.db.votes`.

## Upgrading: re-proposals and block proposers

When a validator proposes a block again in a later round, it attaches proof that more than
two-thirds of validators already backed it, and its signature now covers that proof. A new
block must also name the validator that signed its proposal as its proposer (who receives the
block reward and fees). Nodes refuse proposals that break either rule. Older nodes cannot check
the new signatures, so every validator of a network must upgrade together.

## Upgrading: validator exits and full sets

Unbonds may now lower the validator set's stake by less than a third per epoch; beyond that
the chain refuses them until the next epoch. When the set is full, a newcomer that outbids
its smallest member now takes that member's place only if the entry cap still holds (before,
outbid members were dropped even when the newcomers were then refused, which could shrink the
set). Both are chain rules: nodes from before them would compute a different validator set or
accept a different block, so every validator of a network must upgrade together. The code's
default minimum bond is now 1,000 CRN; networks that set `min_bond` in their network file are
unaffected by that.

## Upgrading: full candidate lists

When the candidate list is full, a bond no longer pushes a member of the validator set out
of it. It takes the place of a candidate that is tombstoned for double-signing, or else of the
smallest candidate outside the set, if the bond outbids it. Before, newcomers could push every
member out of the list, and the next epoch then made them the whole set at once, past the
entry cap. `max_candidates` must now be larger than `max_validators` (the defaults, 400 and
100, are). This is a chain rule: older nodes would accept different bonds and compute a
different set, so every validator of a network must upgrade together.

## Upgrading: transaction expiry

Transactions may carry a "valid until" block height, and a block that includes one after that
height is invalid. This is a chain rule. A node from before it cannot read such a transaction,
and stops following the chain at the first block that has one. Every validator of a network
must upgrade **before** wallets that set expiry are used on it. Transactions without expiry are
encoded exactly as before.

## Upgrading: separate consensus keys

A new transaction kind, `setkey`, registers a validator's consensus key. Validators with a
registered key sign votes and proposals with it, and those signatures also cover the account's
address. A key takes effect at the next validator-set change; votes, certificates and evidence
of each height are checked against the key in force at that height. A network file may name
starting consensus keys (`consensus_keys`), which changes its chain ID. These are chain rules:
a node from before them refuses `setkey` transactions and the votes of validators that use a
consensus key, so every validator of a network must upgrade together. Validators without a
registered key sign exactly as before.

## Upgrading: one signature scheme

The chain now accepts exactly one signature scheme, ML-DSA-44, as Bitcoin accepted only ECDSA
until a coordinated upgrade added Schnorr signatures (BIP 340/341). Before, a transaction could
also be signed with ML-DSA-65 or SLH-DSA, although SLH-DSA has no NIST test-vector check yet.
Now a block is invalid if a transaction in it:

- is signed with another scheme (this covers bonds and every other kind), or
- sends coins to an address of another scheme (nobody could spend them).

Nodes also refuse such transactions on arrival, before any signature work, and do not pass them
on. Votes, proposals, evidence and node identities were already ML-DSA-44 only. Network files
with an allocation or seed of another scheme are refused, and so is a validator key of another
scheme. The other two schemes stay in the code for research and tests; nothing signed with them
is accepted.

This is a chain rule: every validator of a network must upgrade together. An account whose
address uses another scheme can no longer send or bond; its coins stay where they are. Neither
wallet ever created such addresses, but check a test network before upgrading it. On a copy of
a node folder (or the node folder of a stopped node), run:

```sh
python -m proto.scheme_check ~/cairn-node
```

It lists every account with a balance or stake under another scheme, and exits with status 1 if
there is one. Move such coins out with the old software before the upgrade. A chain whose
history already holds a transaction of another scheme cannot be replayed by the new software;
start such a test network again from a new network file.

Adding a scheme later is a coordinated upgrade of its own: conformance evidence for the scheme
first, then a release that accepts it from an agreed block height (`CONSENSUS_SUITES` in
`proto/crypto_core.py`).

## Upgrading: chain id v2

The chain ID now commits to the network name and a required genesis message, as well as the
starting state (version `cairn-chain-v2`; see [Network files](NETWORK_FILE.md#the-chain-id)).
Before, it hashed only the starting state and an optional `tag` that was empty by default, so
relaunching with the same balances reused the old ID and old transactions could be replayed.

Every existing network gets a new chain ID and must relaunch from a new network file:

- Replace `tag` with `genesis_message`, choose a new `network` name and a new message, compute
  the new ID with `network-id`, and publish the new file and ID.
- Start every node from a fresh directory (`init`, then `run`). A node directory made by older
  software holds a chain with the old ID; the new software refuses to start it with the new file.
- Old transactions and votes do not carry over: they were signed for the old ID. Balances and
  stakes carry over only if the new file lists them.

A network file without `genesis_message`, or with `tag`, is refused, with a message that names
this section.

## Upgrading: post-quantum transport

Connections now carry a second layer of encryption inside TLS 1.3. In the greeting, the
dialing side sends a fresh ML-KEM-768 public key (FIPS 203) and the other side answers with a
ciphertext. Both are covered by the two sides' ML-DSA signatures, together with the network,
both nonces, both identity keys and the server's TLS certificate. Keys for each direction are
derived from the ML-KEM secret and the whole greeting (HKDF-SHA256). Every later message is
sealed with ChaCha20-Poly1305 (the cipher of Bitcoin's BIP324 transport) and a message
counter. A message that fails its check, arrives twice or out of order closes the
connection. A connection that has sent 2^32 messages or 2^40 bytes one way is closed, and the
node dials again with new keys.

Why: TLS 1.3 here uses a classical key exchange. Someone who records traffic today could read
it once a large quantum computer exists. With this layer they must also break ML-KEM-768.
Bitcoin's BIP324 transport is classical; this goes beyond it.

The greeting version became 2 with this change (it is now 3: see "Upgrading: transport
version 3"). It is not optional: a node refuses a version-1 peer (its
`hs_wrong_version` counter goes up), and a version-1 node refuses this one. Because the
version and the key exchange are signed, nobody between two peers can remove the layer.
Every node of a network must upgrade together. **Wallets and faucets too**: a wallet from
before this change cannot send to an upgraded node, and an upgraded wallet says that an old
node "runs older software without the post-quantum connection layer". Chain data, the
network file, transactions and blocks are unchanged.

Limits:

- Pinned mode (fixed certificate lists, used only by test and soak tools; `cairn_node` never
  uses it) does not have this layer.
- ML-KEM-768 comes from OpenSSL through the `cryptography` package (`pqcrypto` if that build
  lacks it). The greeting and message layer around it are Cairn's own code. They have tests,
  but no external review yet.
- Keys are not changed during a connection. Keys in memory are not wiped (Python cannot
  guarantee it).
- The cost is about 1 ms more per connection (ML-DSA signing still takes most of the
  greeting) and about 1 ms per megabyte sent and received.

## Upgrading: transport version 3

The connection greeting is now version 3. It adds three protections to the post-quantum
greeting above:

- **The chain ID is checked.** Each side names its chain ID (the hash of the genesis state)
  next to the network name, and both sign it. A node refuses a peer on another chain, even one
  with the same network name, for example after a relaunch (its `hs_wrong_chain` counter goes
  up). The wallet and the faucet refuse to send to a node on another chain than the one the
  transaction is signed for, and say so. A wallet that does not know the chain ID sends
  nothing.
- **Every greeting field is signed.** Each side signs a hash of the other side's whole
  greeting and of its own. Before, the announced software version (`sw`) and minimum fee
  (`mf`) were not signed. Greetings are checked field by field: an unknown field, a wrong type
  or a value out of range is refused.
- **Both sides confirm the keys.** After the key exchange, each side's first sealed message is
  a "finished" message. It carries a value computed from the shared secret and the whole
  greeting, with keys used for nothing else (HMAC-SHA256, compared in constant time). A node
  does not count a peer as connected, and reads nothing else from it, until that value checks
  out. A wrong one closes the connection (`hs_bad_finished` goes up); a missing one closes it
  after 10 seconds.

This is like the Finished messages of TLS 1.3. Bitcoin's BIP324 transport has a similar step:
each side's first encrypted packet must decrypt correctly before any message is processed.

**Every node, wallet and faucet of a network must upgrade together.** A node refuses a
version-2 peer (`hs_wrong_version` goes up) and a version-2 node refuses this one. There is
no fallback. An upgraded wallet tells you that an old node "runs older software (greeting
version 2, this wallet needs 3)". Chain data, the chain ID, the network file, transactions and
blocks are unchanged.

What was looked at and not done: the inner keys are not mixed with a secret from the TLS
connection itself. Python 3.12's `ssl` module cannot export TLS 1.3 keying material (RFC 5705,
RFC 9266 "tls-exporter"). Its only channel binding, "tls-unique", is not defined for TLS 1.3.
The tie between TLS and the inner layer remains the server certificate fingerprint that both
sides sign. Reading traffic still requires breaking both TLS and ML-KEM-768, because each
message is encrypted by both, one inside the other.

## Upgrading: signing library

Cairn now signs and verifies with **liboqs 0.17.0** instead of `pqcrypto` 1.0.0. Build liboqs
once as shown in [Install](INSTALL.md); a node does not start without it.

This is not a chain rule. Both libraries implement the same standard (ML-DSA-44, FIPS 204):
keys, addresses and signatures are unchanged, and old wallet and key files open as before. The
tests checked this both ways: 5,000 messages signed by each library verified by the other,
secret keys made by either library signing with the other, an old wallet file unlocked and used
by the new code, and 20,000 damaged signatures that both libraries rejected alike. So nodes can
upgrade one at a time, in any order.

Why: liboqs's ML-DSA code (mldsa-native) is written to take the same time whatever the secret key
is. liboqs checks its portable and x86-64 ML-DSA code for secret-dependent branches with
valgrind (its ARM64 code is written the same way but not checked). `pqcrypto`'s Rust code had
no such evidence and no audit. This lowers the risk that a validator's key leaks through timing;
it is not a proof that no leak exists. liboqs calls itself a research project and its ML-DSA code
has had no full independent audit.

Signing is also faster: on the test machine an ML-DSA-44 signature took about 0.07 ms instead
of 6.5 ms, and a check about 0.03 ms instead of 0.12 ms.

## Upgrading: validator-set history storage

The state used to keep the history of validator sets, and of consensus keys, in one value
each, rewritten in full at every set change. With windows of days, that value grew past the
state's 1 MiB limit after about 80 set changes (100 validators), and the chain would have
stopped. Now each scheduled set and key map is stored once, in its own entry. The entries form
a ring: a slot is reused only after its set is older than the evidence window. A set change
writes the same amount however long the window is, and a lookup searches a few small entries.
A node's own copy of the history, which it uses to check old certificates, is now one database
row per change instead of one value holding everything.

This is a chain rule. The state root covers the new entries, so older nodes compute a different
root from the first block. The starting state changes too, so **the same network file now
gives a different chain ID**: compute it again with `network-id` and publish the new one. Every
network relaunches for chain ID v2 anyway: start every node from a fresh directory. The new
software refuses to open a chain database whose state uses the old form, with a message that
names this section. Wallets read both forms of a node's history.

## Upgrading: certificate store format and pruning

`chain.db.certs` used to hold each block and certificate as JSON text, with every key and
signature written out in hex: about 7.7 KB per vote, 0.85 MB per block at 100 validators. It now
uses a binary form. Each validator's public key and address are stored once instead of in every
vote, and old certificates keep only a minimal quorum (see [Disk space](#disk-space)). At 100
validators a block takes about 190 KB instead of 850 KB.

This is not a chain rule. Block ids, votes and what nodes send each other do not change: a node
rebuilds the same bytes when it serves history. Nodes of both versions work together.

- The first start converts an existing `chain.db.certs`, before the node joins the network. An
  interrupted conversion continues at the next start. The file does not shrink; the space is
  reused for new blocks.
- Older versions cannot read the converted file. To go back to one, delete `chain.db.certs`
  first (not `chain.db` or `chain.db.votes`).
- Pruning is now the default on networks with validator admission. A node that should keep
  every block needs `"archive": true` in its `config.json` before it starts with this version.

## Upgrading: block timestamps

Blocks now carry a time, and genesis stake locks are dates judged by the chain's median time
past ([Block times](#block-times)). Before, locks were block heights, and validators holding
most of the stake could have released a lock early by producing blocks quickly.

This is a chain rule, and every network relaunches:

- Blocks have a new field, `time`, covered by the block ID, so proposals and votes differ from
  the previous version's. Old and new nodes cannot agree on any block.
- The network file needs `genesis_time` (Unix seconds or `YYYY-MM-DDTHH:MM:SSZ`), and lock
  `cliff` and `end` are now dates. A file without `genesis_time` is refused with a message that
  names [Network files](NETWORK_FILE.md). The genesis time enters the starting state, so the
  chain ID changes: compute it again with `network-id` and publish the new file and ID.
- Start every node from a fresh directory. The new software refuses to open a chain database
  made before block times, with a message that names this section.
- Before starting, make sure every validator's clock is right (NTP).

## Upgrading: security periods in time, entry cap and correlated penalty

Three consensus changes, released together. All validators of a network upgrade together, and
every network relaunches.

**Security periods in time (V-104).** Unbonding, evidence age and jailing now count seconds of
median time past as well as blocks ([Block times](#block-times)). Faster blocks can no longer
shorten them.

- New network-file parameters: `unbond_time`, `evidence_max_age_time` and `jail_time`, in
  seconds. A file that leaves one out (or sets it to 0) gets it from the block count times
  `block_interval`. The values used enter the starting state, so the chain ID commits to them.
- A new rule: `unbond_time` must be greater than `evidence_max_age_time`.
- Unbonded stake comes back when both its blocks and its time have passed. At the planned pace
  that is about one epoch later than before (the time counts from the set change that stops
  the stake voting). The wallet's `stake` shows both.

**Entry cap counts top-ups (V-103).** A validator already in the set that bonds more no longer
gets all of it as voting weight at the next set change. Its increase counts toward the same
limit as newcomers: weight entering the set in one change stays below a third of the new total.
The rest joins over the following epochs. A validator's voting weight can therefore be below its
stake for a while; it is never above it. Rewards and proposer turns follow the voting weight.

**Correlated double-sign penalty (V-107).** A double-sign still burns the base fraction
(`double_sign_bps`, 5 %) of the offender's voting weight at once and tombstones the key. Later,
when no more evidence of infractions near it can be included, the total penalty becomes
`corr_mult` (3) times the share of the stake punished for infractions within `corr_window`
blocks of it, at least the base and at most 100 %. A small validator's single mistake still
costs about 5 %. A third of the stake double-signing together loses all of its weight. Until
then the offender's stake is held: anything it was unbonding returns to its stake, and it cannot
unbond. New network-file parameters: `corr_mult` and `corr_window`. (RC8 changed this rule and
removed `corr_window`: see "Upgrading: correlated penalty by inclusion".)

What to do:

- Write a new network file (the new parameters are optional; see
  [Network files](NETWORK_FILE.md)), compute the chain ID again with `network-id`, and publish
  the file and ID.
- Start every node from a fresh directory. The new software refuses to open a chain database
  made by older software, with a message that names this section.
- Old and new nodes cannot follow the same chain: the rules for releasing stake, accepting
  evidence, choosing the set and burning differ, so their states would split.
- No transaction, vote or block format changed.

## Upgrading: correlated penalty by inclusion

RC8 changes how the correlated double-sign penalty (V-107) counts offences together. A review
found that RC7, which counted offences by the height of the offence within `corr_window`
blocks, let a coalition have its members punished for "decoy" evidence they signed for past
heights of their own choice, each in a window of its own: a third of the weight paid about 5 %
instead of 100 %.

- Offences now count together by the block that **included** their evidence, as Ethereum counts
  slashings by the epoch that processed them. Two count together if their evidence was included
  at most `evidence_max_age + epoch + delay` blocks apart, or at most `evidence_max_age_time`
  seconds apart (from the time mark after the earlier inclusion). This covers every block that
  can include evidence of one height, so double signs at one height always count together.
- The penalty is charged on the offender's **peak** voting weight: the largest it had at any
  height still inside the evidence window. Before, it was the weight at the height of the
  evidence that happened to be included.
- The divisor is the smaller of the set's totals at the offence and at the inclusion, and
  offenders counted together that had already left the set are added back to it (before, an
  earlier inclusion lowered later offenders' divisor).
- A record settles about one evidence window (21 days at the planned values) after its
  inclusion, not after the offence. The stake stays held until then.
- The network-file parameter `corr_window` is removed. A network file that has it is refused.
  Correlation records in the state have a new layout.

The node's evidence pool also changed (node policy, not a chain rule): for each offender it keeps
the evidence that stays acceptable longest, and newer evidence of the same offender replaces an
older item (it used to keep the first one it saw, so an expiring decoy could crowd out the real
evidence). It rebuilds evidence from the votes it still holds, sends pooled evidence to new
connections and to every peer every 10 blocks, and no longer empties the whole pool when one of
its own proposals fails. Evidence messages may carry an extra `at` field, which older nodes
ignore.

What to do:

- Remove `corr_window` from the network file, compute the chain ID again with `network-id`, and
  publish the file and ID.
- Start every node from a fresh directory. The new software refuses to open a chain database
  made by RC7 software, with a message that names this section.
- Old and new nodes cannot follow the same chain: they burn different amounts at different
  heights, so their states would split.
- This part changes no transaction, vote or block format (the late precommits below add a block
  field).
## Upgrading: halt, pro-rata entry cap and late precommits

Three consensus changes (release candidate 8, review findings W-1, W-2 and W-4), released
together. All validators of a network upgrade together, and every network relaunches.

**The chain halts when no validator is eligible (W-1).** At an epoch boundary, or in a block that
removes validators, if no member of the latest set is eligible any more (tombstoned, jailed,
unbonded or below `min_bond`), that block records a halt and no later block is valid. Before, the
old set kept voting with nothing at stake, and the next epoch made any account with `min_bond` the
whole set, past the entry cap. Validators stop signing at the halt; `status` shows
`chain_halted`. Only a coordinated release restarts the chain
([Upgrades and emergencies](UPGRADES.md#if-the-chain-halts-because-no-validator-is-eligible)).

**Increases share the entry cap by weight (W-2).** Sitting validators' increases now share the
room under the entry cap in proportion to their current voting weight, before newcomers. Before,
they were granted largest stake first, so one large holder took the whole room each epoch and a
minority of the stake could hold most of the weight. The entry cap itself (entering weight below
a third of the new total) and "weight never above stake" are unchanged.

**Late precommits and a 5 % minimum (W-4).** A validator left out of a commit record is no longer
counted absent at once. For `late_blocks` blocks any later block may carry its precommit for
that height, in a new block field, `late`, and it then counts as present. Validators add the
precommits they hold when they propose. The code's default `min_signed_bps` is now 500 (5 %);
the main-network proposal uses it too.

What changed for operators:

- Blocks may carry the new field `late` (covered by the block ID; left out when empty, so other
  blocks are encoded as before). A node from before this change cannot read a block that has it.
- New network-file parameter `late_blocks`. A file that leaves it out gets the next 4 commit
  records ([Network files](NETWORK_FILE.md#liveness)). A file that leaves out `min_signed_bps`
  now gets 5 % instead of 10 %. Both enter the starting state, so **the same network file gives a
  different chain ID**: compute it again with `network-id` and publish the new file and ID.
- Start every node from a fresh directory. The new software refuses to open a chain database
  made by older software, with a message that names this section.
- Transactions and votes are unchanged.
## Upgrading: RC8 connections and clock policy

These are node rules, not chain rules: no chain ID, block, vote, transaction or state format
changes, and the greeting is still version 3 on the wire. The address records that nodes
exchange change format, so nodes of RC8 and earlier versions do not share peer addresses
(they still connect). Upgrade all nodes of a network together; until then, a proposer whose
clock is more than 10 minutes ahead gets votes from old nodes and refusals from new ones.

- **Future limit 10 minutes** instead of 2 hours ([Block times](#block-times)). A block time no
  clock can reach is invalid, not early.
- **Trusting period** inside the unbonding period, judged by median time past
  ([Checkpoints](#checkpoints-and-the-weak-subjectivity-period)). A node may now call itself out
  of date up to about half an hour sooner than before.
- **Genesis time warnings** for a `genesis_time` far before launch (above).
- **Clock signs in `status`** (`clock`, above).
- **Peer records name the chain ID.** Address records (version 2) sign the chain ID as well as
  the network name; a record from another chain with the same name (an earlier launch) is
  refused, and so is the old format, without blaming the peer that relayed it. A saved address
  table (the `.peers` file next to the chain database) from another chain or an older version is
  not loaded; the node finds addresses again from its seeds.
- **Seed and node identities are compared in small letters.** A network file's seed `id` and
  the wallet's `--node-id` may be written in capitals; they are lowered. A malformed one is
  refused when the file or the option is read, not later as a failed connection. A seed that
  proves another identity is reported once on the error output (`PEER IDENTITY MISMATCH`).
- **Handshakes.** Each handshake has one deadline (10 seconds) for all its steps, not one per
  message. Unfinished inbound handshakes are limited to 4 per host (an IPv6 /64 counts as one
  host) and 8 per subnet (IPv4 /24, IPv6 /48), except from this machine. When all 32 slots are
  taken, a newcomer takes the slot of the least advanced handshake (one that has sent nothing,
  then one whose signature is not checked yet), from the most crowded subnet, after it has
  had a quarter of a second; a handshake whose peer has proven a validator key is never
  displaced. A banned address is refused before the node does any signing or key exchange for
  it, unless it claims a validator's key (validators are never banned by address).
- **Dialing.** The node does not open a second connection to an address it is still dialing.
  A peer that accepts TLS but refuses or drops the greeting, or closes the connection within
  10 seconds, is dialed again after 2 seconds, then 4, 8, up to 60 seconds (with jitter), the
  way Bitcoin Core backs off from addresses that fail; only a connection that lasted 10 seconds
  resets this. An inbound connection from the same host as an outbound one no longer replaces
  it (they are kept apart).
- **Pinned and plaintext transport** (test tools only; `cairn_node` never uses them) are refused
  on a chain with a chain ID unless the node and all its peers are on this machine, or the tool
  says it is a test harness. The wallet's `--plain` is refused for a node on another machine
  when the chain has a chain ID, and always prints a warning.
- **Transport version changes.** A node accepts a set of greeting versions (`ACCEPTED_VERSIONS`
  in `proto/transport.py`; RC8 accepts only 3). A later transport change can ship in steps:
  a release that accepts both the old and the new version and still sends the old one, then one
  that sends the new one, then one that accepts only the new one. Two nodes use the lower of the
  versions they send, and the version is signed, so nobody between them can lower it. See
  [Upgrades](UPGRADES.md).

## What a node does not do yet

- There is no remote API: other programs read a node only through its folder.
- Peer limits, ban scores and sync budgets are built in and not yet configurable.
