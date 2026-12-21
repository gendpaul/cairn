# Upgrades and emergencies

How Cairn's rules change, and what happens when something goes wrong. This is a procedure, not
a guarantee: it works only if node operators and validators follow it.

## Principles

Cairn follows Bitcoin here.

- **No on-chain governance.** There is no vote, proposal transaction or council in the protocol.
- **No admin key, no pause switch, no freeze.** No key can stop the chain, freeze an account,
  reverse a transaction or change a balance. The code contains no such key, and no founder key has
  powers that other keys lack.
- **Rules change only when the people running nodes choose to run new rules.** Anyone can propose
  a change. Most changes take effect only if validators holding more than two thirds of the stake
  run it; a change that only makes the rules stricter needs more than one third (see
  [below](#what-happens-when-validators-run-different-rules)).

**What this means at launch.** The first validators will be run by one operator, the project's
founder, who will hold most of the stake. Until independent operators hold more than one third,
the founder can halt the chain alone, and with more than two thirds can finalize blocks alone.
In practice the founder is then the upgrade and emergency process. The founder's genesis stake
lock restricts only unbonding; it does not limit voting. This section exists so that everyone can
check what the founder does against what was promised.

**What the protocol does not promise.** Nothing in the protocol stops a release that changes the
issuance schedule, the 100,000,000 CRN cap or the genesis stake locks: validators holding more
than two thirds of the stake (at launch, the founder alone) can run it and finalize blocks under
it. What protects a holder is their own node, including the desktop wallet's: it refuses blocks
made under rules it does not run and stops following the chain. The undertaking not to change the
schedule, the cap or the locks is the project's promise, not a rule of the protocol.

## Three kinds of change

| Kind | Examples | Who must upgrade |
|---|---|---|
| **Node policy** | minimum fee, waiting-transaction limits, peer limits, checkpoints, logging | Each node on its own, whenever it likes. Nodes with different policies work together. Like Bitcoin's relay policy. |
| **Network protocol** | the peer greeting and transport version | All nodes and wallets, in steps (below). A node that accepts only an old version cannot connect to one that sends only a new one. Blocks and balances are unaffected. |
| **Chain rules** | what makes a block or transaction valid, rewards, penalties, validator selection | All validators, together, at an agreed activation point. |

The `Upgrading: ...` sections of [the node guide](NODE.md) say which kind each past change was.

### How a transport version changes

Each release has a greeting version it sends and a set of versions it accepts
(`AUTH_VERSION` and `ACCEPTED_VERSIONS` in `proto/transport.py`; RC8 sends and accepts only 3).
Two nodes use the lower of the versions they send; the version is signed with the rest of the
greeting, so nobody between them can lower it, and both refuse a greeting whose version they do not
accept. A new version N + 1 is rolled out in three releases, like Bitcoin's BIP 324, which nodes
use only with peers that also offer it:

1. accept N and N + 1, send N (works with every node of the previous release);
2. once nodes have upgraded: accept N and N + 1, send N + 1;
3. once release 2 is everywhere: accept only N + 1.

Wallets and faucets follow the same steps. A release says which step it is.

### What happens when validators run different rules

A block is final only with precommits from more than two thirds of the stake, and an honest
validator signs one vote per height, round and step, whatever rules it runs. So two different
blocks cannot both be finalized at one height unless more than a third of the stake signs twice,
which is punished. **A rule disagreement does not split Cairn into two finalized chains.** This is
enforced by the consensus code. It is the main difference from Bitcoin, where a disputed change
can produce two chains that both keep growing.

Whether the chain stops depends on the kind of change:

- **Every block differs** (a new block format, or a change in how a block executes, such as
  rewards or penalties). With neither group above two thirds of the stake, nothing is finalized:
  the chain stops. A group above two thirds continues alone, and the other group's nodes stop. A
  change in how a block executes does not change which blocks are valid: the first block it
  touches is finalized by everyone, and the groups part at the next block, whose starting state
  only one of them computed.
- **A stricter rule** (the new software refuses some blocks the old one accepts). It is in force
  as soon as validators holding more than one third run it, because they refuse to vote for blocks
  that break it. The chain does not stop, and nodes that have not upgraded keep following, as with
  a Bitcoin soft fork. With less than a third upgraded, the other validators can finalize a block
  the new rule refuses, and every upgraded node stops there.
- **A looser rule** (the new software accepts more). Blocks that need it are finalized only once
  more than two thirds run it; until then the chain continues without them.

Nothing that was finalized is lost. A node that refuses a finalized block does not fork and does
not ban the peer that sent it: it stays at its height and keeps asking. It says so: its log shows
`REFUSED finalized block H` with the reason (once per height, then every 10 minutes), and
`status` shows the block in `refused_block`, with `height` staying behind `best_peer_height`.

## How a chain-rule upgrade is done

**Before a main network launches**, test networks are relaunched with the new rules: each release
candidate starts a new chain with a new chain ID. That is not possible once a main network holds
value; from then on:

1. **Proposal.** A written description, like a Bitcoin BIP: what changes, why, the exact rule,
   the risks, and the tests. Published at least **four weeks** before the release, for review.
2. **Test network first.** The change runs on a public test network before it reaches the main
   network.
3. **Release.** The release contains both the old and the new rule. The new rule applies from an
   **activation time**: the first block whose parent's median time past (MTP, see
   [Block times](NODE.md#block-times)) is at or after that time. MTP is part of the chain state,
   so every node switches at exactly the same block. Because block times may run up to 10 minutes
   ahead of honest clocks, activation can come up to about 10 minutes before the stated time by
   those clocks; never later than the MTP says. This is a "flag day", as Bitcoin used for
   P2SH (BIP 16); Bitcoin's later methods judge their dates by MTP too. The release is published
   at least **two weeks** before activation. The switch is `proto/rules.py`: a changed rule is
   written as "if `rule_active(name, parent state, height)` then the new rule, else the old one",
   and the release adds the rule to the table there, with its activation time (judged by the
   parent's MTP) or, for an emergency fix, a height. The first block where the rule applies
   records that height in the state, so the switch is part of the state root. RC8's table is
   empty: every rule applies to every height. The release must keep the old rule for the blocks
   before the switch (or new nodes could not check the history), and be tested by syncing the
   chain from its first block across the switch, and by restarting a node at the activation
   block. This has been tested with a test rule, not yet with a real rule change.
4. **Readiness.** Validators install the release before the activation time and say so. Each node
   announces its software version when it connects, and `status` shows the versions of its peers
   (`peer_versions`). That count is per connection, not per stake, and each peer states its own
   version, so readiness is still reported by operators, not measured. If it is clear that
   validators holding more than two thirds of the stake will not be ready, a new release moves the
   activation time later.
5. **Activation.** From the activation block on, the new rule applies. If fewer than two thirds
   of the stake upgraded, the chain usually stops there and resumes when enough validators have
   upgraded; a stricter or looser rule behaves as described
   [above](#what-happens-when-validators-run-different-rules).

**Changes to the network protocol** follow the same steps, with one difference. A node that
accepts only the old greeting version cannot reach one that sends only the new one, so installing
such a release early, as step 4 asks, would split the network at once, and with between one third
and two thirds of the stake on each side the chain would stop at once, not at the activation time.
A release that changes the greeting must therefore go in the three steps
[above](#how-a-transport-version-changes): accept both versions first, send the new one next, and
drop the old one last.

**Changes to the state.** Each release candidate so far refuses chain databases made by the one
before, and test networks start again. A main network cannot. A change that needs new entries in
the state must make them in the activation block itself, as part of the chain rules, so that
every node makes them at the same block. A rule in `proto/rules.py` can carry such a change
(`migrate`): it runs in the block where the rule first applies, before that block's
transactions. The new release must also open the old database: the node database has a format
number (`db_format`), a release that changes the layout adds a conversion from the previous
format, and a node refuses a database of a newer format than it knows (so going back to an
older release after such a conversion fails safely instead of misreading the data). RC8 has no
conversion and no state change; the mechanism is tested with test entries only.

**Not built yet:** an on-chain readiness signal (Bitcoin's BIP 9 lets miners signal readiness in
blocks, and activation waits for enough of them). Cairn relies on operators reporting readiness.

### If an upgrade fails

- **Before any block under the new rule is finalized** (for example, the chain stopped at the
  activation block), validators can go back to the previous release. Keep `chain.db.votes`: it
  stops a validator signing twice, and every release reads it (older releases ignore the
  proposal records RC8 adds). Never delete it. Keep `chain.db.pol` too (below).
- **After a block under the new rule is finalized**, going back is not possible: the old
  release refuses that block and stops. The repair is a further release.
- **Locked validators.** A validator that precommitted a block at the height where the chain
  stopped is locked on it, and stays locked after a restart. It also keeps the proof that more
  than two thirds prevoted that block, and the block itself, in `chain.db.pol` (since RC8), so
  after a restart it can propose the block again with that proof and the height can be finished.
  But if the software it restarts with refuses that block, and validators holding more than a
  third of the stake are locked on it, that height can never be finalized: the locked validators
  may vote only for that block, and nobody else will. No software change can safely release them
  (releasing a lock without a newer proof is exactly what lets two blocks be finalized). With
  less than a third locked, the others finish the height. So a new rule, or a return to the old
  release, must take effect only above the highest height at which any validator has signed:
  each validator's `status` shows it (`signed_height`) and its lock (`lock`), and a validator
  that restarts locked on a block its software refuses says so in its log. The height where
  the chain stopped is completed under the rules it started with. If that block is itself the
  exploit, this cannot be avoided; it is a decision to make before a main network launches, not
  during an emergency.

## What is enforced, and by what

| Promise | Enforced by |
|---|---|
| Two different blocks are never both finalized at one height while less than a third of the stake signs twice | The consensus code, on every node |
| A validator restarted during an unfinished height can still finish it | The node: it keeps its lock and the proof for it (`chain.db.votes`, `chain.db.pol`), if the operator keeps both files |
| A node never follows blocks made under rules it does not run | The node's own checks: it refuses and stops |
| No key can stop the chain, freeze an account or change a balance | The code: no such key exists in it |
| Fewer than two thirds of the stake cannot finalize anything; a third or more can halt the chain by stopping | The consensus code (a quorum is more than two thirds) |
| Checkpoints, the weak-subjectivity check, peer limits, the minimum fee | Each node's own settings (node policy) |
| Proposals published four weeks ahead, releases two weeks ahead, readiness reports, the activation time | Operators and the project (procedure only) |
| Private reporting, quiet fixes, disclosure after upgrade | The project (procedure only) |
| No change to the schedule, the cap or the genesis locks; no freezing or rollback added | The project's promise; each holder's node refuses such a change |
| Release authenticity | Nothing yet (see [Release integrity](#release-integrity)) |

## Emergencies

### Reporting

Report security problems privately, as described in [SECURITY.md](../SECURITY.md). Do not post an
exploit publicly.

### Severity

| Level | Examples |
|---|---|
| **Critical** | Two conflicting blocks can be finalized; CRN can be created past the schedule or the cap; funds can be moved or burned without the owner's key; a key can leak; any peer can halt the network or crash every node |
| **High** | An honest validator can be slashed or jailed; a limited halt or crash; encrypted traffic can be read or altered |
| **Medium** | Resource exhaustion with limits; wrong information shown to users; weaknesses that need unusual conditions |
| **Low** | Everything else |

### Response to a critical problem

1. **Confirm it.** Reproduce the problem, privately.
2. **Stop the damage, if it is being exploited.** Validators can stop their nodes. Once validators
   holding a third or more of the stake are offline, no block can be finalized, so an attacker's
   transactions cannot be finalized either. Blocks already final stay final. This "halt" needs no
   special key; it is just validators switching off.
3. **Fix it privately.** Write the fix and run the full test suite. If the fix changes a chain
   rule, it gets an activation height (`proto/rules.py`) above the highest `signed_height` any
   validator reports, normally the height where the chain stopped plus one (see
   [If an upgrade fails](#if-an-upgrade-fails)), written into the release.
4. **Release and restart.** Publish the release, with a short notice that does not yet explain the
   exploit. Validators upgrade and restart; they continue from the last finalized block on their
   own. Nodes that were offline for a long time use a recent checkpoint, published by at least two
   sources that agree (see [Checkpoints](NODE.md#checkpoints-and-the-weak-subjectivity-period)).
   There is no channel yet for publishing checkpoints, and none for reaching validators privately.
   A validator that was locked on an unfinished block when it stopped keeps the lock and its
   proof (`chain.db.pol`) and resumes in a later round than any it signed in, so the stopped
   height can be finished after every validator has restarted. (RC7 lost the proof, and the
   height could stay stuck; RC8 tests this with four validators, half of them locked, all
   restarting.) Keep `chain.db.votes` and `chain.db.pol`.
5. **Disclose.** Once most nodes have upgraded, publish what happened, the fix, and credit for
   the person who reported it. Bitcoin Core handles serious bugs the same way.

### If the chain halts because no validator is eligible

The chain halts on its own in one case: when no member of the validator set is eligible any more
(every one tombstoned for double signing, jailed, unbonded, or below the minimum bond). Typical
causes are a software defect that makes every validator double-sign, a validator run twice by a
failover setup when one operator runs every validator, or the validators that did not double-sign
withdrawing in the same epoch. Before release candidate 8 the old validators then kept voting
with nothing at stake, and at the next epoch anyone who bonded the minimum became the whole
validator set.

**What happens, exactly:**

- The check runs at every epoch boundary and in every block that removes validators (a jailing
  or a tombstone). The block that finds no eligible member, at height X, is an ordinary block:
  the set in force at X finalized it, as any other. Its state records the halt (`[X, reason]`), so
  every node agrees on it.
- **No block after X is valid**, whoever signs it. Validators stop proposing and voting at
  height X + 1. The node log says `CHAIN HALTED at height X: ...` once, and `status` shows
  `chain_halted` with the height and the reason. Nodes keep running and keep serving the blocks
  up to X, so a node that was behind can still catch up to the halt.
- What block X did stays done: the 5 % double-sign burn and the tombstones. The correlated part of
  the double-sign penalty is never settled on this chain, because no later block runs.
- Nothing inside the chain can restart it: no key, vote or transaction. That is deliberate.

**How it is left: a coordinated release, decided in public.** There are two ways:

1. **Relaunch from the halted state.** Every node holds the same final state at X. The release
   publishes a new network file (a new network name and genesis message, so a new chain ID)
   whose balances and stakes are those of the state at X, and whose validators are the operators
   who agreed to run it. The decisions to publish with it: what happens to tombstoned and held
   stake, and who validates. This is how test networks are restarted anyway. **Not built yet:** a
   tool that writes a network file from a node's state at the halt; until it exists, this is
   done by hand from the state, and checked by at least two people.
2. **A chain-rule upgrade at X + 1.** The release adds a rule that applies only on this chain ID,
   after this halting block: from X + 1 the validator set is one named in the release (keys and
   weights agreed in public), and the halt is cleared. The chain then continues with the same ID
   and history. **Not built yet:** the code for such a rule. It would be written for the case at
   hand, as Bitcoin's 2010 fix was.

Before a main network launches, test networks use the first way. A main network should prefer the
second, which keeps its history, once the code for it exists.

**Prevention.** Do not run a network with one validator, or with one operator running every
validator. Never run two copies of one validator key. Keep each validator's signing log (the
double-sign guard) on the machine that signs.

Other chains: a Cosmos SDK chain also stops when its validator set becomes empty. Ethereum keeps
slashed validators counted in its total and stops finalizing instead of handing over. Bitcoin has
no validator set; its nearest case is a bug that needed a release to repair, as in 2010.

### What cannot be done

**Finalized blocks cannot be undone.** Bitcoin's 2010 overflow bug was repaired by abandoning
the chain that contained the bad block. Cairn has no such option: finality means no node will
switch to another chain. If an exploit is finalized (for example, CRN created that should not
exist), the only remedy is a new chain rule that corrects the state from an activation point,
adopted by more than two thirds of the stake. That would be a last resort and would be decided
in public, with the same proposal and review steps as any other change.

There is no mechanism to freeze an attacker's account, blacklist an address, or roll back a
transaction, and none will be added.

### If the cryptography is weakened

- **A bug in a library** (liboqs, OpenSSL, `cryptography`): usually a node-only fix. Operators
  update the library; no chain rule changes unless the set of valid signatures changes.
- **ML-DSA-44 itself is weakened:** the code already knows two further schemes (ML-DSA-65 and
  SLH-DSA-SHA2-128s), but accepting one is a chain-rule upgrade, and every account would have to
  move its funds to an address of the new scheme. Accounts that have already sent a transaction
  have published their public key and would be at risk first. **No migration procedure is built
  yet.** This is the same open problem Bitcoin faces with quantum computers.

## How other chains do this

| Chain | Upgrades | Emergencies |
|---|---|---|
| Bitcoin | Written proposal (BIP); release; activation once enough miners signal readiness (95 %, or 90 % for Taproot in 2021) or at a set date | 2010: a bug created 184 billion BTC; a fix within hours, the chain with the bad block abandoned. 2013: a new release accepted a block older releases refused, and the chain split; miners went back to the old version within hours. 2018 (CVE-2018-17144): an urgent release was announced as fixing a crash; that the bug could also create coins was disclosed two days later. Bitcoin Core now publishes a policy for when each severity of bug is disclosed. |
| Ethereum | Changes scheduled for a set time, agreed on public developer calls; several independent node programs | A bug in one node program should not stop the chain, as long as no single program runs too large a share of the validators |
| Cosmos chains | An on-chain vote sets an upgrade height; the chain stops there, validators swap software and restart | Fixes shared privately with validators before disclosure; validators can stop the chain by agreement, as Osmosis's did in 2022 when a bug in an upgrade let users withdraw more than they had deposited |

Cairn takes Bitcoin's approach (no on-chain voting, no admin powers, releases with a set
activation point) on a chain that, like the Cosmos chains, stops rather than splits.

## Release integrity

Each release candidate is a git tag with a source archive, a SHA-256 hash of every file in
`proto/`, and a record of the build environment, including the exact liboqs version. The tags,
the archives and the hash files are not signed, and the hash files are not in the repository.
So nobody can yet check that a release comes from the project rather than from someone who
controls the repository or the download. This matters most in an emergency, when a release comes
with a short notice that does not explain the fix: a forged "emergency release" is the obvious
attack.

**Not done yet:** signed tags and hash files, with a key published well in advance in several
places; hashes for the Python packages (`pip --require-hashes`); reproducible builds that anyone
can check byte for byte. Until then, read the change before you install it, and compare the tag's
commit with a second source you trust.
