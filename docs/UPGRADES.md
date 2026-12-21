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
  a change. It takes effect only if validators holding more than two thirds of the stake run it.

**What this means at launch.** The first validators will be run by one operator, the project's
founder, who will hold most of the stake. Until independent operators hold more than one third,
the founder can halt the chain alone, and with more than two thirds can finalize blocks alone.
In practice the founder is then the upgrade and emergency process. The founder's genesis stake
lock restricts only unbonding; it does not limit voting. This section exists so that everyone can
check what the founder does against what was promised.

## Three kinds of change

| Kind | Examples | Who must upgrade |
|---|---|---|
| **Node policy** | minimum fee, waiting-transaction limits, peer limits, checkpoints, logging | Each node on its own, whenever it likes. Nodes with different policies work together. Like Bitcoin's relay policy. |
| **Network protocol** | the peer greeting and transport version | All nodes and wallets, together. A node on an old version cannot connect to new ones. Blocks and balances are unaffected. |
| **Chain rules** | what makes a block or transaction valid, rewards, penalties, validator selection | All validators, together, at an agreed activation point. |

The `Upgrading: ...` sections of [the node guide](NODE.md) say which kind each past change was.

### Why a chain-rule upgrade cannot split Cairn

A block is final only with precommits from more than two thirds of the stake. If validators
disagree about the rules, neither group can reach two thirds, so **the chain stops instead of
splitting** into two chains. Nothing that was finalized is lost; blocks resume once enough
validators run the same rules. A node that has not upgraded stops following the chain at the
activation point and must upgrade to continue.

This is the main difference from Bitcoin, where a disputed change can produce two chains that
both keep growing.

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
   so every node switches at exactly the same block. This is Bitcoin's "flag day" method. The
   release is published at least **two weeks** before activation.
4. **Readiness.** Validators install the release before the activation time and say so. Each node
   announces its software version when it connects, but `status` does not show peers' versions
   yet, so readiness is reported by operators, not measured. If it is clear that validators holding more than two thirds of the stake will not
   be ready, a new release moves the activation time later.
5. **Activation.** From the activation block on, the new rule applies. If fewer than two thirds
   of the stake upgraded, the chain stops at that block and resumes when enough validators have
   upgraded.

**Not built yet:** an on-chain readiness signal (Bitcoin's BIP 9 lets miners signal readiness in
blocks, and activation waits for enough of them). Cairn relies on operators reporting readiness.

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
   rule, it gets an activation point (normally the next block after the restart).
4. **Release and restart.** Publish the release, with a short notice that does not yet explain the
   exploit. Validators upgrade and restart; they continue from the last finalized block on their
   own. Nodes that were offline for a long time use a recent checkpoint, published by at least two
   sources that agree (see [Checkpoints](NODE.md#checkpoints-and-the-weak-subjectivity-period)).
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
| Bitcoin | Written proposal (BIP); release; activation once enough miners signal readiness (95 %, or 90 % for Taproot in 2021) or at a set date | 2010: a bug created 184 billion BTC; a fix within hours, the chain with the bad block abandoned. 2013: a release accidentally split the chain; miners went back to the old version within hours. 2018: a serious bug fixed quietly in a routine release and disclosed after most nodes upgraded. |
| Ethereum | Changes scheduled for a set time, agreed on public developer calls; several independent node programs | Bugs in one node program do not take down the others |
| Cosmos chains | An on-chain vote sets an upgrade height; the chain stops there, validators swap software and restart | Fixes shared privately with validators before disclosure; validators can stop the chain, as BNB Chain's did after a bridge exploit in 2022 |

Cairn takes Bitcoin's approach (no on-chain voting, no admin powers, releases with a set
activation point) on a chain that, like the Cosmos chains, stops rather than splits.

## Release integrity

Each release candidate is a git tag with a source archive, a SHA-256 file for every source file,
and a record of the build environment, including the exact liboqs version. **Not done yet:**
releases signed with a published key, and reproducible builds that anyone can check
byte for byte. Until then, check the archive's hashes against the repository and against a
second source.
