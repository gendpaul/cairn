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
   so every node switches at exactly the same block. Because block times may run up to 10 minutes
   ahead of honest clocks, activation can come up to about 10 minutes before the stated time by
   those clocks; never later than the MTP says. This is Bitcoin's "flag day" method. The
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
