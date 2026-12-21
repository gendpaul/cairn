# Cairn: A Proof-of-Stake Currency with Post-Quantum Signatures and Single-Block Finality

**David Paul**

December 2026

## Abstract

Cairn is a layer-1 ledger with its own currency, CRN. Its supply is capped at 100,000,000 CRN,
and every node checks that cap on every block. Blocks are finalized by a Tendermint-style
Byzantine-fault-tolerant protocol: a block is final once validators holding more than two thirds
of the bonded stake have signed it, and it cannot be reversed while less than one third of that
stake breaks the rules. Validators join and leave by bonding and unbonding CRN on the chain;
nobody approves them. Every transaction, vote, block proposal and node greeting is signed with
ML-DSA-44, the NIST-standardized post-quantum signature scheme (FIPS 204), and the chain accepts
no other scheme. Connections between nodes are encrypted by TLS 1.3 and, inside it, by keys from
an ML-KEM-768 exchange (FIPS 203). Where a choice was open, Cairn follows Bitcoin: transaction
fees go to the block's producer, the minimum relay fee is each node's own policy, addresses carry
a Bech32m checksum, blocks carry timestamps judged by Bitcoin's median-time-past rule, a network
is identified by its starting state and a launch-day message, and there is no on-chain
governance and no administrator key. Rules change only when validators run new software. This
paper describes the reference implementation as it is, including what is unfinished. Cairn is not
running on a main network, and its code has not had an external security audit.

## 1. Motivation

A currency is a promise that has to hold for decades. Bitcoin showed that a small set of simple,
checkable rules, enforced by every participant, can keep that promise without a central issuer.
Cairn starts from the same idea and asks three questions about the decades ahead.

**Will the signatures still hold?** Bitcoin and most other chains sign with elliptic-curve
schemes. A large enough quantum computer would break them. No such computer exists today, and
nobody can say when one will. Changing the signature scheme of a running currency is slow and
contentious, and coins whose public keys are already exposed cannot be protected after the fact.
Cairn uses a NIST-standardized post-quantum signature scheme from its first block, so that this
migration never has to happen under pressure.

**When is a payment final?** In proof of work a payment becomes harder to reverse with every
block on top of it, but it never becomes impossible. Cairn finalizes every block explicitly. A
finalized block is never reorganized while the safety assumption holds (Section 6), so a
recipient does not need to wait for confirmations.

**Can anyone check the money supply?** The cap and the issuance of every block are computed by
every node from the block height. A block that pays its producer more than the schedule allows
is invalid. There is no discretionary minting and no administrator key.

## 2. Design philosophy

**Bitcoin as the reference.** For each open choice the project asks what the Bitcoin-equivalent
design is, uses it if it works for a Byzantine-fault-tolerant proof-of-stake chain, and states
the reason where it cannot. The comparisons are given throughout this paper.

**Established mechanisms, not novel ones.** The consensus protocol is a well-studied design
(Tendermint lineage), not a new invention. The cryptography uses published standards through
maintained libraries. Cairn's own protocol code is limited to what no library provides, and the
places where it is Cairn's own are named (Section 9).

**Proof of Stewardship.** Cairn began with an idea it calls Proof of Stewardship: influence over a
shared ledger should reflect sustained care for it, not capital alone. The project still holds
that view, and it remains its research direction. Early research versions weighted block
production by a concave function of stake combined with a record of honest participation. None
of that is in the running protocol. Those mechanisms raise hard problems (identity, splitting of
stake across many keys, manipulation of the participation record) that are not solved to the
standard a currency needs. **The running mechanism is plain linear stake with BFT finality:** a
validator's voting weight is the CRN it has bonded (Section 7.1 explains when weight can lag
behind a new bond). A currency's first duty is to be correct. Any future change to the weighting
would be a coordinated, published upgrade (Section 14).

**Honesty about status.** Every claim in this paper can be checked against the open-source
reference implementation. Values that are not decided are marked as such.

## 3. Units, accounts and addresses

**Units.** One CRN is divided into 100,000,000 *pebbles* (8 decimal places, like Bitcoin's
satoshi). All amounts on the chain are whole numbers of pebbles. Consensus code uses no floating
point.

**Accounts.** Cairn uses accounts, not unspent outputs. Each account holds a balance, a nonce (the
number of transactions it has sent) and a bonded stake. The state of all accounts is kept in a
Merkle trie hashed with SHA-384. Its root is recorded in every block, so a node can give a short
proof of any account's entry against a block.

**Keys.** An account is controlled by an ML-DSA-44 key pair. A public key is 1,312 bytes and a
signature 2,420 bytes, far larger than their elliptic-curve counterparts. This size is the main
cost of post-quantum signatures, and it shapes fees and storage (Sections 4 and 12).

**Addresses.** An address is the hash of a public key, not the key itself: SHA-384 of the public
key, truncated to 32 bytes, preceded by a 2-byte identifier of the signature scheme. It is written
in Bech32m (BIP 350, the format of Bitcoin's newest addresses) with the prefix `crn`. An address
is 65 characters long and starts with `crn1q`. The checksum detects any change to up to four
characters, so a mistyped address is refused by the wallet and by the chain itself. As with a
Bitcoin address, the public key is revealed only when the account first spends.

**Transparency.** Balances and transactions are public. Cairn has no privacy features.

## 4. Transactions

### 4.1 Kinds and fields

There are five kinds of transaction:

| Kind | Effect |
|---|---|
| `transfer` | moves CRN from the sender to another address |
| `bond` | moves CRN from the sender's balance into its stake |
| `unbond` | moves stake into an unbonding queue; it returns to the balance after a delay |
| `unjail` | asks to be considered again as a validator after a downtime jailing |
| `setkey` | registers a validator's separate consensus key (Section 7.6) |

A transaction names its sender, recipient, amount, nonce and fee, and may carry an expiry height.
There are no scripts, contracts, token issuance or governance transactions.

**Nonces.** A transaction's nonce must be exactly one more than the sender's current nonce. This
gives every account a strict order of transactions and prevents replay within a chain.

**What is signed.** The signature covers every field, the transaction kind (so a signature for
one kind cannot be reused as another), the expiry if present, and the chain ID (Section 10). A
transaction signed for one Cairn network is invalid on every other.

### 4.2 Fees

**The fee goes entirely to the block's proposer.** Cairn follows Bitcoin here: the producer of a
block collects the fees of the transactions it includes, together with the block's new issuance.
No part of a fee is burned or shared with others.

**The minimum fee is node policy, not a chain rule.** As in Bitcoin, where the minimum relay fee
is each node's own setting, a Cairn node passes on and includes only transactions that pay at
least its configured fee per byte. The default is 25 pebbles per byte. The bytes counted are the
public key, the signature and 128 bytes for the other fields: 3,860 bytes for a standard
transaction, so the default minimum is 96,500 pebbles (0.000965 CRN). A block that contains a
cheaper transaction is still valid, and an operator may set any amount, including zero. A node
tells a wallet its minimum when the wallet connects. The default is a test-network value, to be
reviewed before any main network.

**Ordering.** A validator fills its blocks by fee, highest first, then by arrival. One account may
fill at most an eighth of a block, so a few accounts cannot crowd out everyone else.

### 4.3 Expiry

A transaction may carry the last block height at which it can be included. The height is covered
by the signature, so nobody can extend or remove it. A block that includes a transaction after
its expiry is invalid. The reference wallets set an expiry about one hour of blocks ahead by
default. Without a limit, a signed transaction that was never included would stay valid, and
anyone holding a copy could submit it later.

### 4.4 Waiting transactions

A node keeps a transaction that is not yet in a block only if it can be included soon. It refuses,
and does not relay, a transaction whose nonce is already used or more than 64 ahead; one the
sender cannot pay together with its other waiting transactions; one that has expired; one below
the node's minimum fee; and one signed with any scheme other than ML-DSA-44. It keeps at most
10,000 waiting transactions and drops one after 30 minutes. A transaction with the same nonce
replaces a waiting one if its fee is at least as high, at most three times. These are node
policies, not chain rules.

### 4.5 Address poisoning

In an address-poisoning attack, someone sends a tiny or empty payment from an address that looks
like one the victim uses, hoping the victim later copies it from their history. Cairn's defences:

- Nodes do not relay or include a transfer of zero CRN to someone else's address.
- The desktop wallet asks the user to type a group of eight characters, chosen at random from the
  middle of the address, before the first payment to any address. Pasting is disabled in that
  box.
- It warns when an address resembles a different one in the wallet's history, and marks incoming
  payments under 0.001 CRN as possible poisoning.

A checksum cannot tell a user whether a correct address is the *right* one; these measures make
the wrong one harder to pick by accident.

## 5. Blocks and execution

A block records its height, its time (Section 6.6), the state root of its parent, its proposer,
the new issuance it pays, its transactions, the state root after it, and two optional lists: a
commit record (Section 7.4) and evidence of double signing (Section 7.5).

**Deterministic execution.** Every node applies a block the same way: first the permitted issuance
to the proposer, then each transaction in order, with its fee to the proposer. Every node then
compares the resulting state root with the one in the block. A block whose issuance differs from
what the schedule permits at that height is invalid.

**Validators check before they vote.** A validator executes a proposed block on a scratch copy of
its state before it votes for it (Tendermint's `valid(v)` check). A block containing a
transaction that would fail is never voted for, so it cannot be finalized and cannot stop the
chain.

**Block identity.** A block's ID is the SHA-256 hash of its contents, including its time.
Proposals and votes name the block by this ID, and a node checks that the ID matches the body it
receives.

**Size.** A validator includes at most 200 transactions per block. With 2,420-byte signatures this
keeps blocks and their votes to a size an ordinary connection can carry.

## 6. Consensus

### 6.1 Rounds and quorums

Cairn uses a Tendermint-style protocol. For each height, validators go through rounds of three
steps:

1. **Propose.** The round's proposer signs and broadcasts a block.
2. **Prevote.** Each validator checks the block and signs a prevote for it, or for nothing.
3. **Precommit.** A validator that sees prevotes from more than two thirds of the stake for one
   block in this round signs a precommit for it, and locks on it.

A block is **committed** when precommits from more than two thirds of the stake, all in one round,
name it. The locking rules guarantee that two different blocks cannot both gather such a quorum at
one height while less than one third of the stake is faulty. If a round fails (an offline
proposer, a split vote), validators move to the next round with the next proposer. A validator
that sees votes from more than one third of the stake in a higher round jumps to that round.

**Assumptions.** Safety (no two conflicting blocks finalized) holds if less than one third of the
bonded stake is Byzantine. Liveness (blocks keep being finalized) needs more than two thirds of
the stake online and able to communicate. These are the standard bounds for this class of
protocol.

### 6.2 Finality

A **finality certificate** is the set of signed precommits that formed the quorum. Each block is
stored and served with its certificate, and a node that syncs from peers checks every certificate
against the validator set in force at that height. Finality is per block: a committed block is
final at once. There are no probabilistic confirmations, no fork choice and no reorganizations
of finalized blocks.

The comparison with Bitcoin is direct. Bitcoin offers probabilistic settlement that does not
depend on who the miners are; Cairn offers definite settlement that depends on the stake
assumption above. If a third or more of the stake is offline, Cairn stops producing blocks rather
than risk a fork; Bitcoin keeps producing blocks, more slowly.

### 6.3 Proposer selection

The proposer of a round is chosen deterministically from the validator set, in proportion to
voting weight. The slot number (height plus round) is multiplied by the golden ratio and taken
modulo one. This sequence is evenly spread, so over any run of slots each validator proposes its
share of the weight to within a few slots. There is no randomness beacon to bias and nothing to grind,
and every node computes the same proposer without extra messages.

The cost of a predictable proposer is that an attacker knows whom to target. If a proposer is
taken offline, its round times out and the next proposer takes over.

### 6.4 Signed proposals and proposer binding

Proposals are signed. When a validator proposes a block again in a later round, it attaches proof
that more than two thirds of the stake already prevoted for it, and its signature covers that
proof. A block must name as its proposer the validator that signed the proposal, so the block
reward and fees go to the validator that actually proposed it.

### 6.5 Protection against accidental double signing

A validator writes every vote and proposal it is about to sign (height, round, step and block)
to disk, and forces it to disk, before it sends it. After a crash and restart it refuses to sign
a conflicting vote, and it continues in a later round than any it signed in, so it never proposes
twice in one round. This protects against a common cause of slashing in practice: a restarted
validator signing twice. It does not protect against two copies of the same validator running at
once; operators must never do that.

Before it precommits a block, which locks it on that block, a validator also writes the block and
the signed prevotes of more than two thirds for it to disk. Tendermint keeps the same in its
write-ahead log. After a restart the validator still holds its lock and can propose the block
again with that proof, which is what lets validators locked on it vote again. Without the proof,
validators holding more than a third of the stake that restarted while locked on an unfinished
block could never finish that height.

### 6.6 Block times

Every block carries a time: whole seconds since 1970 (Unix time, UTC), set by its proposer from
its clock. The time is part of the block ID, so the proposal and every vote cover it. Two rules
apply, the same as Bitcoin's:

- **Chain rule.** A block's time must be later than the **median time past** (MTP): the median
  of the times of the 11 blocks before it, counting the network's starting time while the chain
  is shorter. Every node checks this the same way. Times need not increase from one block to the
  next, but the median only moves forward. Bitcoin uses the same rule over the same 11 blocks
  (BIP 113).
- **Node rule.** A node does not accept a block whose time is more than 10 minutes ahead of its
  own clock. Bitcoin allows 2 hours, twelve of its blocks; Cairn's blocks come every 5 seconds and
  its validators keep their clocks synchronized, so a shorter limit is ample and tightens every
  bound below. Such a block is not invalid, only early: a validator votes against it as a
  proposal, and a node that receives it already finalized waits and tries again until its clock
  is within 10 minutes of it. It does not blame or ban the peer that sent it. A time that no
  clock can reach (after the year 9999) makes a block invalid, not early.

Together the rules tie the median to real time. Producing blocks quickly does not move it faster
than the clock: with times that only creep forward, the median gains about one second per six
blocks, and a proposer cannot go more than 10 minutes past the clocks of the validators whose
votes it needs. A burst of blocks as fast as the rules allow reaches that limit after at most
3,600 blocks and then goes no faster than six blocks per second. Validators holding more than two
thirds of the stake could finalize blocks with later times anyway; honest nodes then stop at the
first such block and wait for their clocks to reach it, so those blocks take effect for nobody who
runs an honest node until their time has come. Quantities counted in blocks (the epoch, the
liveness window, a transaction's expiry) do shrink in real time during such a burst; the
security periods count time as well (below).

Nodes must therefore keep their clocks right (NTP). A validator whose clock runs more than ten
minutes behind votes against honest proposals; one whose clock runs ahead proposes blocks the
others refuse until their clocks catch up.

**Pacing.** A network sets a target `block_interval`. An honest proposer does not make its
round-0 proposal for a height until that long after the height began. This interval is a pacing
policy that honest validators follow, not a rule other nodes enforce. The proposed main-network
interval is 5 seconds.

**What counts blocks and what counts time.** Because nothing forces blocks to come every 5
seconds, the periods that protect the chain have two lengths, one in blocks and one in seconds of
median time past, and the longer one applies: the unbonding delay (Section 7.2), the age limit for
evidence of double signing (Section 7.5) and the jail period (Section 7.4). Bitcoin's relative
lock times (BIP 68) are likewise either blocks or median time past. Genesis stake locks are dates
judged by the median time past (Section 7.7). The rest counts blocks: the epoch and the activation
delay (how often and when the validator set changes, not protection periods), the liveness
window, the exit limit's window, transaction expiry and the issuance schedule (Section 8.2). Like
Bitcoin's coinbase maturity of 100 blocks, these follow the chain's own steps.

## 7. Validators

### 7.1 Admission by bonding

Anyone can become a validator by bonding CRN on the chain. Nobody approves the request. At every
epoch boundary (every `epoch` blocks) each node computes the next validator set from the bonded
stake, and the new set takes over `delay` blocks later, so every node knows it in advance.

The selection rule:

- Accounts with at least the **minimum bond** are candidates. The minimum bond is a parameter of
  each network; it is **1,000 CRN** by default and in the main-network proposal.
- Candidates are ranked by stake (ties by address), and the top `max_validators` form the set
  (100 by default).
- **Entry cap.** Voting weight entering the set in one step must stay below one third of the new
  total. Entering weight is a newcomer's whole stake **and** every sitting validator's increase:
  a validator already in the set that bonds more does not get all of it at once. Sitting
  validators' increases come first and share the room **in proportion to their current voting
  weight**: one that wants less than its share gets all it wants, and the rest is shared among
  the others. Then newcomers, largest stake first, each whole or not at all. What does not fit
  joins at the following epochs. A large newcomer on a young network is deferred until the set
  has grown. This keeps one epoch's arrivals, new or topped up, from taking over the quorum at
  once. Sharing by weight matters: when increases were granted largest stake first, one large
  holder took the whole room every epoch while everyone else's increases waited, and with 29 %
  of the bonded stake could hold more than two thirds of the voting weight for several epochs.
  Now an increase cannot raise a validator's share of the weight while others are still waiting
  for theirs (up to a pebble of rounding).
- **Full sets.** When the set is full, a newcomer that outbids the smallest member replaces it only
  if the entry cap still holds. A bond never pushes a sitting validator out of the candidate list.
- **No eligible validator left.** If at an epoch boundary, or when validators are removed, no
  member of the latest set is still eligible (all tombstoned, jailed, unbonded or below the
  minimum bond), the chain **halts** in that block: no later block is valid. It does not keep
  the old validators voting with nothing at stake, and it never admits a new set without the
  entry cap. Only a coordinated release restarts it (Section 14.4).

**Voting weight and stake.** A newcomer's voting weight is its bonded stake. A sitting validator's
weight rises towards its stake only as fast as the entry cap allows, so for a while it can be
below the stake; it is never above it. If a validator's stake falls, its weight falls with it at
the next set change. Voting, proposer turns, rewards and penalties all follow the voting weight.

### 7.2 Leaving: unbonding and the exit limit

Unbonded stake enters a queue. It returns to the balance only when two lengths have passed:
`unbond_delay` blocks from the unbond, and `unbond_time` seconds of median time past, counted from
the set change that stops the stake voting. Faster blocks therefore cannot shorten the wait. In
the main-network proposal both are 21 days (362,880 blocks at 5 seconds, and 1,814,400 seconds);
at the planned pace the time half ends up to an epoch after the block half. Until then the stake
can still be burned for double signing committed while it was bonded. An account may have at most
seven withdrawals pending.

**Exit limit.** Within one epoch, unbonds may lower the validator set's voting weight by less than
one third of its total. When that much has already left, the chain refuses further unbonds from
validators until the next epoch. Stake bonded above a validator's current voting weight is not
counted. This keeps unbonding from emptying the set within one epoch. It does not bound how much
of the set can change in one epoch: validators removed for downtime or double signing, and
members replaced by newcomers in a full set, leave without counting (they cannot be refused). A
set can therefore be completely replaced within a few epochs. That does not weaken finality:
every block's certificate is checked against the set the chain itself scheduled for that height,
and a checkpoint's protection comes from the unbonding delay (Section 11.2), not from overlap
between consecutive sets.

### 7.3 Rewards

The proposer of each block receives that block's issuance and all of its fees. Because proposer
slots follow voting weight, a validator's expected income is proportional to its weight, which is
its stake except while an increase waits under the entry cap. Rewards go to the
validator's ordinary balance; they are not bonded automatically.

### 7.4 Liveness and jailing

Every tenth block (`commit_every`) carries a **commit record**: the precommits of the block two
heights earlier (`commit_lag`). Over a window of these records, each validator must appear in a
minimum share. A validator below it is **jailed**: it leaves the set a few blocks later.

The proposer of a record chooses which precommits it carries, and could leave out an online
validator's. So an absence is not counted at once: for `late_blocks` blocks (40 in the
main-network proposal) any later block may carry the missing precommit, checked against the
key in force at that height, and the validator then counts as present. Honest proposers add
those they hold. Only an absence still open after that counts as a miss, and each absence can
be filled once. By default
no stake is burned for downtime; the validator only stops earning, much as a Bitcoin miner that
goes offline loses only the blocks it does not find. Once the jail period has passed, both in
blocks (`jail_blocks`) and in seconds of median time past (`jail_time`), it may send an `unjail`
transaction and become a candidate again.

The proposer of a block that carries a commit record waits briefly (at most half a second) for
precommits it knows are on their way, so a validator that is slow but online is not counted as
absent. This is a node policy; it changes no chain rule.

The main-network proposal sets the window to 720 records (7,200 blocks, about 10 hours at 5 s
blocks) and the minimum to 5 %, the Cosmos Hub's value, so a validator is jailed only after
9.5 hours or more offline. A restart or a short outage is not punished. To get an online
validator jailed, a coalition would have to keep it out of more than 95 % of the records and stop
every honest block that would add it back. Stopping honest blocks takes a third or more of the
voting weight and visibly slows the chain, which is already the bound on liveness (Section 11.1).
With a 50 % minimum, a coalition with just over half of the weight could do it by proposing alone.

### 7.5 Double signing

Signing two different blocks at the same height and round is the fault that threatens safety, and
it is punished:

- **Evidence** is the two conflicting signed votes. Any node that sees both shares them, and a
  block records them (at most eight items per block). Evidence is refused only when both
  `evidence_max_age` blocks and `evidence_max_age_time` seconds of median time past have passed
  since the offence. The rules require both to be shorter than the unbonding delay, so the stake
  that signed is still held while its evidence can arrive.
- **Tombstone.** The key can never validate again, and it is punished only once.
- **Burn at once.** When the evidence is included, 5 % (`double_sign_bps`) of the offender's
  **peak voting weight** (the largest it had at any height still inside the evidence window) is
  **burned**: taken from its stake first, then from its unbonding queue, so unbonding first does
  not escape it. Burned CRN is destroyed, not given to anyone.

**Correlated burn later.** Offences are counted by the block that included their evidence, as
Ethereum counts slashings by the epoch that processed them. Two offences count together if their
evidence was included at most `evidence_max_age + epoch + delay` blocks apart (21 days in the
main-network proposal), or at most `evidence_max_age_time` seconds apart in median time past. About
21 days after the inclusion, when no more evidence can join, the chain adds up the peak weights of
the offenders counted together (its own included) and divides the sum by the set's total weight:
the smaller of the totals at the offence and at the inclusion, with counted offenders that had
already left the set added back. The offender's total penalty, as a share of its peak weight,
becomes

    total = min(100 %, max(5 %, 3 × that share))

where 3 is `corr_mult`. Until this is settled, the offender's stake is **held**: anything it was
unbonding returns to its stake, and it cannot unbond. Afterwards the rest can be unbonded as
usual. Stake that was waiting to join the set (Section 7.1) did not vote and is not counted.

| Situation | Total burned |
|---|---|
| A validator with 1 % of the voting weight double-signs alone | 5 % of its weight |
| A validator with 10 % double-signs alone | 30 % |
| Validators holding 20 % double-sign together | 60 % each |
| Validators holding a third or more double-sign together | 100 % each |

The point of the second part is the difference between an accident and an attack. The common
accident, one validator running twice, stays cheap for a small validator. Finalizing two
conflicting blocks needs more than a third of the voting weight to double-sign, and then costs all
of it. A large validator pays more for the same mistake, because its mistake alone matters more.

**Why by inclusion.** The window covers every block that can include evidence of one height, so
double signs at one height always count together, whichever evidence of them is included. In the
first design (release candidate 7) offences were counted by the height of the offence, within one
day; a coalition could then sign harmless "decoy" evidence for past heights of its own choice, be
punished for those, and so split itself into windows that each held a small share. A review
showed a third of the weight paying 5 % instead of 100 %. Counting by inclusion removes that
choice, and charging the peak weight removes the choice of a height with less weight.

**Limits.** The 100 % needs the evidence to be included while it is accepted (about 21 days);
nodes keep the evidence that stays acceptable longest and announce it again until a block
includes it. The total can be larger than at the offence only if weight joined the set between
the offence and the inclusion and the evidence included is one the offender signed for a later
height; the entry cap (Section 7.1) then still leaves a loss of at least two thirds. Unrelated
double signs within 21 days of each other also count together, as in Ethereum.

**Comparison.** The Cosmos Hub burns a flat 5 % and tombstones the key, whatever the scale of the
fault; Cairn's base is the same. Ethereum burns a small amount at once and ejects the validator,
then, about 18 days later, applies a correlation penalty of 3 times the share of stake slashed in
the surrounding 36 days, up to everything. Cairn's second part follows that design with the same
multiplier and the same counting by inclusion, over 21 days on either side, settled about 21 days
after the inclusion. Bitcoin has no equivalent: a miner who mines on two branches only risks
wasting work.

The penalty values are provisional.

### 7.6 Consensus keys

A validator's server should not hold the key that controls its money. A validator therefore
registers a separate **consensus key** with a `setkey` transaction signed by its account key. The
node signs votes and proposals with the consensus key, and those signatures also cover the
account's address, so they can never count for another account. A new key takes effect at the
next validator-set change.

A compromised validator server can then double-sign (and lose stake) or stop signing (and be
jailed), but it cannot move the balance, bond, unbond or unjail: those need the account key,
which can stay on an offline computer. This mirrors Bitcoin mining, where the machine that
produces blocks need not hold the keys that receive the payout. A network file may name the
starting validators' consensus keys, so genesis validators never place account keys on servers.

### 7.7 Stake locks

A network's starting file can lock an account's starting stake: nothing can be unbonded before a
*cliff* date, and the lock then releases evenly, second by second, until an *end* date. A cliff
cannot be earlier than the network's starting time.

The chain judges these dates by the median time past at the block before the one holding the
unbond, as Bitcoin judges time locks (BIP 113). Producing blocks faster does not move the median
faster than the clock, so validators holding most of the stake cannot shorten a lock that way;
because a proposer can run at most ten minutes ahead of the other nodes' clocks, a lock can end at
most about ten minutes early (Section 6.6). Proposers with less than a third of the stake approach
that bound only when many honest proposers' rounds fail.

Only unbonding is restricted. Locked stake counts for voting like any other stake; the
validator proposes and is paid; its rewards are spendable; penalties still apply, and a burn
comes out of locked stake too. **A lock does not limit voting power.** Locks exist only in the
starting state; no transaction can create, change or remove one, and the chain ID commits to
them. Only a change of the software could, and only for those who run it (Section 14.1).

## 8. Monetary policy

### 8.1 The cap

The total supply can never exceed **100,000,000 CRN** (10^16 pebbles). This is a constant in the
code, and it is enforced on every issuance independently of the schedule: even a faulty schedule
could not mint past it. Every node also checks, when it applies, replays or syncs blocks, that
the supply is not negative, not above the cap, and not above the starting supply plus the
schedule's cumulative issuance at that height. The total of the starting balances and stakes
must also be within the cap.

### 8.2 Issuance

New CRN is created only as the block reward, paid to the proposer of each block. The reward is
computed by every node from the block height and the starting supply. A block that claims a
different reward is invalid.

> **PROVISIONAL.** The schedule below is implemented and enforced by the reference code, but it is
> not a final monetary decision. It may change before a main network launches. The genesis
> allocation (the starting supply and who holds it) is **not final**.

The implemented schedule, called Schedule G, issues the part of the cap not allocated at genesis
over 128 years in a straight-line decline. Year *y* (counting from 0) issues a share
(128 − *y*) / 8,256 of that amount, where 8,256 = 1 + 2 + … + 128. Each block in year *y* pays

    reward = floor( (CAP − genesis supply) × (128 − y) / (BPY × 8,256) )

where BPY = 6,311,520 is the number of 5-second blocks in a year. Nothing is issued at genesis or
after year 128. Rounding down means a small remainder of the cap is never issued.

| Year | Share of the issuable amount issued that year | Issued by the end of that year | Reward per block if the genesis supply were zero |
|---|---|---|---|
| 1 | 1.55 % | 1.55 % | 0.2456 CRN |
| 10 | 1.44 % | 15.0 % | 0.2284 CRN |
| 25 | 1.26 % | 35.1 % | 0.1996 CRN |
| 50 | 0.96 % | 62.7 % | 0.1516 CRN |
| 100 | 0.35 % | 95.1 % | 0.0557 CRN |
| 128 | 0.01 % | 100 % | 0.0019 CRN |

The last column is only an illustration: the per-block reward scales down with whatever is
allocated at genesis.

**Why a linear decline, and not halvings.** Bitcoin halves its subsidy every four years. A linear
decline reaches the same kind of end (a fixed cap approached over a long period) without sudden
drops in validator income every few years, which in proof of stake would mean sudden drops in the
reward for securing the chain. Like Bitcoin's, the schedule is fixed by rule and known in advance,
and fees are expected to replace issuance as the main reward over time.

**Blocks, not years.** The schedule counts blocks, as Bitcoin's halvings do (every 210,000
blocks). "Year" means 6,311,520 blocks, which is a year only if blocks average 5 seconds. A
network with another interval stretches or squeezes every year of the schedule; the main-network
proposal uses 5 seconds for this reason. Bitcoin holds its pace near ten minutes with its
difficulty adjustment. Cairn's pace is kept only by honest proposers (Section 6.6), so validators
that ignore it could pay out the schedule faster in real time by producing blocks faster. They
could not pay more per block than the schedule allows, or more in total than the cap.

### 8.3 Burning

The only way CRN leaves the supply is slashing: the double-signing penalty (both its parts), and
an optional downtime penalty that is zero by default. The supply falls by exactly the amount burned. Fees are
not burned.

### 8.4 What is not decided

The genesis allocation, any allocation to the project's founder or to a faucet, and the final
schedule are not decided. They will be published, with amounts and purposes, before any main
network launches.

## 9. Cryptography

### 9.1 Signatures

**One scheme.** The chain accepts exactly one signature scheme, **ML-DSA-44** (FIPS 204, NIST
security category 2). A block is invalid if any transaction in it is signed with another scheme,
or sends CRN to an address of another scheme (nobody could spend it). Votes, proposals, evidence
and node identities are ML-DSA-44 as well. This follows Bitcoin, which accepted one scheme, ECDSA,
until a coordinated upgrade added Schnorr signatures.

**Agility.** Keys, signatures and addresses carry a scheme identifier, and the code registers two
further schemes (ML-DSA-65 and SLH-DSA-SHA2-128s, FIPS 205). They are not accepted on the chain.
Adding a scheme later would be a coordinated upgrade: conformance evidence first, then a release
that accepts it from an agreed block height.

**Implementation.** Signing and verification use **liboqs 0.17.0** (Open Quantum Safe), whose
ML-DSA code is mldsa-native. liboqs documents its portable and x86-64 ML-DSA code as free of
branches on secret data, checked with valgrind. This lowers the risk that a validator's key leaks
through timing; it is not a proof that no leak exists. liboqs describes itself as a research
project, and its ML-DSA code has not had a full independent audit. Cairn's binding checks the
library version and the size of every key and signature. Its results were checked against NIST
ACVP test vectors and cross-checked against a second implementation.

**Domain separation.** Every signature covers a length-prefixed preimage that includes a protocol
version, the scheme identifier and a context tag (transaction, vote, peer greeting, peer record
and others), so a signature made for one purpose cannot be reused for another. Transactions and
votes also cover the chain ID.

### 9.2 Hashes and encoding

SHA-384 is used for addresses and the state trie; SHA-256 for block IDs, the chain ID and TLS
certificate fingerprints. Everything that is signed or hashed is encoded in a canonical binary
format (variable-length integers, sorted maps, no floating point), so every node produces the
same bytes.

### 9.3 Transport

Nodes connect over **TLS 1.3**. On these connections each side proves its node identity by
signing, with ML-DSA-44, a transcript that binds the network name, the chain ID, the server's TLS
certificate, both sides' random nonces, both identity keys and a hash of each side's whole
greeting. A relaying man-in-the-middle therefore fails, a node refuses a peer on another chain
even if it uses the same network name (after a relaunch, for example), and no field of a
greeting, such as the announced software version or minimum fee, can be changed unseen. Greetings
are parsed strictly: an unknown field, a wrong type or a value out of range is refused.

The TLS key exchange available to the implementation is classical. Someone who records traffic
today could read it once a large quantum computer exists. To prevent this, the same greeting runs
an **ML-KEM-768** key exchange (FIPS 203) inside TLS. Its public key and ciphertext are covered by
both sides' ML-DSA signatures. Keys for each direction are derived from the ML-KEM secret and the
whole greeting (HKDF-SHA256), and every later message is sealed with ChaCha20-Poly1305, the cipher
of Bitcoin's BIP 324 transport, with a message counter. A message that fails its check, is
repeated or arrives out of order closes the connection.

**Key confirmation.** Each side's first sealed message is a "finished" message carrying a value
computed from the shared secret and the whole greeting (HMAC-SHA256, under a key used for nothing
else, compared in constant time). A node does not count a peer as connected, and reads nothing
else from it, until that value checks out; a wrong or missing one closes the connection. This is
the role of the Finished messages in TLS 1.3. Bitcoin's BIP 324 has a similar step: each side's
first encrypted packet must decrypt correctly before any message is processed.

The layer is mandatory: the greeting version (now 3) and the key exchange are signed, so nobody
between two peers can remove it, and a node refuses peers of the earlier version. A node accepts an
explicit set of greeting versions (only 3 today), so a later change to the transport can be rolled
out in steps, with releases that accept both the old and the new version; two peers then use the
lower version they share, and because it is signed, nobody between them can lower it. Bitcoin's
BIP 324 transport is classical; this layer goes beyond it.

**How the two layers fit together.** Each message is encrypted twice, once by the inner layer and
again by TLS, so reading recorded traffic needs both TLS's key exchange and ML-KEM-768 broken. The
layers are stacked, not combined in one key schedule: no secret from the TLS connection is mixed
into the inner keys, because Python's `ssl` module, which the implementation uses, cannot export
TLS 1.3 keying material, and its only channel binding (`tls-unique`) is not defined for TLS 1.3.
What ties the inner layer to the TLS connection is the server certificate's fingerprint, which
both sides sign.

ML-KEM-768, HKDF, HMAC and ChaCha20-Poly1305 come from OpenSSL through the `cryptography` package
and Python's standard library. **The greeting and message layer around them are Cairn's own
code.** They are tested but have not had an external review.

What remains classical: the TLS layer itself (whose certificates are ECDSA P-256), and the
symmetric primitives (SHA-2, AES-GCM, ChaCha20-Poly1305, scrypt). Symmetric primitives are
generally considered to keep adequate margins against known quantum attacks, but no claim is made
for them here.

### 9.4 Keys at rest

Wallet keys are stored encrypted: scrypt (N = 2^17, 128 MiB of memory) derives a key from the
user's password, and AES-256-GCM encrypts the private key. The wallet checks that an unlocked key
matches its address before use. There is no recovery phrase and no password reset.

## 10. Network identity and peers

### 10.1 The chain ID

Every network starts from a published **network file**: its name, a genesis message, its starting
time, the starting balances and stakes, any stake locks and starting consensus keys, and the
validator-admission parameters, including the security periods in blocks and in seconds and the
penalty parameters. The **chain ID** is the SHA-256 hash of the version string `cairn-chain-v2`,
the network name, the genesis message and the root of the starting state. The starting state
commits to every balance, stake, lock, parameter, starting consensus key, the starting time and
the first validator set. The starting time plays the part of the timestamp in Bitcoin's first
block: block 1's time must be later than it.

The genesis message is one line of text unique to the launch, for example a newspaper headline
from that day, recorded in the starting state like the headline in Bitcoin's first block. Two
launches with the same balances therefore still have different chain IDs, and nothing signed for
one counts on the other. Bitcoin identifies a network by its first block and a network "magic";
Cairn has no proof-of-work header, so it hashes the name, the message and the starting state
instead.

A node refuses a network file whose contents do not produce the chain ID it states, refuses to
start on stored data from another chain, and refuses peers that sign for another chain ID
(Section 9.3). Operators should compare the chain ID with one published through a second channel.

### 10.2 Finding and keeping peers

A new node connects first to the seeds listed in the network file and checks each seed's identity.
Nodes exchange signed address records (valid for 24 hours; each names the network and the chain
ID, so records of an earlier launch with the same name are refused) and keep them in a bucketed address
table modelled on Bitcoin Core's, which limits how much of the table any one network range can
fill. A node keeps eight outbound connections, at most one per /16 network, and saves two anchor
peers at shutdown to dial first. Inbound connections are limited per address and per range, and
misbehaving peers are banned for an hour. Unfinished handshakes have one overall deadline and are
limited per host and per subnet; when their budget is full a newcomer displaces the least advanced
one, never one whose peer has proven a validator key. A peer that accepts connections but refuses
the greeting is dialed again only after a growing delay (up to a minute). This is eclipse **mitigation**, not a proof of
resistance: peers are grouped by /16 rather than by autonomous system, and there are no
block-relay-only connections or outbound rotation yet.

### 10.3 Relay and sync

Messages are relayed by announcement and request: a node announces what it has, and peers ask
only for what they lack. A node that falls behind asks up to four peers at once for different
ranges of blocks, verifies each block's finality certificate, and applies blocks strictly in
height order. History is sent compressed, and the history a node serves is limited by a global
and a per-peer budget.

## 11. Security model and weak subjectivity

### 11.1 Assumptions

Cairn is safe while less than one third of the **voting weight** is held by validators that break
the rules, and live while more than two thirds of it is online and communicating. Validators
holding one third or more of it can halt the chain. To finalize two conflicting blocks, validators holding more
than one third would have to sign both. Once the evidence is included, the correlated penalty
(Section 7.5) burns all of the voting weight that signed (with the limits stated there). These bounds are inherent to BFT
finality.

The assumption is on voting weight, not on bonded stake. New stake counts as weight only as fast
as the entry cap allows (Section 7.1), so the two differ while bonds wait. The cap shares the room
among sitting validators by weight, so a coalition's increases cannot outpace those of the other
validators. It is still only a rate limit. A coalition that bonds a large amount while no other
validator in the set bonds more can grow from under a third of the weight to more than two thirds
in three epochs (at most 1/3, 5/9 and 19/27 of the weight after one, two and three; three hours
on the main-network proposal). Honest stake that arrives only as new validators waits behind
sitting validators' increases. The defence is that sitting honest validators bond more too.
Weight that never signs also counts toward the third that halts the chain: a newcomer that enters
just under the cap and stays silent can use up the margin for honest outages until it is jailed,
a liveness window later.

### 11.2 Long-range attacks

In proof of work, rewriting the past costs the energy to redo it. In proof of stake, keys that
once held stake and have since withdrawn it can sign an alternative history at no cost to
themselves, and their signatures on it are valid. A node that knows only the starting state cannot
tell such a history from the real one by its signatures. This is the *long-range attack*.

Cairn's defence has two parts.

- **The unbonding delay.** Keys that signed recently are still bonded for the unbonding delay,
  so signing a second history inside that window is double signing, which is punished. The
  main-network proposal sets this window to **21 days**, both in blocks (362,880) and in time
  (1,814,400 seconds), the same length as the Cosmos Hub's unbonding period. Because the longer
  of the two applies, producing blocks faster cannot shorten it. Double-signing evidence stays
  valid for almost as long: 21 days less one epoch in blocks, and 21 days less one hour in time.
- **Checkpoints.** A node needs a point it trusts no more than one window behind the network's tip:
  its own stored chain, or a **checkpoint**, a block height and ID that the node treats as final.
  A node refuses any block at a checkpoint height with another ID, bans the peer that sent it,
  and refuses to start if its stored chain disagrees. Checkpoints can come from the network file,
  the node's configuration or its command line. This is the proof-of-stake version of the
  checkpoints that Bitcoin Core releases once carried.

When it starts, a node checks whether its newest trusted point is too old, in two ways:

- **By its own clock.** If that block's median time past is older than the **trusting period**,
  the node is out of date, whatever its peers say. The trusting period is the unbonding period
  less a margin of 30 minutes and 11 block intervals, for the clock differences that block times
  allow (Section 6.6), so the check errs on the safe side: it fires before any stake that signed
  at that point can have been withdrawn. Cosmos light clients likewise trust for less than the
  unbonding period.
- **By its peers.** If the tip its peers report is more than the window, in blocks (the unbonding
  delay less one epoch), beyond its trusted point, it is out of date.

A new network's starting time must be its launch time: a new node's first trusted point is the
starting state, so a starting time older than the trusting period would make every new node out
of date on day one. The node software warns when the network file's starting time lies more than
a day in the past.

An out-of-date node either refuses to sync past the window's edge or warns, depending on its
setting. By default it refuses when the window lasts at least a day, which applies to the
main-network proposal. A new node, or one that was off for more than 21 days, then needs a recent
checkpoint from a source its operator trusts. The tip is only what peers report, and a node
connected only to attackers can be shown a low one; the clock check still catches a node whose
trusted point is old by its own clock. It does trust that clock: a node whose clock was set back,
for example by a false time server, can still be fooled. And a network that stopped for longer
than the window trips the clock check although no stake could leave meanwhile; the remedy is the
same, a recent checkpoint.

This is **weak subjectivity**, and it is a real difference from Bitcoin. A Bitcoin node can find
the valid chain with the most work from the genesis block alone. A Cairn node that has been away
longer than the window must trust someone for a recent checkpoint. A checkpoint moves trust to
its source; it does not remove it.

Checkpoints are node policy, not a chain rule: they change only what one node accepts.

## 12. Storage

A node keeps the account state in SQLite with a write-ahead log and full synchronous writes, one
database transaction per block. Each block is stored with its finality certificate in a separate
store, in a compact binary form: each validator's key is stored once, and after 64 blocks a
certificate is cut to the smallest set of votes that still holds more than two thirds of the
stake, which proves the same thing.

Signatures dominate the size. Measured without transactions:

| Validators | Per block | Per day at 5 s blocks | 21 days | A year |
|---|---|---|---|---|
| 21 | 43 KB | 0.74 GB | 16 GB | 270 GB |
| 100 | 190 KB | 3.3 GB | 69 GB | 1.2 TB |

**Pruned and archive nodes.** By default a node is **pruned**: it keeps the weak-subjectivity window
and its checkpoints, and drops older blocks, so its disk use stops growing (about 69 GB at 100
validators). An **archive** node keeps every block. New nodes sync from the first block, so the
network needs archive nodes; the seeds should be archive nodes. Bitcoin Core keeps every block
unless pruning is turned on; Cairn prunes by default because its blocks are much larger.

A node verifies every block's certificate when it syncs, as a Bitcoin node checks every block's
proof of work. With a certificate for every block, a false history needs more than two thirds of
the stake to sign a second block at a height where they already signed the real one, which is
evidence against each of them.

**Disk protection.** A node watches its free disk space. When it runs critically low, or a write
fails, the node stops signing and shuts down cleanly, and it refuses to restart until space has
recovered. A validator never signs a vote it could not record.

## 13. Software

The reference implementation is written in Python and is open source under the MIT License. It
includes:

- **The node program**, which runs a full node or, with a registered consensus key, a validator,
  from a network file, over the encrypted transport.
- **A command-line wallet**, which checks every transaction against the node's copy of the chain
  before signing, so a mistake costs nothing, and sends through an authenticated connection with a
  throwaway connection key, never the account key. It refuses to send through a node on another
  chain than the one the transaction is signed for.
- **A desktop wallet** that runs its own full node, as Bitcoin's first wallet did: balances come
  from the user's own checked copy of the chain, not from someone else's server. It requires a
  verified backup before use and the password for every transaction.
- **A test-network faucet** that hands out small grants of test CRN, with a browser proof-of-work
  puzzle instead of a third-party CAPTCHA. Test CRN has no value.

The node runs on Linux and macOS; on Windows, inside WSL. There is no remote API yet: other
programs read a node through its folder.

## 14. Upgrades and emergencies

### 14.1 Principles

Cairn follows Bitcoin here.

- **No on-chain governance.** There is no vote, proposal transaction or council in the protocol.
- **No administrator key, no pause switch, no freeze.** No key can stop the chain, freeze an
  account, reverse a transaction or change a balance. The code contains no such key, and no
  founder key has powers that other keys lack.
- **Rules change only when the people running nodes choose to run new rules.** Anyone can propose
  a change. Most changes take effect only if validators holding more than two thirds of the stake
  run it; a change that only makes the rules stricter needs more than one third (Section 14.2).

**What the protocol does not promise.** Nothing in the protocol stops a release that changes the
issuance schedule, the cap or the genesis stake locks: validators holding more than two thirds of
the stake can run it and finalize blocks under it. What protects a holder is their own node: it
refuses blocks made under rules it does not run and stops following the chain. Not changing the
schedule, the cap or the locks is the project's promise, not a rule of the protocol.

**What this means at launch.** The first validators will be run by one operator, the project's
founder, who will hold most of the stake. Until independent operators hold more than one third,
the founder can halt the chain alone, and with more than two thirds can finalize blocks alone. In
practice the founder is then the upgrade and emergency process. A genesis stake lock on the
founder's stake would restrict only unbonding; it would not limit voting (Section 7.7). This
section is written down so that anyone can check what the founder does against what was promised.

### 14.2 Three kinds of change

| Kind | Examples | Who must upgrade |
|---|---|---|
| Node policy | minimum fee, waiting-transaction limits, peer limits, checkpoints | Each node on its own, whenever it likes. Nodes with different policies work together, as with Bitcoin's relay policy |
| Network protocol | the peer greeting and transport version | All nodes and wallets, together. Blocks and balances are unaffected |
| Chain rules | what makes a block or transaction valid, rewards, penalties, validator selection | All validators, together, at an agreed activation point |

**Why a rule disagreement does not split Cairn.** A block is final only with precommits from more
than two thirds of the stake, and an honest validator signs one vote per height, round and step
whatever rules it runs, so two different blocks cannot both be finalized at one height unless
more than a third of the stake signs twice. This is the main difference from Bitcoin, where a
disputed change can produce two chains that both keep growing. Whether the chain stops depends on
the change. If every block differs between the two rule sets, the chain stops unless one group
holds more than two thirds; that group continues and the other group's nodes stop. A stricter
rule is in force once more than a third runs it, and the chain does not stop. A looser rule
takes effect only with more than two thirds, and the chain continues without it until then. A
node that refuses a finalized block stays at its height, and says so in its log and its status.

### 14.3 How a chain-rule upgrade is done

Before a main network launches, test networks are relaunched with new rules: each release
candidate starts a new chain with a new chain ID. Once a main network holds value, the procedure
is:

1. **Proposal.** A written description, like a Bitcoin BIP: what changes, why, the exact rule, the
   risks and the tests, published at least four weeks before the release for review.
2. **Test network first.** The change runs on a public test network before the main network.
3. **Release.** The release contains both the old and the new rule. The new rule applies from an
   activation time: the first block whose parent's median time past is at or after that time.
   The median time past is part of the chain state, so every node switches at exactly the same
   block. This is a "flag day", as Bitcoin used for P2SH (BIP 16). The release is published at
   least two weeks before activation. The switch is one table in the code: each changed rule is
   written as "if the rule is active at this block, the new rule, else the old one", activated
   by the parent's median time past or, for an emergency fix, by a height, and the first block
   where it applies records that in the state. The table is empty so far: every rule applies to
   every height. It has been tested with test rules, not yet with a real change.
4. **Readiness.** Validators install the release before the activation time and say so. If it is
   clear that validators holding more than two thirds of the stake will not be ready, a new
   release moves the activation time later.
5. **Activation.** From the activation block on, the new rule applies. If less than two thirds of
   the stake has upgraded, the chain usually stops at that block and resumes when enough
   validators have (a stricter or looser rule behaves as above).

A change of the network greeting must be released so that it accepts both versions for a while:
today a node accepts exactly one, so installing such a release early would split the network at
once. A change that needs new state entries must make them in the activation block, under the
chain rules; each test release so far instead refused the previous release's database, which a
main network cannot do. The activation table can carry such a change, and the node database has
a format number with a conversion step, so a release can open the previous release's database;
neither has been used for a real change yet. If an upgrade fails before a block under the new
rule is finalized, validators can return to the previous release, keeping their vote log. A
validator locked on a block at the height where the chain stopped stays locked after a restart.
If the software it restarts with refuses that block and validators holding more than a third of
the stake are locked on it, that height can never be finalized: no safe rule releases a lock
without a newer proof. So a new rule (or a return to the old one) must take effect only above
the highest height at which any validator has signed, which each validator's status shows.

Not built yet: an on-chain readiness signal. Bitcoin's BIP 9 lets miners signal readiness in
blocks, and activation waits for enough of them; Cairn relies on operators reporting readiness.

### 14.4 Emergencies

Security problems are reported privately (the repository's security policy gives the address),
and a critical problem is handled in five steps:

1. **Confirm** it privately.
2. **Stop the damage**, if it is being exploited. Validators can stop their nodes. Once validators
   holding a third or more of the stake are offline, no block can be finalized, so an attacker's
   transactions cannot be finalized either, and blocks already final stay final. This halt needs
   no special key; it is validators switching off.
3. **Fix** it privately and run the full test suite. A fix that changes a chain rule gets an
   activation height above the highest height at which any validator has signed (normally the
   height where the chain stopped).
4. **Release and restart.** Validators upgrade and continue from the last finalized block. Nodes
   that were offline for long use a recent checkpoint published by at least two sources that
   agree. A validator that was locked on an unfinalized block when it stopped keeps its lock and
   the proof for it (Section 6.5), so the stopped height can be finished after every validator
   has restarted.
5. **Disclose** what happened, the fix and credit to the reporter, once most nodes have upgraded.
   Bitcoin Core handles serious bugs the same way.

**If no validator is eligible any more** (all tombstoned, jailed or withdrawn; for example after a
software defect made every validator double-sign), the chain halts by its own rule: the block that
finds it is the last valid block, and nodes stop proposing and voting and show the halt in their
status. Only a coordinated release restarts it: a relaunch from the final state with a new chain
ID, or a rule that names a new validator set from the next block. The procedure is in the
repository's upgrades document.

**Finalized blocks cannot be undone.** Bitcoin's 2010 value-overflow bug, which created 184
billion BTC, was repaired by abandoning the chain that contained the bad block. Cairn has no such
option: finality means no node will switch to another chain. If an exploit is finalized, the only
remedy is a new chain rule that corrects the state from an activation point, adopted by more than
two thirds of the stake. That would be a last resort, decided in public with the same proposal and
review steps as any other change. There is no mechanism to freeze an account, blacklist an address
or roll back a transaction, and the project's stated position is that none will be added.

**If the cryptography is weakened.** A bug in a library (liboqs, OpenSSL, `cryptography`) is
usually fixed in the node alone, with no chain-rule change. If ML-DSA-44 itself were weakened,
accepting another scheme would be a chain-rule upgrade, and every account would have to move its
funds to an address of the new scheme; accounts that have already sent a transaction have
published their public key and would be at risk first. No migration procedure is built yet. This
is the same open problem Bitcoin faces with quantum computers.

### 14.5 How other chains do this

| Chain | Upgrades | Emergencies |
|---|---|---|
| Bitcoin | Written proposal (BIP); release; activation once enough miners signal readiness, or at a set date | 2010 overflow bug fixed within hours and the chain with the bad block abandoned; 2013 accidental chain split resolved within hours by miners going back to the old version; 2018 (CVE-2018-17144): an urgent release announced as a crash fix, the coin-creation part disclosed two days later |
| Ethereum | Changes scheduled for a set time, agreed on public developer calls; several independent node programs | A bug in one node program should not stop the chain, as long as no single program runs too large a share of the validators |
| Cosmos chains | An on-chain vote sets an upgrade height; the chain stops there, validators swap software and restart | Fixes shared privately with validators before disclosure; validators can halt the chain by agreement, as Osmosis's did in 2022 after a bug in an upgrade |

Cairn takes Bitcoin's approach (no on-chain voting, no administrator powers, releases with a set
activation point) on a chain that, like the Cosmos chains, stops rather than splits.

**Release integrity.** Each release candidate is a git tag with a source archive, a SHA-256 hash
for every file of the node code and a record of the build environment. None of it is signed, so
nobody can yet check that a release comes from the project. Not done yet: tags and hash files
signed with a key published in advance, hashes for the Python packages, and reproducible builds
that anyone can check byte for byte.

## 15. Status and limitations

- **No main network is running**, and no public network is running yet. No launch date is set.
- **No external security audit** has been done. The code has been reviewed by its developers,
  including a systematic review against the historical record of attacks on cryptocurrencies, and
  the issues found were fixed. That is not a substitute for independent review. The code is open
  so that anyone can review it, and reports are welcome.
- **All testing so far has been under a single operator.** Test networks have run on one machine
  or one private network. The validators of the first network will be run by one operator, the
  founder, who is then in practice the upgrade and emergency process (Section 14). While one party
  holds one third of the stake or more it can halt the chain, and with more than two thirds it can
  finalize blocks alone. A stake lock does not change this: it limits unbonding, not voting. The
  network will not be decentralized until independent operators hold more than one third of the
  stake.
- **Post-quantum, within limits.** Cairn uses NIST post-quantum standard algorithms for signatures
  and for its inner transport layer. The TLS layer, its certificates and the symmetric primitives
  are classical. The inner layer is stacked inside TLS, not combined with TLS's own keys
  (Section 9.3). The transport code around ML-KEM is Cairn's own and has not had an external
  review. No one can promise that any scheme will resist all future attacks, and no migration
  procedure to another signature scheme is built yet.
- **Clocks matter.** Nodes rely on their own clocks: for the ten-minute rule, and for telling
  whether they have been away too long. A node whose clock is badly wrong stalls, and one whose
  clock was set back can be shown an old chain as current.
- **The issuance schedule counts blocks.** Validators that ignore the target pace could pay it out
  faster in real time, though never past the per-block amounts or the cap (Section 8.2).
- **Parameters are not final.** The issuance schedule, the genesis allocation, the penalties and
  the minimum fee are provisional. The main-network parameters in Section 16 are a proposal.
- **Signatures are large.** Without signature aggregation, every vote costs about 2.5 KB, so the
  validator count directly sets the cost of storage and bandwidth. The proposed limit is 100.
- **Throughput has not been measured on a real network.** No figure is claimed.
- **Upgrades depend on people.** There is no on-chain readiness signal, releases are not yet
  signed with a published key, and builds are not yet reproducible. The code can now switch from
  one rule to another at an agreed block and change the state in that block, but this has been
  tested only with test rules: every change so far has started a new test network.
- **A halted chain needs a release.** If no validator remains eligible (Section 7.1), the chain
  halts. With one operator running every validator, a defect that makes them all double-sign does
  this. The tools to restart from the final state, or to name a new set from the next block, are
  not built yet.
- **No privacy.** Transactions and balances are public.

## 16. Proposed main-network parameters

These are a proposal, not a decision. A network sets its own values in its network file, and the
chain ID commits to them. Where a period has a length in blocks and one in time, both must pass.

| Parameter | Proposed value | At 5 s blocks |
|---|---|---|
| Target block interval | 5 s | 17,280 blocks a day |
| Epoch | 720 blocks | 1 hour |
| Activation delay | 2 blocks | 10 s |
| Minimum bond | 1,000 CRN | |
| Maximum validators | 100 | |
| Maximum candidates | 400 | |
| Unbonding delay | 362,880 blocks and 1,814,400 s | 21 days |
| Evidence age limit | 362,158 blocks and 1,810,800 s | 21 days less 722 blocks; 21 days less 1 hour |
| Double-signing penalty, at once | 5 % of peak voting weight, tombstoned | |
| Correlation multiplier | 3 | total = min(100 %, max(5 %, 3 × share slashed in the window)) |
| Correlation window | 362,880 blocks or 1,810,800 s, between inclusions | follows from the evidence window; settled about 21 days after the inclusion |
| Commit record | every 10 blocks, for the block 2 earlier | |
| Liveness window | 720 records, 5 % required | about 10 hours |
| Late precommits | 40 blocks | 200 s; an absence counts only if no later block fills it |
| Downtime penalty | none (jailing only) | |
| Earliest unjail | 720 blocks and 3,600 s | 1 hour |

Two block-time values are fixed in the code, not in the network file: the median time past is
taken over the last 11 blocks, as in Bitcoin, and a node waits for a block more than 10 minutes
(600 s) ahead of its clock (Bitcoin: 2 hours).

## References

1. NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024.
2. NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.
3. NIST FIPS 205, *Stateless Hash-Based Digital Signature Standard*, 2024.
4. S. Nakamoto, *Bitcoin: A Peer-to-Peer Electronic Cash System*, 2008.
5. E. Buchman, J. Kwon, Z. Milosevic, *The latest gossip on BFT consensus*, 2018.
6. *BIP 350: Bech32m format for v1+ witness addresses*, 2020.
7. *BIP 324: Version 2 P2P Encrypted Transport Protocol*, 2019.
8. E. Heilman, A. Kendler, A. Zohar, S. Goldberg, *Eclipse Attacks on Bitcoin's Peer-to-Peer
   Network*, USENIX Security 2015.
9. Open Quantum Safe, *liboqs*, version 0.17.0.
10. V. Buterin, *Proof of Stake: How I Learned to Love Weak Subjectivity*, 2014.
11. *BIP 113: Median time-past as endpoint for lock-time calculations*, 2015.
12. *BIP 68: Relative lock-time using consensus-enforced sequence numbers*, 2015.
13. *BIP 9: Version bits with timeout and delay*, 2015.
14. E. Rescorla, *RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3*, 2018.
15. S. Whited, *RFC 9266: Channel Bindings for TLS 1.3*, 2022.
16. Ethereum Foundation, *Ethereum proof-of-stake consensus specifications* (slashing and the
    proportional slashing multiplier).

The reference implementation, its documentation and its tests are public at
https://github.com/gendpaul/cairn.
