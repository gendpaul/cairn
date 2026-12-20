# Network files

Every node of a network starts from the same **network file**. It fixes the network's name,
its starting balances and stakes, its validator-admission rules, and where new nodes first
connect. Whoever launches a network publishes it; node operators pass it to
`cairn_node init`.

## Format

```json
{
  "network": "cairn-testnet-2",
  "genesis_message": "2027-01-15 Example Times: replace with a real headline from launch day",
  "genesis_time": "2027-01-15T12:00:00Z",
  "chain_id": "…",
  "block_interval": 1.0,
  "alloc": [
    ["crn1qqq…", 100000000000, 1000000],
    ["crn1qqq…", 0, 1000000],
    ["crn1qqq…", 0, 100000000000000, {"amount": 100000000000000, "cliff": "2028-01-15T12:00:00Z", "end": "2031-01-15T12:00:00Z"}]
  ],
  "admission": {
    "epoch": 100, "delay": 2, "min_bond": 100000000000, "max_validators": 100, "unbond_delay": 300
  },
  "consensus_keys": {"crn1qqq…": "crn1qqq…"},
  "seeds": [
    {"host": "203.0.113.5", "port": 7200, "id": "crn1qqq…"}
  ],
  "checkpoints": [
    [86400, "3f5a…(64 hex characters)"]
  ]
}
```

| Field | Meaning |
|---|---|
| `network` | the network's name: 1 to 64 characters of `a-z`, `0-9`, `.`, `_` or `-`, starting with a letter or digit. Nodes on different names cannot connect (it is part of the TLS setup and of every connection greeting). It enters the chain ID |
| `genesis_message` | required: one line of printable ASCII text, at most 256 characters, unique to this launch. It enters the chain ID and is recorded in the starting state, like the newspaper headline in Bitcoin's first block. Use the launch date and a headline from that day |
| `genesis_time` | required: when the chain starts, as Unix seconds or a UTC date written `YYYY-MM-DDTHH:MM:SSZ`. Block 1's time must be after it, and stake locks cannot start before it. It enters the chain ID, like the timestamp in Bitcoin's first block. Set it to the planned launch moment; blocks follow the validators' clocks from then on ([Block times](NODE.md#block-times)) |
| `chain_id` | the ID the file produces ([below](#the-chain-id)). Required: `init` refuses a file without it, or one whose contents produce a different ID |
| `block_interval` | target seconds between blocks (a pace honest validators keep, not a chain rule) |
| `alloc` | starting accounts: `[address, balance, stake]` in pebbles, optionally with a stake lock as a fourth element (below). Accounts with stake form the first validator set |
| `admission` | validator-admission parameters (any field of `AdmissionParams` in `proto/admission.py`; omitted fields take the defaults listed in [Becoming a validator](VALIDATOR.md#defaults), which are test-network values; [Main network parameters](MAINNET_PARAMETERS.md) proposes a main network's) |
| `consensus_keys` | optional: `{account: consensus key address}` for starting validators, so their nodes never hold account keys ([details](VALIDATOR.md#genesis-validators)). It changes the chain ID |
| `seeds` | nodes new nodes connect to first; `id` is the node's identity (for a validator with a consensus key, that key's address), and a node refuses a seed that cannot prove it |
| `checkpoints` | optional `[height, "block id"]` pairs that nodes treat as final: a node refuses a chain with another block at one of these heights ([Checkpoints](NODE.md#checkpoints-and-the-weak-subjectivity-period)). The block ID is 64 lowercase hex characters, as `latest_block` in a node's `status` shows it |

### Stake locks

The optional fourth element of an `alloc` entry locks that account's starting stake:
`{"amount": pebbles, "cliff": date, "end": date}`. Each date is Unix seconds or a UTC date
written `YYYY-MM-DDTHH:MM:SSZ`. Nothing is released until the `cliff` date; from there to `end`
the lock releases evenly per second; from `end` on, nothing is locked. See
[Becoming a validator](VALIDATOR.md#locked-stake) for what a lock does and does not restrict.
The amount cannot exceed the account's starting stake. `cliff` cannot be before `genesis_time`,
and `end` cannot be before `cliff`.

The chain judges a lock by its **median time past**: the median of the times of the last 11
blocks ([Block times](NODE.md#block-times)), taken at the block before the one holding the
unbond. This is how Bitcoin judges time locks (BIP113). Producing blocks faster does not move
this time faster than the clock, so validators holding most of the stake cannot shorten a lock
that way. A proposer can set a block's time up to two hours ahead of the other nodes' clocks,
and not further, so a lock can end at most about two hours early. In the example, a 1-year
cliff and a 4-year end: 1 year locked, then released over 3 years.

Rules checked when the file is loaded:

- `genesis_message` must be present and not blank. A file with the old `tag` field is
  refused (see [Upgrading: chain id v2](NODE.md#upgrading-chain-id-v2)).
- `genesis_time` must be present: Unix seconds or a valid `YYYY-MM-DDTHH:MM:SSZ` date (see
  [Upgrading: block timestamps](NODE.md#upgrading-block-timestamps)). Lock dates use the same
  forms.
- Every address (in `alloc` and the seeds' `id`) must be a valid checksummed address; a typo
  is refused, with the reason.
- Every address must be an ML-DSA-44 address, the one signature scheme the chain accepts (see
  "Upgrading: one signature scheme" in [Running a node](NODE.md)). Coins allocated to another
  scheme's address could never be spent, so such a file is refused.

- `admission` is required. The node program runs only networks with on-chain validator
  admission.
- The parameters must be consistent, for example `unbond_delay ≥ epoch + delay +
  evidence_max_age`, so stake cannot leave before misbehaviour can still be punished.
- The total of balances and stakes must not exceed the 100,000,000 CRN cap.
- Each checkpoint must be a height of 1 or more and a 64-character lowercase hex block ID, and
  one height may not name two blocks.

## The chain ID

The chain ID is the SHA-256 hash of four things: the version `cairn-chain-v2`, the network
name, the genesis message, and the root of the starting state. The starting state commits
to every balance, stake, lock, admission parameter, genesis consensus key, the genesis time
and the first validator set. Votes,
proposals and transactions are signed over the chain ID, so nothing signed for one network
counts on another.

This follows Bitcoin, where a network is identified by its first block. That block carries a
unique message and differs between mainnet, testnet and signet, and nodes also check a
network name (the "magic"). Cairn has no proof-of-work header to hash, so the ID hashes the
name, the message and the starting state instead.

## Publishing a network

1. Write the file without `chain_id`. Choose a new `network` name and a new
   `genesis_message` for every launch, including a relaunch with the same balances: if
   either differs, the chain ID differs, and transactions and votes from the earlier chain
   are refused.
2. Compute the ID and add it:

   ```sh
   python -m proto.cairn_node network-id network.json
   ```

3. Start the first validators from it (`init --key <consensus key file> --validator <account>`,
   then `run`), add their addresses,
   ports and identities as `seeds`, and publish the file. Adding seeds does not change the
   chain ID.
4. With each release, you may add a recent finalized block as a checkpoint, taken from
   `latest_block` in your nodes' `status` (check that they agree). Adding checkpoints does not
   change the chain ID. Checkpoints are each node's policy, not a chain rule: a node set up with
   an older file just lacks them, and operators can add one with `--checkpoint`.

Publish the chain ID through a second channel too (the website, for example), so operators
can check they received the right file.

## Single-operator networks

If one person runs all the starting validators, the network is not decentralized: that
person can finalize any block alone. Say so wherever the network is described, until
independent operators hold more than a third of the stake.
