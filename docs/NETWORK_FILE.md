# Network files

Every node of a network starts from the same **network file**. It fixes the network's name,
its starting balances and stakes, its validator-admission rules, and where new nodes first
connect. Whoever launches a network publishes it; node operators pass it to
`cairn_node init`.

## Format

```json
{
  "network": "cairn-testnet-1",
  "tag": "1",
  "chain_id": "…",
  "block_interval": 1.0,
  "alloc": [
    ["crn1qqq…", 100000000000, 1000000],
    ["crn1qqq…", 0, 1000000],
    ["crn1qqq…", 0, 100000000000000, {"amount": 100000000000000, "cliff": 31557600, "end": 126230400}]
  ],
  "admission": {
    "epoch": 100, "delay": 2, "min_bond": 100000000000, "max_validators": 100, "unbond_delay": 300
  },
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
| `network` | the network's name. Nodes on different names cannot connect (it is part of the TLS setup and of every connection greeting) |
| `tag` | distinguishes relaunches of otherwise identical files; it changes the chain ID |
| `chain_id` | the ID the starting state produces. Required: `init` refuses a file without it, or one whose contents produce a different ID |
| `block_interval` | target seconds between blocks |
| `alloc` | starting accounts: `[address, balance, stake]` in pebbles, optionally with a stake lock as a fourth element (below). Accounts with stake form the first validator set |
| `admission` | validator-admission parameters (any field of `AdmissionParams` in `proto/admission.py`; omitted fields take the defaults listed in [Becoming a validator](VALIDATOR.md#defaults)) |
| `seeds` | nodes new nodes connect to first; `id` is the node's identity, and a node refuses a seed that cannot prove it |
| `checkpoints` | optional `[height, "block id"]` pairs that nodes treat as final: a node refuses a chain with another block at one of these heights ([Checkpoints](NODE.md#checkpoints-and-the-weak-subjectivity-period)). The block ID is 64 lowercase hex characters, as `latest_block` in a node's `status` shows it |

### Stake locks

The optional fourth element of an `alloc` entry locks that account's starting stake:
`{"amount": pebbles, "cliff": height, "end": height}`. Nothing is released through the `cliff`
height; from there to `end` the lock releases evenly per block; from `end` on, nothing is
locked. See [Becoming a validator](VALIDATOR.md#locked-stake) for what a lock does and does
not restrict. The amount cannot exceed the account's starting stake.

Heights, not dates, define a lock. To turn years into heights, divide by the network's
`block_interval`: one year (365.25 days) is 31,557,600 seconds, so at one block per second a
1-year cliff is height 31,557,600 and a 4-year end is height 126,230,400 (1 year locked, then
released over 3 years). A height never comes faster than `block_interval` per block, so a lock
lasts **at least** the stated time; if blocks run slower, it lasts longer.

Rules checked when the file is loaded:

- Every address (in `alloc` and the seeds' `id`) must be a valid checksummed address; a typo
  is refused, with the reason.

- `admission` is required. The node program runs only networks with on-chain validator
  admission.
- The parameters must be consistent, for example `unbond_delay ≥ epoch + delay +
  evidence_max_age`, so stake cannot leave before misbehaviour can still be punished.
- The total of balances and stakes must not exceed the 100,000,000 CRN cap.
- Each checkpoint must be a height of 1 or more and a 64-character lowercase hex block ID, and
  one height may not name two blocks.

## Publishing a network

1. Write the file without `chain_id`.
2. Compute the ID and add it:

   ```sh
   python -m proto.cairn_node network-id network.json
   ```

3. Start the first validators from it (`init --key …`, then `run`), add their addresses,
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
