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
    ["crn10001…", 100000000000, 1000000],
    ["crn10001…", 0, 1000000]
  ],
  "admission": {
    "epoch": 100, "delay": 2, "min_bond": 100, "max_validators": 100, "unbond_delay": 300
  },
  "seeds": [
    {"host": "203.0.113.5", "port": 7200, "id": "crn10001…"}
  ]
}
```

| Field | Meaning |
|---|---|
| `network` | the network's name. Nodes on different names cannot connect (it is part of the TLS setup and of every connection greeting) |
| `tag` | distinguishes relaunches of otherwise identical files; it changes the chain ID |
| `chain_id` | the ID the starting state produces; nodes refuse a chain with a different ID |
| `block_interval` | target seconds between blocks |
| `alloc` | starting accounts: `[address, balance, stake]` in pebbles. Accounts with stake form the first validator set |
| `admission` | validator-admission parameters (any field of `AdmissionParams` in `proto/admission.py`; omitted fields take the defaults listed in [Becoming a validator](VALIDATOR.md#defaults)) |
| `seeds` | nodes new nodes connect to first; `id` is the node's identity |

Rules checked when the file is loaded:

- `admission` is required. The node program runs only networks with on-chain validator
  admission.
- The parameters must be consistent, for example `unbond_delay ≥ epoch + delay +
  evidence_max_age`, so stake cannot leave before misbehaviour can still be punished.
- The total of balances and stakes must not exceed the 100,000,000 CRN cap.

## Publishing a network

1. Write the file without `chain_id`.
2. Compute the ID and add it:

   ```sh
   python -m proto.cairn_node network-id network.json
   ```

3. Start the first validators from it (`init --key …`, then `run`), add their addresses,
   ports and identities as `seeds`, and publish the file. Adding seeds does not change the
   chain ID.

Publish the chain ID through a second channel too (the website, for example), so operators
can check they received the right file.

## Single-operator networks

If one person runs all the starting validators, the network is not decentralized: that
person can finalize any block alone. Say so wherever the network is described, until
independent operators hold more than a third of the stake.
