# Cairn (CRN)

Cairn is a proof-of-stake ledger with its own currency, CRN. Blocks are finalized by a
Tendermint-style Byzantine-fault-tolerant protocol: a block is final once validators holding more
than two thirds of the bonded stake have signed it. Every transaction, vote and node greeting is
signed with ML-DSA-44 (FIPS 204), a NIST post-quantum signature standard. Connections between
nodes use TLS 1.3 with an ML-KEM-768 (FIPS 203) encryption layer inside it. The supply is capped
at 100,000,000 CRN, and every node checks the cap on every block. Where a design choice was open,
Cairn follows Bitcoin: fees go to the block's producer, the minimum fee is each node's own
policy, blocks carry timestamps under Bitcoin's median-time-past rule, and there is no on-chain
governance and no admin key.

> **Status.** Pre-launch. No public network is running yet, and no main network date is set. The
> code has **not had an external security audit**. On a test network, CRN has no value, and a
> test-network balance gives no claim to CRN on any future main network.

## Where things are

| What | Where |
|---|---|
| Release code | [`proto/`](proto), release candidate 8 (`cairn-rc8`) |
| Whitepaper | [WHITEPAPER.md](WHITEPAPER.md), also as [HTML](whitepaper.html), [PDF](Cairn-Whitepaper.pdf) and [Word](Cairn-Whitepaper.docx) |
| Guides: install, wallets, nodes, validators, network files | [`docs/`](docs/README.md) |
| Proposed main-network parameters | [docs/MAINNET_PARAMETERS.md](docs/MAINNET_PARAMETERS.md) |
| How the rules change; emergencies | [docs/UPGRADES.md](docs/UPGRADES.md) |
| Security policy and how to report a vulnerability | [SECURITY.md](SECURITY.md) |
| Running a node or a validator, in short | [NODE_OPERATORS.md](NODE_OPERATORS.md) |

## Getting started

1. [Install](docs/INSTALL.md): Python 3.12, the pinned requirements, and **liboqs 0.17.0** built
   once into the virtual environment (Cairn signs with it and does not start without it). Linux
   and macOS; on Windows, inside WSL.
2. [Desktop wallet](docs/DESKTOP_WALLET.md) or [command-line wallet](docs/WALLET.md).
3. [Running a node](docs/NODE.md): pruned by default, archive on request; checkpoints for nodes
   that start late.
4. [Becoming a validator](docs/VALIDATOR.md): the node holds only a consensus key; the wallet that
   holds the stake stays offline.
5. [Network files](docs/NETWORK_FILE.md), for whoever publishes a network.

## Older material in this branch

`cairn/`, `scripts/`, `tests/`, `explorer/`, `launch/`, `LESSONS.md`, `SECURITY_REVIEW.md`,
`CROSS_MACHINE.md`, `CONTRIBUTING.md` and `dashboard.html` belong to the original 2026-09
prototype. It used a different design (stewardship scoring with square-root stake weighting,
Ed25519 signatures, on-chain voting) that the release code does not use. They are kept for
history; they do not describe the release code and are not supported. The prototype's
whitepaper is in this repository's history.

## License

MIT. See [LICENSE](LICENSE).
