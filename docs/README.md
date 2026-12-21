# Cairn documentation

> **Status, 2026-12-17.** Cairn is pre-launch. No public network is running. These guides
> describe the node program, wallet and faucet on the development branch `phase10-admission`.
> They are **not yet in a release**: the latest release, RC3 (tag `rc3-phase10`), has no node
> program, and its wallet cannot reach encrypted nodes. Every command here was run in the test
> suites listed at the end. There has been **no external security audit**.
>
> On a test network, CRN has **no value**. A test-network balance gives no claim to CRN on
> any future main network. Transactions are public.

| Guide | For |
|---|---|
| [Install](INSTALL.md) | everyone: what to install and how to check it works |
| [Desktop wallet](DESKTOP_WALLET.md) | the wallet with a window: balance, send, stake, history; runs its own node |
| [Wallet](WALLET.md) | the command-line wallet: creating a wallet, checking a balance, sending CRN |
| [Running a node](NODE.md) | keeping a copy of the chain and connecting to a network |
| [Becoming a validator](VALIDATOR.md) | staking CRN to help produce and finalize blocks |
| [Faucet](FAUCET.md) | operators of a test-network faucet |
| [Network files](NETWORK_FILE.md) | whoever publishes a network |
| [Main network parameters](MAINNET_PARAMETERS.md) | the proposed values for a main network, and why |
| [Upgrades and emergencies](UPGRADES.md) | how the rules change, and what happens when something goes wrong |

## What Cairn is, in one paragraph

Cairn is a proof-of-stake blockchain. Validators lock up ("bond") CRN and take turns
proposing blocks; a block is final once validators holding more than two thirds of the
staked CRN have signed it. A final block cannot be reversed as long as less than one third of
the staked CRN is held by validators that break the rules. Every transaction, vote and
connection greeting is signed with ML-DSA-44, a post-quantum signature scheme standardized by
NIST (FIPS 204). Connections between nodes, and from the wallet to a node, are encrypted twice:
by TLS 1.3, whose key exchange is classical, and inside it by keys from an ML-KEM-768 exchange
(FIPS 203, post-quantum). To read recorded traffic, someone must break both. This inner
layer is Cairn's own protocol code and has not had an external review. There is no mining:
new CRN is paid to the validator that proposes each block, within a hard cap of
100,000,000 CRN.

## Tests behind these guides

| Guide | Tests (`python -m proto.<name>`) |
|---|---|
| Desktop wallet | `test_wallet_core` (including a live network the wallet's own node joins), `test_wallet_gui` (the window, driven end to end on a live network) |
| Wallet | `test_wallet`, `test_wallet_tls`, `test_addresses` (checksummed addresses, older files) |
| Node | `test_crypto_backend` (signature library: liboqs, cross-checks, NIST vectors), `test_cairn_node` (five node processes over TLS), `test_sync_parallel` (catching up from several peers, compressed history), `test_apply_speed` (same roots, one save per reply), `test_mempool` (waiting transactions: replays, limits), `test_attack_classes` (inputs from the review against past crypto exploits), `test_pq_transport` (the post-quantum connection layer) |
| Validator | `test_wallet` (live bond and unbond), `test_admission`, `test_slashing`, `test_locks` (stake locks) |
| Faucet | `test_faucet` (including a live four-validator network) |
