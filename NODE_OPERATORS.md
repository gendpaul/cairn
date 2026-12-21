# Running a Cairn node

No public Cairn network is running yet. These steps are for test networks now, and for the main
network once one exists. The full guides are in [`docs/`](docs/README.md); this page is a short
map of them.

The program is `python -m proto.cairn_node` (Linux and macOS; on Windows, inside WSL).

## 1. Install

Follow [Install](docs/INSTALL.md):

- Python 3.12 and a virtual environment, then `pip install -r proto/requirements.txt`.
- **liboqs 0.17.0**, built once into the virtual environment with CMake. Cairn signs and verifies
  with it and refuses to start without it (or with an older version). The guide gives the exact
  commands and the commit to check.

## 2. Run a node

See [Running a node](docs/NODE.md).

```sh
python -m proto.cairn_node init ~/cairn-node network.json
python -m proto.cairn_node run ~/cairn-node
python -m proto.cairn_node status ~/cairn-node
```

- Get the **network file** from the network's official source. `init` prints its **chain ID**:
  compare it with the one the network publishes through a second channel.
- The node's own key names it on the network. It holds no funds.
- **Keep the computer's clock right** (automatic time sync). Blocks carry timestamps, and a node
  uses its clock to tell whether it has been away too long.
- **Pruned or archive.** A node is pruned by default: it keeps the weak-subjectivity window (21
  days in the main-network proposal) and drops older blocks. Set `"archive": true` in
  `config.json` to keep every block. New nodes sync from the first block, so seeds should be
  archive nodes.
- **Checkpoints.** A node that has been away longer than the unbonding period (21 days in the
  proposal) needs a recent checkpoint, `--checkpoint HEIGHT:BLOCKID`, from a source you trust.
  Without one it stops at the edge of the window and says why.
- **Minimum fee.** The node relays only transactions that pay at least `min_fee_per_byte` (25
  pebbles per byte by default, 96,500 pebbles for a standard transaction). This is the node's own
  policy, not a chain rule.
- **Upgrades.** A change to the chain rules or the network protocol must be installed by every
  validator together. See [Upgrades and emergencies](docs/UPGRADES.md).

## 3. Become a validator

See [Becoming a validator](docs/VALIDATOR.md).

- **The node holds only a consensus key.** Set it up with
  `init ~/cairn-validator network.json --validator <your address>`. It makes its own key.
- **The wallet stays offline.** The wallet that holds your CRN registers the node's key with
  `setkey` and then bonds with `bond`. It can run on another computer; the node never needs the
  wallet or its password. A compromised server can make you lose stake by double signing, but it
  cannot move your funds.
- You need at least the network's minimum bond (1,000 CRN by default), and the node must stay
  online: a validator that stops signing is jailed (no CRN is burned for downtime).
- **Double signing** burns 5 % of the validator's voting weight at once and bans its key for good.
  If many validators double-sign in the same period, each loses more, up to everything once a
  third of the stake is involved. **Never run two copies of a validator's folder or key.**

## 4. Wallets

- [Desktop wallet](docs/DESKTOP_WALLET.md): a window that runs its own node.
- [Command-line wallet](docs/WALLET.md).

Transaction fees go to the validator that proposes the block. On a test network, CRN has no
value.
