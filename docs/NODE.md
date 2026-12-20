# Running a node

A node keeps a full copy of the chain and checks every block with the chain's own rules. It
relays transactions, serves history to nodes that are catching up, and gives your wallet
something to read and send through. If its key has stake in the validator set, it also votes
and proposes blocks: see [Becoming a validator](VALIDATOR.md).

The program is `python -m proto.cairn_node`. It needs the [install steps](INSTALL.md) and a
**network file** published by the network you are joining. No public network file exists yet.

## 1. Set up a node folder

```sh
python -m proto.cairn_node init ~/cairn-node network.json
```

This creates `~/cairn-node` (readable only by you) with:

| File | What it is |
|---|---|
| `network.json` | a copy of the network file |
| `config.json` | listening address, port, disk thresholds, minimum fee |
| `node.key` | the node's identity key (secret; mode 0600) |
| `tls.cert`, `tls.key` | the node's TLS certificate and key (`tls.key` is secret) |

and prints the node's identity (`crn1qqq…`). Options:

| Option | Default | Meaning |
|---|---|---|
| `--port N` | 7200 | TCP port to listen on |
| `--host ADDR` | 0.0.0.0 | address to listen on (`127.0.0.1` = this computer only) |
| `--advertise HOST` | none | public IP or DNS name other nodes should use to reach you |
| `--key FILE` | new key | a wallet keystore, to run as a validator ([details](VALIDATOR.md)) |
| `--local` | off | accept private and local addresses from other nodes, and count each local address as a separate peer group (single-machine and LAN tests only) |

A node without `--key` gets a new identity key. It holds no funds and only names the node on
the network. `init` refuses to touch a folder that is already a node folder.

`init` also checks the network file. The file must state its `chain_id`, and the file's
contents must produce that ID; otherwise `init` refuses, because the file was altered or is
incomplete. `init` prints the chain ID: **compare it with the one the network publishes**
(on its website, for example). The file sets everyone's starting balances and the rules, so a
substituted file means a different chain. The desktop wallet shows the chain ID during setup
and on its Node tab.

## 2. Open the port

To accept connections from other nodes, allow incoming TCP on the port (7200 by default) in
your firewall and, at home, forward it on your router. A node that cannot accept connections
still works: it connects out to others.

## 3. Run it

```sh
python -m proto.cairn_node run ~/cairn-node
```

On start it:

1. checks free disk space, then opens the chain, creating the starting state from the
   network file the first time;
2. checks the chain's ID against the network file, and **refuses to start** if they differ
   (wrong network file, or a folder from another network);
3. connects to the network's seed nodes over TLS 1.3, proves its identity with its ML-DSA
   key, agrees on extra post-quantum encryption keys (ML-KEM-768; see "Upgrading:
   post-quantum transport"), finds more peers through them, and catches up. While catching up it accepts only
   blocks carrying a valid finality certificate from the validators.

   It asks up to four peers at once for different ranges of blocks and applies them strictly
   in height order. If a peer is down, busy, slow or sends a block that fails its checks,
   that range is asked of another peer. History is sent compressed (about half the size).
   Each reply's blocks are saved together in one write; if the node stops part way, it keeps
   every block saved before that and fetches the rest again.
   On a node set up with `--local`, peers on the same machine or local network count as
   separate, so it can find more than one of them.

It prints a line every minute:

```
2026-12-17T23:50:00Z height 1834 (final 1832) peers 9 full node
```

and stops cleanly on Ctrl+C or `SIGTERM`. Exit codes: `0` stopped normally, `1` could not
start (the message says why), `4` stopped because disk space ran low.

## 4. Check on it

```sh
python -m proto.cairn_node status ~/cairn-node
```

shows whether it is running, its height and finalized height, the best height seen among
peers, whether it is catching up, its peers, and whether it is a validator. The node updates
`status.json` in its folder every 5 seconds.

## Keeping it running

The node runs in the foreground. On Linux, a systemd service keeps it running and restarts it
after a crash. Example `/etc/systemd/system/cairn-node.service` (adjust user and paths):

```ini
[Unit]
Description=Cairn node
After=network-online.target
Wants=network-online.target

[Service]
User=cairn
WorkingDirectory=/home/cairn/cairn
ExecStart=/home/cairn/cairn/.venv/bin/python -m proto.cairn_node run /home/cairn/cairn-node
Restart=on-failure
RestartSec=10
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now cairn-node
journalctl -u cairn-node -f          # its log
```

On macOS, run it in a terminal you leave open, or under `tmux`.

## Disk space

`config.json` holds two thresholds, in GB of free space on the node folder's disk:

- `disk_warn_gb` (10): the node warns.
- `disk_critical_gb` (2): the node stops signing, shuts down cleanly and leaves a marker.

After such a stop it starts again only once free space is back above twice the stop level
and the stored chain re-verifies. Free some space, then start it again.

## Updating

Stop the node, update the code (`git pull`, or check out the new release), reinstall
requirements if they changed, and start it again. The chain and keys stay in the node folder.

## Backups and moving

- Back up `node.key` (or `node.keystore.json` for a validator). The chain itself can always be
  downloaded again from the network.
- **Never run two copies of the same node folder** at the same time. For a validator this
  signs two different votes for one block, which the chain punishes by burning stake and
  banning the key permanently (see [Becoming a validator](VALIDATOR.md#penalties)). To move a
  node, stop it first, then copy the whole folder.

## Using it with the wallet

Give the wallet the node folder:

```sh
python -m proto.wallet balance my-wallet.json ~/cairn-node
python -m proto.wallet send my-wallet.json ~/cairn-node <to> <amount> <fee>
```

The wallet reads this node's copy of the chain and sends through this node, requiring its
network and identity. See [Wallet](WALLET.md).

## Waiting transactions

A node keeps transactions that are not in a block yet only if they can be included soon. It
refuses, and does not pass on, a transaction:

- whose number (nonce) the account has already used;
- whose nonce is more than 64 ahead of the account's last used one;
- that the account cannot pay, together with its other waiting transactions (amount plus fee);
- that costs nothing (amount and fee both 0) from an account that holds nothing;
- that pays less than the node's minimum fee (below);
- that has expired (its signed "valid until" block has passed);
- that transfers 0 CRN to someone else's address: such transfers only serve address poisoning
  (a transfer to the sender's own address is still accepted).

### Minimum fee

A node passes on and includes only transactions that pay at least `min_fee_per_byte` pebbles per
byte, set in `config.json`. The default is **25**. The bytes counted are the public key, the
signature and 128 for the other fields: 3,860 bytes for a standard (ML-DSA-44) transaction, so
the default minimum is **96,500 pebbles (0.000965 CRN)**. A node set up before this setting
existed uses the default.

This is each node's own policy, not a chain rule: a block that holds a cheaper transaction is
still valid, and an operator may set any amount, including 0. A node tells wallets its minimum
when they connect, and `status` shows it. It exists so that filling blocks costs something:
spam that fills every block of a network with 5-second blocks costs about 3,300 CRN a day at the
default. The amount is a testnet value, to be reviewed before any mainnet.

It keeps at most 10,000 waiting transactions. When full, a new one gets in only by paying a higher
fee than the cheapest one waiting at the end of another account's queue. A waiting transaction is
dropped after 30 minutes; the wallet sends it again. A transaction with the same nonce as a waiting
one replaces it if its fee is at least as high, at most three times.

A validator fills its blocks by fee, highest first, then in order of arrival. One account gets at
most an eighth of a block (25 transactions), so a few accounts cannot fill every block.

## Upgrading: re-proposals and block proposers

When a validator proposes a block again in a later round, it attaches proof that more than
two-thirds of validators already backed it, and its signature now covers that proof. A new
block must also name the validator that signed its proposal as its proposer (who receives the
block reward and fees). Nodes refuse proposals that break either rule. Older nodes cannot check
the new signatures, so every validator of a network must upgrade together.

## Upgrading: validator exits and full sets

Unbonds may now lower the validator set's stake by less than a third per epoch; beyond that
the chain refuses them until the next epoch. When the set is full, a newcomer that outbids
its smallest member now takes that member's place only if the entry cap still holds (before,
outbid members were dropped even when the newcomers were then refused, which could shrink the
set). Both are chain rules: nodes from before them would compute a different validator set or
accept a different block, so every validator of a network must upgrade together. The code's
default minimum bond is now 1,000 CRN; networks that set `min_bond` in their network file are
unaffected by that.

## Upgrading: transaction expiry

Transactions may carry a "valid until" block height, and a block that includes one after that
height is invalid. This is a chain rule. A node from before it cannot read such a transaction,
and stops following the chain at the first block that has one. Every validator of a network
must upgrade **before** wallets that set expiry are used on it. Transactions without expiry are
encoded exactly as before.

## Upgrading: post-quantum transport

Connections now carry a second layer of encryption inside TLS 1.3. In the greeting, the
dialing side sends a fresh ML-KEM-768 public key (FIPS 203) and the other side answers with a
ciphertext. Both are covered by the two sides' ML-DSA signatures, together with the network,
both nonces, both identity keys and the server's TLS certificate. Keys for each direction are
derived from the ML-KEM secret and the whole greeting (HKDF-SHA256). Every later message is
sealed with ChaCha20-Poly1305 (the cipher of Bitcoin's BIP324 transport) and a message
counter. A message that fails its check, arrives twice or out of order closes the
connection. A connection that has sent 2^32 messages or 2^40 bytes one way is closed, and the
node dials again with new keys.

Why: TLS 1.3 here uses a classical key exchange. Someone who records traffic today could read
it once a large quantum computer exists. With this layer they must also break ML-KEM-768.
Bitcoin's BIP324 transport is classical; this goes beyond it.

The greeting version is now 2. It is not optional: a node refuses a version-1 peer (its
`hs_wrong_version` counter goes up), and a version-1 node refuses this one. Because the
version and the key exchange are signed, nobody between two peers can remove the layer.
Every node of a network must upgrade together. **Wallets and faucets too**: a wallet from
before this change cannot send to an upgraded node, and an upgraded wallet says that an old
node "runs older software without the post-quantum connection layer". Chain data, the
network file, transactions and blocks are unchanged.

Limits:

- Pinned mode (fixed certificate lists, used only by test and soak tools; `cairn_node` never
  uses it) does not have this layer.
- ML-KEM-768 comes from OpenSSL through the `cryptography` package (`pqcrypto` if that build
  lacks it). The greeting and message layer around it are Cairn's own code. They have tests,
  but no external review yet.
- Keys are not changed during a connection. Keys in memory are not wiped (Python cannot
  guarantee it).
- The cost is about 1 ms more per connection (ML-DSA signing still takes most of the
  greeting) and about 1 ms per megabyte sent and received.

## What a node does not do yet

- There is no remote API: other programs read a node only through its folder.
- Peer limits, ban scores and sync budgets are built in and not yet configurable.
