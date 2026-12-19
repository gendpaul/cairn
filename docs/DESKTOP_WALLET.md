# Desktop wallet

The desktop wallet is a window for everyday use: see your balance, receive and send CRN,
stake, and follow your transactions. Run it with:

```
python -m proto.wallet_gui
```

It keeps everything in one folder, `~/.cairn-wallet` by default. To use another folder, give
it as an argument: `python -m proto.wallet_gui /path/to/folder`. You can't open the same
folder in two windows at once.

> Pre-release software on the development branch; not in any release, and not externally
> audited. On a test network, CRN has no value. Transactions are public.

## It runs its own node

Like Bitcoin's first wallet, the desktop wallet runs its own full node. It starts the node
when the window opens and stops it when the window closes. Your balance and history come from
this computer's own copy of the chain, checked block by block, not from someone else's
server.

The wallet's node:

- holds no account key;
- accepts connections only from this computer;
- connects out to the seeds in the network file.

The wallet reads the node's database read-only. It sends transactions to the node over the
node's encrypted, authenticated connection, pinned to the node's network and identity.

The node needs the same things as any node: see [Install](INSTALL.md) and
[Running a node](NODE.md). It runs on Linux and macOS. On Windows it runs inside WSL,
because the node program has not been ported to Windows itself.

The window uses Tkinter, which comes with most Python installations. On Ubuntu, install it
with `sudo apt install python3-tk`.

## First start: three steps

1. **Network.** Choose the network file published by the network you want to join.
2. **Wallet.** Create a new wallet with a password of at least 12 characters, or restore one
   from a backup file. A restored file is copied into the wallet folder, so the wallet keeps
   working after you remove the backup drive.
3. **Backup.** Save a copy of the wallet file somewhere else, such as a USB stick. The wallet
   checks the copy by opening it with your password, and you can't reach the main window
   until a checked backup exists.

There is no password reset. Anyone with the wallet file and the password can spend your CRN.
With only one of the two, nobody can, including you.

## What protects you

- **Encrypted key.** The key is encrypted with your password (scrypt with 128 MiB of memory,
  then AES-GCM). This is a stronger setting than the command-line wallet's. Both wallets read
  each other's files.
- **Password for every transaction.** The key is decrypted for that one signature only, and
  is checked against your address before it is used.
- **Checked before signing.** Every transaction is first run against the chain's own rules,
  after any of your transactions still waiting to be included. Mistakes such as too little
  balance, locked stake or a stake below the minimum are reported before anything is signed.
- **A review screen before sending.** It shows the full address in groups of eight
  characters, the amount, the fee, the total and the balance afterwards.
- **Typos are refused.** Addresses carry a checksum, so a mistyped address is rejected before
  the review screen; the chain refuses one too.
- **A check the first time you pay an address.** A correct address can still be the wrong
  one, for example copied from the wrong message. The first time this wallet pays an address,
  you must type 8 of its characters from wherever you got it before you can sign, even if
  other people have used that address. Which 8 is chosen at random each time, from the middle
  of the address, and marked with `[ ]` on the review screen. Pasting into that box is turned
  off. Being paid by an address does not count. The review screen shows whether, and when, you
  last paid it.
- **Look-alike addresses.** In *address poisoning*, a scammer makes an address that starts and
  ends like one you use, then sends you a tiny payment from it, hoping you will later copy it
  from your history. The wallet:
  - warns in red when an address you are paying resembles a different one in your history,
    and makes you type the check characters;
  - marks incoming payments under 0.001 CRN as a possible scam;
  - shows only the start of each address in History, so it cannot be copied from there.

  Nodes also refuse to pass on transfers of 0 CRN to someone else's address.
- **Transactions expire.** Each transaction is valid for about an hour of blocks (the review
  screen shows the block). If no block includes it by then, it can never be included, and
  History says so: you can send it again.
- **Only when synced.** Sending needs a running node that has caught up with the network.
- **Followed to the end.** A signed transaction is saved before it is sent, then followed
  until a finalized block includes it. If it isn't included, the wallet sends it again.
  *Cancel pending transactions* stops that, and your next transaction takes their place:
  only one of them can ever be included. A node may still hold a copy of a cancelled one, so
  until it expires it could still be included instead. History shows when it no longer can:
  when it expires, or when another transaction takes its place. Give the new one at least the
  same fee: nodes keep a waiting transaction rather than one with a lower fee, until it is
  included, expires, or is dropped after 30 minutes.
- **Exact amounts.** Amounts are whole pebbles throughout. You type CRN with up to 8 decimal
  places, and commas are refused, because a comma is a decimal point in many countries.

## Tabs

- **Overview:** your address with a Copy button; the available, staked, locked and unstaking
  amounts; whether the balances are final.
- **Send:** paste the address, enter the amount, then Review. The fee starts at your node's
  minimum (0.000965 CRN by default; see [Node: minimum fee](NODE.md#minimum-fee)). You may raise
  it, not lower it: your node does not pass on a transaction that pays less.
- **Staking:** your validator status, any stake lock and what you can unstake now, plus
  stake, unstake and unjail. See [Becoming a validator](VALIDATOR.md).
- **History:** payments sent and received, with their status (pending, in a block, finalized,
  replaced, cancelled) and block height.
- **Node:** network, node identity, height, connections, start and stop, and the node's log.

## Files in the wallet folder

| File | What it is |
|---|---|
| `wallet.json` | your encrypted wallet file (the same format as the command-line wallet's) |
| `settings.json` | where the wallet file is, and whether a checked backup exists |
| `node/` | the wallet's node: its settings, network file, chain database and `node.log` |
| `history-….json` | your transaction history and pending transactions for one network |
| `wallet.log` | details of unexpected errors |
