# Wallet

This guide covers the command-line wallet, `python -m proto.wallet`. For a window, see the
[Desktop wallet](DESKTOP_WALLET.md). The command-line wallet keeps your key in an
encrypted file (a *keystore*), signs transactions with ML-DSA-44, and sends them to a node
over an encrypted, authenticated connection.

It reads balances from a **node running on the same computer**, so for anything beyond
creating a key you need a node: see [Running a node](NODE.md). There is no remote balance
service yet.

> Amounts and fees are always in **pebbles**: 1 CRN = 100,000,000 pebbles.
> On a test network, CRN has no value. Transactions are public.

## Create a wallet

```sh
python -m proto.wallet new my-wallet.json
```

It asks for a password twice (at least 12 characters) and prints your address: `crn1`
followed by 61 small letters and digits, 65 characters in all (for example `crn1qqq…`).

- The key is encrypted with scrypt (N = 2^17, r = 8, p = 1, 128 MiB) and AES-256-GCM. Files
  written before 2026-12-19 use N = 2^14 and still open.
- The file is readable by your user only, and is written completely or not at all.
- When the key is unlocked, the wallet checks that it belongs to the address in the file, so an
  edited file is refused rather than used.
- **There is no recovery phrase and no password reset.** If you lose the file or forget the
  password, the CRN in that address is gone. Make a backup (below) and keep the password
  somewhere safe.
- **Addresses carry a checksum** (Bech32m, the format of Bitcoin's newest addresses). Any
  change to up to 4 characters is always detected, so the wallet refuses a mistyped address,
  and so does the chain itself. A checksum cannot tell you whether a correct address is the
  *right* one, though: still copy and paste, and check where the address came from.
- Addresses written before 2026-12-18 (`crn10001` followed by 64 characters `0-9 a-f`) have no
  checksum and are no longer accepted. Wallet files from then still open, and show the
  account's new address.
- **One signature scheme.** Like Bitcoin, the chain accepts one signature scheme: ML-DSA-44.
  Both wallets create only ML-DSA-44 keys. An address also records its scheme, and the wallet
  refuses to send to an address of another scheme (the chain would refuse it too: nobody could
  spend those coins). A wallet file holding a key of another scheme does not open.

Show the address again, and check the file is consistent:

```sh
python -m proto.wallet address my-wallet.json
```

## Back up, and check the password

```sh
python -m proto.wallet backup my-wallet.json my-wallet.backup.json   # still encrypted
python -m proto.wallet recover my-wallet.json                         # asks for the password
```

`recover` only confirms that the password opens the key; it never shows the key. `backup`
never overwrites an existing file. Keep backups outside any project or shared folder (and
never in a folder that is synced or published, such as a git repository).

## Check a balance

Point the wallet at your node's folder (or directly at its `chain.db` file):

```sh
python -m proto.wallet balance my-wallet.json ~/cairn-node
```

It shows the balance at the latest block, the account's nonce (number of transactions sent)
and stake, and whether the latest block is final yet. A balance that includes blocks that are
not yet final can still change; once final, it cannot.

## Get test CRN

On a test network, use the faucet on the Cairn website: paste your address and request a
grant. Grants are small, for trying Cairn out. No main network exists yet.

## Send CRN

```sh
python -m proto.wallet send my-wallet.json ~/cairn-node <to-address> <amount> <fee>
```

Example: send 2.5 CRN with the minimum fee:

```sh
python -m proto.wallet send my-wallet.json ~/cairn-node crn1qqq… 250000000 min
```

`min` is the default minimum fee that nodes pass on: 96,500 pebbles (0.000965 CRN) for a
standard transaction. You may pay more; a validator fills its blocks highest fee first.

What happens:

1. The wallet checks the transaction against your node's copy of the chain, using the chain's
   own rules. A mistake (not enough balance, for example) is reported **before** anything is
   signed, and costs nothing.
2. It asks for your password and signs. On networks with on-chain validator admission (all
   networks the node program runs), the signature names the chain, so the transaction is
   invalid on any other chain.
3. It connects to your node over TLS 1.3, and the node proves its identity with an ML-DSA
   signature that covers this connection. The same greeting sets up a second, post-quantum
   layer of encryption (ML-KEM-768) inside TLS. The wallet sends only after that proof, and
   only if the node is on the network and has the identity recorded in your node folder.
   Wallet and node must both have this layer (see "Upgrading: post-quantum transport" in
   [NODE.md](NODE.md)).
4. Your node relays the transaction to the validators.

The wallet then says `delivered`. That means your node accepted the connection, **not** that
the transaction is in a block yet. Check with `balance` after a few blocks: the nonce goes up
by one when it is included.

Fees go to the validator that proposes the block. Each node sets a minimum fee (see
[Node: minimum fee](NODE.md#minimum-fee)) and announces it when the wallet connects. If your fee
is below it, the wallet says so and sends nothing.

### Expiry

Every transaction is valid only until a block height written into it and covered by your
signature. The wallet sets it about an hour of blocks ahead and prints it. If no block includes
the transaction by then, it can never be included: send it again (with the same nonce, so at
most one of the two can count). Without a limit, a signed transaction that never got in stays
valid, and anyone holding a copy could submit it later.

`--expires N` makes it valid for the next N blocks instead. `--expires 0` means no limit: not
recommended.

### Sending through another node

Add the node's address and port after the fee. Then name the network and, if you know it, the
node's identity, so the wallet refuses anything else:

```sh
python -m proto.wallet send my-wallet.json ~/cairn-node <to> <amount> <fee> 203.0.113.5 7200 \
    --net cairn-testnet-1 --node-id crn1qqq…
```

| Option | Meaning |
|---|---|
| `--net NAME` | send only if the node is on this network |
| `--node-id crn1…` | send only if the node proves this identity (small or capital letters; a malformed one is refused before connecting) |
| `--plain` | unencrypted connection without any identity or chain check, for test nodes run without TLS only. Refused for a node on another machine when the chain has a chain ID (every network the node program runs); always prints a warning |

Without `--net` and `--node-id` the wallet accepts the node's network and identity and prints
them. When you give a node folder and no address, both are filled in from that folder (the
identity from its `status.json`, written once the node has run).

**Without an identity, any node at that address is accepted.** It receives your signed
transaction. It cannot change it or send it to another chain, but it could drop it. The wallet
then says `NOTE: the node's identity was not checked`. Give `--node-id` when the node is not
yours, or not on your machine.

The wallet greets nodes with a throwaway key made for that one connection, never with your
account key.

## Proof of an account's state

```sh
python -m proto.wallet receipt my-wallet.json ~/cairn-node receipt.json
```

writes a Merkle proof of your account's entry against the state root at the latest block.

## Staking

`bond`, `unbond`, `unjail`, `setkey` and `stake` are covered in [Becoming a validator](VALIDATOR.md).

## Scripts

For automation only, the password can be given in the environment variable
`CAIRN_WALLET_PW`. Other programs running as the same user can read it; do not use it on a
shared machine.
