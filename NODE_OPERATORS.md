# Running a Cairn node

Welcome. Running a node helps secure the network and lets you become a steward and
earn rewards. This guide takes you from nothing to a running node in a few minutes.

There are two ways to participate:

- **Validate** — run a node that syncs, checks every block, and relays to peers.
  No key needed. This alone strengthens the network.
- **Steward** — run a node that also holds a steward key, so once that key is staked
  and attested it produces blocks and earns the block subsidy plus a share of fees.

## 1. Requirements

- Python 3.11+
- One dependency:

```bash
pip install -r requirements.txt
```

You also need the network's **`genesis.json`** (published by the project) and the URL
of at least one **seed peer** to sync from. Everyone on the network starts from the
same genesis — its hash is the network id, which you can verify.

## 2. Join the network (validating node)

One command:

```bash
python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000
```

That's it — the node starts, syncs from the seed, validates everything, and serves a
live explorer at <http://localhost:9000>. It rejects anything invalid on its own; it
never trusts a peer.

To let other machines connect to you (so you can be someone else's seed), bind to all
interfaces and open the port in your firewall:

```bash
python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000 \
      --host 0.0.0.0 --port 9000
```

Match `--slot` to the network's block time if it isn't the default.

## 3. Become a steward

To produce blocks and earn, you need a steward key that is **staked** and **attested**.

**a. Generate a key** (or use `--key <PRIVATE_KEY>` if you already have one):

```bash
python scripts/join.py --genesis genesis.json --peers http://SEED_IP:9000 --new
```

This prints and saves a fresh steward address to `node_key.SECRET.json`. **Keep that
file secret.**

**b. Get CRN into that address.** On a test network a seed runs a faucet; on mainnet you
acquire CRN by receiving a transfer or earning it. Point the wallet at your node and, on
a testnet, request a grant:

```bash
export CAIRN_NODE=http://localhost:9000
python -m cairn.wallet fund <YOUR_ADDRESS>      # testnet faucet grant
python -m cairn.wallet balance <YOUR_ADDRESS>
```

**c. Stake it.** Staking bonds CRN and registers you as a would-be steward. You need
at least the network's minimum stake:

```bash
python -m cairn.wallet stake <YOUR_PRIVATE_KEY> <AMOUNT_CRN> <FEE_CRN> <NONCE>
```

(Transactions are automatically bound to the network's chain-id, so they can't be
replayed on another network.)

**d. Get attested.** Anti-whale weighting only works if stewards are distinct real
participants, so your address must be vouched for by the network's trusted attesters
(a proof-of-personhood step). Until you have enough attestations your personhood — and
therefore your block-building weight — is zero. On a **testnet**, the seed will attest
you on request:

```bash
python -m cairn.wallet attest <YOUR_ADDRESS>
```

On **mainnet** this is a real proof-of-personhood step, not a node handing out
attestations — how to request it depends on the network's attester set; see the
community docs.

Once staked **and** attested, your node begins producing blocks whenever the protocol
elects you, and you earn the subsidy plus your share of the commons dividend. Your
weight follows √(stake) and is capped at 30%, so you can't dominate — and neither can
anyone else.

## 4. Watch your node

- Explorer: open `http://localhost:<port>` in a browser.
- Health / height / finality: `curl http://localhost:<port>/health`
- Your balance and stake: `python -m cairn.wallet balance <YOUR_ADDRESS>`

## Running a public testnet seed

If you're bootstrapping the network (or want to help others onboard), run a **seed**.
One command starts a node that produces + finalizes blocks, hands out test CRN, and
attests newcomers — everything a first-time joiner needs:

```bash
python scripts/run_seed.py --host 0.0.0.0 --port 9000
```

It reads `launch/genesis.json` and `launch/keys.SECRET.json` (from
`scripts/make_genesis.py`) and holds the founding-steward, community-pool, and attester
keys so a single box can run the whole testnet. Then publish `genesis.json` and tell
people to `join.py --peers http://YOUR_PUBLIC_IP:9000`.

> ⚠ **Testnet only.** A seed concentrates the founding, funding, and attester keys on one
> machine — fine for a valueless testnet you bootstrap yourself, never for a network
> securing real value. On mainnet these keys live on separate secured machines and
> attestations come from a real proof-of-personhood source, not a node handing them out.

## 5. Leaving

To stop stewarding, unstake. Funds enter an **unbonding period** before they become
spendable (and remain slashable during it, so misbehaviour can't be dodged by exiting):

```bash
python -m cairn.wallet unstake <YOUR_PRIVATE_KEY> <AMOUNT_CRN> <FEE_CRN> <NONCE>
```

## Security

- **`node_key.SECRET.json` and any private key are yours alone.** Anyone with them
  controls your funds and your steward. Never share or commit them.
- The transport has rate limiting, size caps, and a network-id check, but no TLS by
  default. On an untrusted network, restrict callers with an allowlist or put it
  behind TLS (see `CROSS_MACHINE.md`).
- This is young software. Do not stake value you can't afford to lose while the
  network is still being battle-tested.
