# Faucet (test networks)

The faucet gives a small, fixed grant of test CRN to anyone who asks, so people can try the
wallet without needing someone to send them coins. It is for **test networks only**: test CRN
has no value, and grants are deliberately too small to become a validator with.

This guide is for whoever runs the faucet. People requesting CRN use the page on the website.

## How it works

- The faucet is a small HTTP service, `python -m proto.faucet`, separate from the website and
  from the node. The website is static pages and never holds a key.
- It owns an ordinary account (a wallet keystore) that is funded like any other. Each grant is
  a normal signed transfer from that account, sent to the faucet's own node over the wallet's
  encrypted, authenticated connection.
- **Spam guard.** Before each request the visitor's browser must find a number such that
  SHA-256(puzzle `:` address `:` number) starts with a set number of zero bits (18 by default:
  a few seconds). The puzzle is tied to the address, expires after 5 minutes, and is accepted
  once. It makes automated requests cost something without a third-party CAPTCHA. It does not
  create or earn CRN.
- **Limits:** one grant per address and per requester per day (a requester is one IPv4 address
  or one IPv6 /64), a maximum per hour, and a stop when the balance runs low. The limits are
  saved to a file, so restarting does not reset them.
- It keeps **no access log**. The limit file holds addresses and IP addresses for one day.

## Set it up

1. Run a [node](NODE.md) for the faucet, on the same machine.
2. Create the faucet's wallet and fund it:

   ```sh
   python -m proto.wallet new faucet-wallet.json
   ```

3. Write `faucet.json`:

   ```json
   {
     "keystore": "faucet-wallet.json",
     "node_db": "/home/cairn/cairn-node/chain.db",
     "node": ["127.0.0.1", 7200],
     "net": "cairn-testnet-1",
     "node_id": "crn1qqq…",
     "listen": ["127.0.0.1", 8780],
     "allow_origin": "https://your-site.example",
     "grant": 1000000000,
     "fee": "min",
     "pow_bits": 18,
     "per_address_s": 86400,
     "per_ip_s": 86400,
     "per_hour": 60,
     "reserve": 0,
     "state": "faucet.state.json",
     "trust_proxy": true
   }
   ```

   | Field | Meaning |
   |---|---|
   | `node_db` | the faucet node's `chain.db` (read only) |
   | `node`, `net`, `node_id` | where grants are sent, and the network and identity that node must prove (`status` shows the identity). Without `node_id` (null) any node answering at `node` is accepted: it receives the signed grants and could drop them, though not change them. The faucet warns at start; set it unless the node is on the same machine. Capitals are lowered; an invalid address is refused at start |
   | `listen` | where the HTTP service listens |
   | `allow_origin` | the website's origin; only pages from it may call the faucet |
   | `grant`, `fee` | pebbles per grant, and the fee on each: `"min"` (the default) pays the default minimum fee nodes pass on (see [Node: minimum fee](NODE.md#minimum-fee)) |
   | `pow_bits` | puzzle difficulty; each extra bit doubles the visitor's work |
   | `per_address_s`, `per_ip_s`, `per_hour` | the limits |
   | `reserve` | pebbles the faucet never gives away |
   | `trust_proxy` | read the visitor's IP from `X-Forwarded-For`; set only behind your own reverse proxy |

4. Start it:

   ```sh
   CAIRN_FAUCET_PW='…' python -m proto.faucet faucet.json
   ```

   (or let it ask for the password).

## Put it behind HTTPS

The faucet speaks plain HTTP. Browsers block plain-HTTP requests from an HTTPS website, so
serve it through a reverse proxy with a certificate (Caddy, nginx), listen on `127.0.0.1`
only, and set `trust_proxy: true` so limits apply per visitor rather than to the proxy.
Example Caddyfile:

```
faucet.your-site.example {
    reverse_proxy /faucet/* 127.0.0.1:8780
}
```

Then build the website with `NEXT_PUBLIC_FAUCET_URL=https://faucet.your-site.example`. Until
that is set, the faucet page says the faucet is offline.

## API

| Request | Answer |
|---|---|
| `GET /faucet/info` | network, grant, puzzle difficulty, limits, whether grants are available |
| `POST /faucet/challenge` | `{"challenge", "bits", "expires"}` |
| `POST /faucet/claim` with `{"address", "challenge", "solution"}` | `200` sent; `400` bad request or puzzle; `429` limited (with `Retry-After`); `503` empty or node unreachable |

## Operating notes

- Grants not taken by the chain within 30 seconds are sent again, in order.
- A grant that fails to send is not counted against the visitor's limits.
- The faucet's key is decrypted in memory while it runs. Fund the faucet account with what
  you are prepared to lose if the machine is compromised.
