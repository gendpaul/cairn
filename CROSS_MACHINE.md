# Testing Cairn across two machines

You can run real peer-to-peer Cairn nodes on different computers/networks (e.g.
your desktop + your laptop on another network). Here's the whole flow.

## 1. Everyone shares the SAME genesis

Every node must start from an identical genesis (same allocations + trusted
attesters), or their genesis blocks won't match and they'll refuse to talk. Create
one genesis and copy it to both machines. Each machine keeps its own steward's
private key; the genesis only contains public keys/addresses.

A minimal `genesis.json` (shared, identical on both machines):

```json
{
  "allocations": [
    {"address": "<desktop steward addr>", "balance": 50000000000, "stake": 300000000000, "pub": "<desktop steward pub>"},
    {"address": "<laptop steward addr>",  "balance": 50000000000, "stake": 300000000000, "pub": "<laptop steward pub>"}
  ],
  "trusted_attesters": []
}
```

(Balances/stake are in *pebbles*: 1 CRN = 100,000,000 pebbles, so 3,000 CRN =
300000000000.) Generate wallets with `python -m cairn.wallet new`.

## 2. Each machine gets its own config

**Desktop** (`desktop.json`) — binds to all interfaces, points at the laptop:

```json
{
  "id": "desktop", "host": "0.0.0.0", "port": 9000, "slot_seconds": 2.0,
  "finality": true,
  "peers": ["http://<LAPTOP_IP>:9000"],
  "keys": {"<desktop steward addr>": "<desktop steward PRIVATE key>"},
  "genesis": { ... same genesis.json contents ... }
}
```

**Laptop** (`laptop.json`) — same idea, pointed back at the desktop:

```json
{
  "id": "laptop", "host": "0.0.0.0", "port": 9000, "slot_seconds": 2.0,
  "finality": true,
  "peers": ["http://<DESKTOP_IP>:9000"],
  "keys": {"<laptop steward addr>": "<laptop steward PRIVATE key>"},
  "genesis": { ... same genesis.json contents ... }
}
```

## 3. Run them

On each machine, from the repo root:

```bash
python -m cairn.httpnode desktop.json     # (or laptop.json)
```

Then check they agree:

```bash
curl http://localhost:9000/health         # look at height, hash, finalized_height
```

Both nodes should climb to the same height + tip hash, and `finalized_height`
should advance.

## Networking notes

- **`host`: `0.0.0.0`** makes the node accept connections from other machines. It
  defaults to `127.0.0.1` (localhost only) for safety, so you must set this.
- **Reachability**: the two machines must be able to reach each other's IP:port. On
  the same LAN, use the LAN IPs. Across the internet you'll need port-forwarding /
  a firewall rule, or a tunnel (e.g. `ssh -R`, Tailscale, ngrok). Cross-NAT direct
  connections often won't work without one of these.
- **Firewall**: allow inbound TCP on the port (9000 here).
- **Safety**: this transport has rate-limiting, size caps, and a network-id check,
  but **no TLS/peer-auth by default and no adversarial hardening** — only expose it
  on networks you trust, or restrict callers with `"allowed_ips": ["<peer ip>"]` in
  the config. For encryption, set `"tls": {"certfile": "...", "keyfile": "..."}`
  (generate a dev cert with `cairn.httpnode.generate_self_signed_cert`).

## More than two

Add every other node's URL to each node's `peers` list (they gossip flood-style, so
a full mesh isn't required, but it converges fastest). Three-plus stewards also let
you test **liveness** (kill one node — the others keep producing) and **finality**
across real machines.
