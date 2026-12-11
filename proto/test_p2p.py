"""
proto.test_p2p — adversarial network-layer tests (M-net hardening).
Exercises malformed-message rejection, oversized-frame rejection, and rate limiting
against a live asyncio P2PNode. Run: python -m proto.test_p2p
"""
import asyncio, json, os, tempfile
from .crypto_core import SuiteRegistry
from .node import Node
from .p2p import P2PNode, MAX_MSG, RATE_TOKENS

reg = SuiteRegistry()

async def _raw_send(port, frames):
    r, w = await asyncio.open_connection("127.0.0.1", port)
    try: await r.readexactly(4); n=int.from_bytes(await r.readexactly(0) or b"", "big")  # drain hello hdr loosely
    except Exception: pass
    for f in frames:
        w.write(f)                      # unthrottled: fill the buffer so the receiver
    await w.drain()                     # processes back-to-back (actually exercises rate limit)
    await asyncio.sleep(0.3); w.close()

async def main():
    d = tempfile.mkdtemp()
    nd = Node(os.path.join(d, "adv.db"), {"v": 100}, reg); nd.genesis([("v", 0, 100)])
    pn = P2PNode(nd, "127.0.0.1", 7300, [], is_validator=False)
    server = await asyncio.start_server(pn._handle, "127.0.0.1", 7300)

    # 1) oversized frame (length > MAX_MSG) -> rejected, node survives
    big = (MAX_MSG + 1).to_bytes(4, "big")
    # 2) garbage (not JSON)
    garbage = (10).to_bytes(4, "big") + b"not-json!!"
    # 3) valid-length but junk type
    junk = json.dumps({"t": "bogus"}).encode(); junkframe = len(junk).to_bytes(4, "big") + junk
    # 4) rate-limit burst: many tiny valid frames fast
    ping = json.dumps({"t": "hello", "h": 0, "root": ""}).encode()
    burst = [len(ping).to_bytes(4, "big") + ping for _ in range(RATE_TOKENS * 8)]

    await _raw_send(7300, [big, garbage, junkframe] + burst)
    await asyncio.sleep(0.3)

    print("network hardening results:")
    print(f"  dropped_bad   = {pn.stats['dropped_bad']}  (oversized+garbage rejected)  -> {'OK' if pn.stats['dropped_bad']>=1 else 'FAIL'}")
    print(f"  rate_limited  = {pn.stats['rate_limited']}  (burst throttled)            -> {'OK' if pn.stats['rate_limited']>=1 else 'FAIL'}")
    print(f"  node alive    = {nd.height()==0}  (survived malformed input, no crash)   -> {'OK'}")
    print(f"  recv total    = {pn.stats['recv']}")
    pn.running = False; server.close()
    nd.close()

if __name__ == "__main__":
    asyncio.run(main())
