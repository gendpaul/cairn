"""
proto.test_swversion: RC3.1 software-version announcement for rolling upgrades.
Run: python -m proto.test_swversion

Each node puts its software version ("sw") in the connection greeting and records what every peer
announced. The field is informational only (self-reported, unsigned), so nothing may be decided by it:
- a node that sends no "sw" (RC3 and earlier) is admitted exactly as before and shows as "";
- a malformed value (wrong type, too long, control characters) is shown as "" and the connection is
  still accepted, so a version string can never cut a node off;
- a network with mixed versions finalizes blocks normally.
"""
import asyncio, os, tempfile, unittest
from . import bft_net as BN
from .test_discovery import _cv
from .test_durable import K

PORTS = [8490, 8491, 8492, 8493]


class TestCleanSw(unittest.TestCase):
    def test_values(self):
        self.assertEqual(BN.clean_sw("cairn-rc3.1"), "cairn-rc3.1")
        self.assertEqual(BN.clean_sw("x" * BN.SW_MAX), "x" * BN.SW_MAX)
        for bad in (None, "", 3, ["a"], {"a": 1}, "x" * (BN.SW_MAX + 1), "bad\nver", "bad ver", "café",
                    "\x00", "a\x7f"):
            self.assertEqual(BN.clean_sw(bad), "", repr(bad))


class TestMixedVersions(unittest.TestCase):
    def test_mixed_versions_interoperate(self):
        """4 validators: two announce RC3.1, one announces nothing (as RC3 does), one announces garbage.
        All connect, the chain finalizes, and each node reports what its peers announced."""
        boot = [("127.0.0.1", p) for p in PORTS]

        async def go(d):
            vs = [_cv(d, "v%d" % i, K[i], "127.0.0.1", PORTS[i], boot, block_interval=0.3) for i in range(4)]
            vs[2].software = None                       # an RC3 node: greeting without "sw"
            vs[3].software = "bad\x01version-" + "y" * 40
            seen = {}

            async def look():
                await asyncio.sleep(6.0)
                for v in vs: seen[v.me] = v.peer_versions()
            await asyncio.gather(*(v.serve(8.0) for v in vs), look())
            return vs, seen

        with tempfile.TemporaryDirectory() as d:
            vs, seen = asyncio.run(go(d))
            self.assertGreaterEqual(min(v.node.height() for v in vs), 3, "mixed versions finalize blocks")
            for i, v in enumerate(vs):
                pv = seen[v.me]
                # RC3.1 peers: the other new node for v0/v1, both new nodes for v2/v3 (a pair of nodes
                # may hold two connections, one dialed each way)
                n_new = 1 if i in (0, 1) else 2
                self.assertTrue(n_new <= pv.get("cairn-rc3.1", 0) <= 2 * n_new, (i, pv))
                self.assertTrue(set(pv) <= {"cairn-rc3.1", ""}, ("garbage is never shown", i, pv))
                if i in (0, 1):
                    self.assertGreaterEqual(pv.get("", 0), 2, ("the RC3 and garbage peers show as ''", i, pv))
            self.assertEqual(sum(v.stats.get("auth_fail", 0) for v in vs), 0, "no connection was refused")


if __name__ == "__main__":
    unittest.main(verbosity=2)
