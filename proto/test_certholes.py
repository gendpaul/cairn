"""
proto.test_certholes — V-051: a crash or an incomplete certificate must not leave a permanent hole
in a validator's certificate store.
Run: python -m proto.test_certholes

Before: the ledger was committed first and the certificate second, so a crash between the two left
a height with no certificate; and a height whose certificate was incomplete (V-043) was skipped on
purpose. Sync only ever asks for height()+1, so nothing refilled either kind of hole.
Now: the certificate is stored first; holes are found at startup and when a certificate is
incomplete, and each is fetched from a peer and verified as a syncing peer would verify it.
"""
import asyncio, os, sqlite3, tempfile, unittest
from .bft import PRECOMMIT
from .bft_net import ConsensusValidator
from .certstore import CertStore
from .consensus_min import Block
from .evidence import block_id
from .finality import verify_finality_cert
from .node import Node
from .monetary import ScheduleGPolicy
from .p2p import block_to_dict, block_from_dict
from .test_durable import K, ST, GEN, reg


def _node(path):
    n = Node(path, dict(ST), reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in GEN)))
    if n.height() == 0: n.genesis(GEN)
    return n


def _net(d, ports, dur, tweak=None):
    async def go():
        cvs = []
        for i, k in enumerate(K):
            cvs.append(ConsensusValidator(_node(os.path.join(d, f"{i}.db")), *k, dict(ST), "127.0.0.1", ports[i],
                                          [("127.0.0.1", ports[j]) for j in range(i)], reg, block_interval=0.2))
        if tweak: tweak(cvs)
        await asyncio.gather(*(cv.serve(dur) for cv in cvs))
        return cvs
    cvs = asyncio.run(go())
    for cv in cvs: cv.tip = cv.node.height(); cv.node.close(); cv.certstore.close()
    return cvs


def _audit(path, upto):
    """Heights 1..upto missing from a certificate store, and heights whose certificate fails to verify."""
    cs = CertStore(path); missing, bad = [], []
    for h in range(1, upto + 1):
        r = cs.get(h)
        if r is None: missing.append(h); continue
        blk = block_from_dict(r["blk"])
        if blk.height != h or not verify_finality_cert(h, block_id(blk), r["cert"], dict(ST), reg):
            bad.append(h)
    cs.close(); return missing, bad


class TestCertificateFirst(unittest.TestCase):
    def test_certificate_is_stored_before_the_ledger_and_incomplete_ones_are_refilled(self):
        seen = []
        def tweak(cvs):
            v = cvs[0]; real_put = v.certstore.put; real_cert = v._finality_cert
            def put(h, *a):
                seen.append((h, v.node.height())); return real_put(h, *a)
            def cert(bid):
                blk = v.blocks.get(bid)
                return [] if blk is not None and blk.height in (5, 6, 9) else real_cert(bid)
            v.certstore.put = put; v._finality_cert = cert
        with tempfile.TemporaryDirectory() as d:
            cvs = _net(d, [8030 + i for i in range(4)], 12.0, tweak)
            v = cvs[0]; tip = v.tip
            self.assertGreater(tip, 15)
            own = [(h, lh) for h, lh in seen if h not in (5, 6, 9)]
            self.assertTrue(all(lh in (h - 1, ) for h, lh in own[:tip - 3]), "certificate written before the ledger")
            self.assertEqual(v.stats["cert_incomplete"], 3)
            self.assertEqual(v.stats.get("cert_holes_filled"), 3)
            self.assertEqual(_audit(os.path.join(d, "0.db.certs"), tip), ([], []))
            print(f"    tip {tip}; incomplete 3, filled {v.stats.get('cert_holes_filled')}, "
                  f"requests {v.stats.get('cert_fill_reqs')}")


class TestRestartAfterLosingCertificates(unittest.TestCase):
    def test_holes_found_at_startup_are_refilled(self):
        with tempfile.TemporaryDirectory() as d:
            ports = [8040 + i for i in range(4)]
            cvs = _net(d, ports, 8.0); tip = cvs[0].tip; self.assertGreater(tip, 10)
            lost = [2, tip - 4, tip - 1, tip]                        # what a power loss might take
            db = sqlite3.connect(os.path.join(d, "0.db.certs"))
            db.execute(f"DELETE FROM certs WHERE height IN ({','.join(map(str, lost))})"); db.commit(); db.close()
            self.assertEqual(_audit(os.path.join(d, "0.db.certs"), tip)[0], lost)
            def narrow(cvs): cvs[0].FILL_WINDOW = tip - 2           # height 2 is now too old to verify here
            cvs = _net(d, ports, 8.0, narrow); v = cvs[0]
            self.assertEqual(v.stats.get("cert_holes_found"), 3)
            self.assertEqual(v.stats.get("cert_holes_filled"), 3)
            missing, bad = _audit(os.path.join(d, "0.db.certs"), v.tip)
            self.assertEqual((missing, bad), ([2], []), "only the hole outside the window remains")
            self.assertEqual(v.stats.get("cert_holes_expired", 0), 0, "it was never in the set")
            print(f"    lost {lost}; found {v.stats.get('cert_holes_found')}, filled {v.stats.get('cert_holes_filled')}")


class TestFillIsVerified(unittest.TestCase):
    def test_forged_or_wrong_certificates_are_refused(self):
        async def go():
            with tempfile.TemporaryDirectory() as d:
                cvs = [ConsensusValidator(_node(os.path.join(d, f"{i}.db")), *k, dict(ST), "127.0.0.1", 0, [], reg)
                       for i, k in enumerate(K)]
                v = cvs[0]
                blk = Block(1, v.node.stored_root(), K[1][0], v.node.policy.permitted_reward(1), time=v.node.next_block_time())
                bd = block_to_dict(blk); bid = block_id(blk)
                for cv in cvs: cv.node.apply_block(block_from_dict(dict(bd)), final=True)
                good = [cv._vote_msg(1, 0, PRECOMMIT, bid) for cv in cvs[1:]]
                v._holes = {1}
                async def reply(items, rid):
                    v._fill = {"rid": rid, "q": None, "addr": ("x", rid), "t": 0}
                    await v._on_sync({"t": "blocks", "rid": rid, "items": items}, None)
                await reply([{"blk": bd, "cert": good[:2]}], 1)              # below quorum
                other = dict(bd); other["reward"] = bd["reward"] - 1          # a different block
                await reply([{"blk": other, "cert": good}], 2)               # cert is for the real one
                await reply([{"blk": bd, "cert": [cvs[1]._vote_msg(2, 0, PRECOMMIT, bid)] * 3}], 3)
                self.assertEqual(v._holes, {1}); self.assertIsNone(v.certstore.get(1))
                self.assertEqual(v.stats["cert_fill_bad"], 3)
                await reply([{"blk": bd, "cert": good}], 4)
                self.assertEqual(v._holes, set()); self.assertEqual(v.certstore.get(1)["bid"], bid)
                await reply([{"blk": bd, "cert": good}], 5)                  # not a hole any more: ignored
                self.assertEqual(v.stats["cert_holes_filled"], 1)
                for cv in cvs: cv.node.close(); cv.certstore.close()
        asyncio.run(go())


if __name__ == "__main__":
    unittest.main(verbosity=2)
