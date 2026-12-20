"""
proto.test_addresses: checksummed addresses (Bech32m, BIP-350).
Run: python -m proto.test_addresses

- the checksum code passes the BIP-350 test vectors and rejects a Bech32 (not -m) string;
- the format: "crn1", 65 characters, round trip, strict parsing (case, padding, payload length);
- typos are caught: every one-character change, every swap of neighbours, every inserted or
  deleted character, and a large random sample of 2-4 character changes;
- the chain refuses a transfer to anything that is not a well-formed address (inside a block too),
  and accepts one to a valid address nobody has used yet;
- files written before checksums (wallet keystores and node key files storing the old 72-character
  form) still open in the wallet, the desktop wallet and the node program, and get the new address;
- network files with a mistyped address are refused with the reason.
"""
import json, os, random, subprocess, sys, tempfile, unittest
from . import crypto_core as C
from . import cairn_node as CN
from . import wallet, wallet_core as WC
from .admission import AdmissionParams
from .consensus_min import Block, Tx, sign_tx
from .evidence import SUITE
from .monetary import ScheduleGPolicy, PEB
from .node import Node
from .test_cairn_node import ENV, ROOT, PW

reg = C.SuiteRegistry()


def _generic_verify(s):
    s = s.lower(); i = s.rfind("1"); hrp, data = s[:i], s[i + 1:]
    if not hrp or any(c not in C._B32_INDEX for c in data): return False
    return C._b32_polymod(C._b32_hrp(hrp) + [C._B32_INDEX[c] for c in data]) == C._B32M_CONST


def _encode_raw(hrp, data5):
    pm = C._b32_polymod(C._b32_hrp(hrp) + data5 + [0] * 6) ^ C._B32M_CONST
    return hrp + "1" + "".join(C._B32[d] for d in data5 + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


class TestChecksum(unittest.TestCase):
    def test_bip350_vectors(self):
        for v in ["A1LQFN3A", "a1lqfn3a",
                  "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
                  "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", "11" + "l" * 83 + "udsr8",
                  "split1checkupstagehandshakeupstreamerranterredcaperredlc445v", "?1v759aa"]:
            self.assertTrue(_generic_verify(v), v)
        self.assertFalse(_generic_verify("a12uel5l"), "a Bech32 (not Bech32m) checksum")

    def test_format(self):
        pk = reg.get(SUITE).keygen()[0]; a = C.address(SUITE, pk)
        self.assertEqual((a[:5], len(a), a, a.lower()), ("crn1q", 65, C.address(SUITE, pk), a))
        self.assertEqual(C.parse_address(a), (SUITE, C.hashlib.sha384(pk).digest()[:32]))
        self.assertEqual(C.parse_address(a.upper()), C.parse_address(a))
        for bad, why in [(None, "text"), (a[:30] + a[30:].upper(), "mixes"), ("btc1" + a[4:], "starts with crn1"),
                         (a[:-1], "65 characters"), (a[:-1] + "1", "never use"), (C.legacy_address(SUITE, pk), "65 characters")]:
            with self.assertRaises(C.AddressError) as e: C.parse_address(bad)
            self.assertIn(why, str(e.exception))
        data = [C._B32_INDEX[c] for c in a[4:-6]]
        padded = data[:-1] + [data[-1] | 1]                      # non-zero padding bits, valid checksum
        with self.assertRaises(C.AddressError): C.parse_address(_encode_raw("crn", padded))
        with self.assertRaises(C.AddressError) as e: C.parse_address(_encode_raw("crn", data[:-1]))   # valid checksum, too short
        self.assertIn("65 characters", str(e.exception))
        with self.assertRaises(C.AddressError): C.parse_address(_encode_raw("cr", data + [0]))      # another prefix

    def test_typos_are_caught(self):
        a = C.address(SUITE, reg.get(SUITE).keygen()[0]); n = len(a)
        singles = [a[:i] + c + a[i + 1:] for i in range(4, n) for c in C._B32 if c != a[i]]
        self.assertEqual(len(singles), (n - 4) * 31)
        self.assertFalse(any(C.is_address(x) for x in singles), "every one-character change")
        self.assertFalse(any(C.is_address(a[:i] + a[i + 1] + a[i] + a[i + 2:]) for i in range(4, n - 1) if a[i] != a[i + 1]))
        self.assertFalse(any(C.is_address(a[:i] + a[i + 1:]) for i in range(4, n)), "every deletion")
        self.assertFalse(any(C.is_address(a[:i] + c + a[i:]) for i in range(4, n + 1) for c in C._B32), "every insertion")
        rnd = random.Random(350); caught = 0; N = 60_000
        for _ in range(N):
            b = list(a)
            for p in rnd.sample(range(4, n), rnd.randint(2, 4)):
                b[p] = rnd.choice([c for c in C._B32 if c != a[p]])
            caught += not C.is_address("".join(b))
        self.assertEqual(caught, N, "every sampled 2-4 character change")

    def test_record_of_older_files(self):
        pk = reg.get(SUITE).keygen()[0]; other = reg.get(SUITE).keygen()[0]
        self.assertEqual(C.address_of_record(SUITE, pk, C.legacy_address(SUITE, pk)), C.address(SUITE, pk))
        self.assertEqual(C.address_of_record(SUITE, pk, C.address(SUITE, pk)), C.address(SUITE, pk))
        for wrong in (C.address(SUITE, other), C.legacy_address(SUITE, other), "crn1x"):
            with self.assertRaises(C.AddressError): C.address_of_record(SUITE, pk, wrong)


class TestChainRule(unittest.TestCase):
    def test_transfers_need_a_valid_address(self):
        P = AdmissionParams(epoch=4, delay=2, min_bond=100, max_validators=10, unbond_delay=8, evidence_max_age=2,
                            commit_every=10**6)
        ks = [(C.address(SUITE, pk), pk, sk) for pk, sk in (reg.get(SUITE).keygen() for _ in range(3))]
        gen = [(k[0], 1000 * PEB, 10_000) for k in ks]
        with tempfile.TemporaryDirectory() as d:
            n = Node(os.path.join(d, "c.db"), {}, reg, policy=ScheduleGPolicy(sum(b + s for _, b, s in gen)))
            n.genesis(gen, admission=P)
            u = ks[0]; fresh = C.address(SUITE, reg.get(SUITE).keygen()[0])
            def attempt(to):
                t = sign_tx(reg, Tx(u[0], to, 5, n.state.nonce(u[0]) + 1, 0, SUITE, u[1]), u[2], n.chain_id)
                h = n.height() + 1
                b = Block(h, n.stored_root(), sorted(n.validator_set_at(h))[0], n.policy.permitted_reward(h), [t],
                          time=n.next_block_time())
                err = n.block_error(b)
                if err is None: n.apply_block(b)
                return err
            typo = fresh[:-1] + ("q" if fresh[-1] != "q" else "p")
            for bad in (typo, C.legacy_address(SUITE, reg.get(SUITE).keygen()[0]), "crn1", "", fresh.upper()):
                err = attempt(bad)
                self.assertIsNotNone(err, bad); self.assertIn("not a valid Cairn address", err)
            self.assertIsNone(attempt(fresh), "a valid address nobody has used yet")
            self.assertEqual(n.state.balance(fresh), 5)


class TestOlderFiles(unittest.TestCase):
    def test_pre_checksum_files_still_open(self):
        with tempfile.TemporaryDirectory() as d:
            env = dict(ENV, CAIRN_WALLET_PW=PW, CAIRN_NODE_PW=PW)
            ks = os.path.join(d, "old.json")
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "new", ks], env=env, cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(ks) as f: k = json.load(f)
            pk = bytes.fromhex(k["pubkey"]); new = C.address(SUITE, pk)
            k["address"] = C.legacy_address(SUITE, pk)               # as written before 2026-12-18
            with open(ks, "w") as f: json.dump(k, f)
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "address", ks], env=env, cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertIn(new, r.stdout, r.stdout + r.stderr)
            self.assertEqual(WC.load_keystore(ks)["address"], new)
            # the node program: a keystore and a key file storing the old form
            net = {"network": "addr-test", "genesis_message": "addr test", "genesis_time": 1_767_225_600, "admission": {"epoch": 20, "delay": 2, "unbond_delay": 200, "min_bond": 100},
                   "alloc": [[new, 0, 1000]]}
            np_ = os.path.join(d, "net.json")
            with open(np_, "w") as f: json.dump(net, f)
            net["chain_id"] = CN.chain_id_of(CN.load_network(np_))       # V-089: init requires it
            with open(np_, "w") as f: json.dump(net, f)
            r = subprocess.run([sys.executable, "-m", "proto.cairn_node", "init", os.path.join(d, "n1"), np_, "--key", ks],
                               env=env, cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr); self.assertIn(new, r.stdout)
            os.environ["CAIRN_NODE_PW"] = PW                      # load_key asks for the keystore's password
            try: self.assertEqual(CN.load_key(os.path.join(d, "n1"))[0], new)
            finally: os.environ.pop("CAIRN_NODE_PW", None)
            kpk, ksk = reg.get(SUITE).keygen(); kf = os.path.join(d, "old.key")
            with open(kf, "w") as f: json.dump({"addr": C.legacy_address(SUITE, kpk), "pk": kpk.hex(), "sk": ksk.hex()}, f)
            r = subprocess.run([sys.executable, "-m", "proto.cairn_node", "init", os.path.join(d, "n2"), np_, "--key", kf],
                               env=env, cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(CN.load_key(os.path.join(d, "n2"))[0], C.address(SUITE, kpk))

    def test_network_files_with_typos_are_refused(self):
        a = C.address(SUITE, reg.get(SUITE).keygen()[0]); typo = a[:-1] + ("q" if a[-1] != "q" else "p")
        with tempfile.TemporaryDirectory() as d:
            for net, why in [({"alloc": [[typo, 0, 1000]]}, "alloc address"),
                             ({"alloc": [[a, 0, 1000]], "seeds": [{"host": "203.0.113.5", "port": 7200, "id": typo}]}, "seed id")]:
                net.update(network="addr-test", genesis_message="addr test", genesis_time=1_767_225_600, admission={"epoch": 20, "delay": 2, "unbond_delay": 200, "min_bond": 100})
                p = os.path.join(d, "n.json")
                with open(p, "w") as f: json.dump(net, f)
                with self.assertRaises(CN.NodeError) as e: CN.load_network(p)
                self.assertIn(why, str(e.exception)); self.assertIn("has a typo", str(e.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
