"""
proto.test_wallet_core: the desktop wallet's engine (proto.wallet_core).
Run: python -m proto.test_wallet_core

- amounts are exact (no floats), addresses are checked and normalized, weak passwords are refused;
- keystores: written once and never overwritten, owner-only, stronger key derivation, damage and
  key/address mismatches detected, older keystores (including the mislabelled ones) still open,
  the command-line wallet opens the desktop wallet's keystore, unknown settings refused;
- backups count only after they are read back and unlocked;
- the chain view never writes to the node's database; one wallet process per directory;
- live, four validators as separate processes plus the wallet's own node started by the wallet:
  the first payment to an address needs explicit confirmation (known to the chain or not; being paid
  by an address does not count); two quick sends get consecutive nonces; both are
  followed to finalization; an incoming payment appears; overspending is refused before signing;
  a transaction that was signed but never delivered is resent; forgetting a pending transaction lets
  the next one reuse its nonce; a pending transaction replaced by another with the same nonce is
  reported as replaced; nothing can be sent while the node is stopped; the node stops cleanly.
"""
import hashlib, json, os, subprocess, sys, tempfile, time, unittest
from . import wallet, wallet_core as WC
from .crypto_core import address
from .evidence import SUITE
from .monetary import PEB
from .p2p import tx_from_dict
from .test_cairn_node import ENV, ROOT, PW, keyfile, network, free_ports, py

reg = wallet.reg
GOOD_PW = "correct horse battery"


class TestAmountsAddresses(unittest.TestCase):
    def test_amounts(self):
        for text, peb in [("1", PEB), ("12.5", 1_250_000_000), ("0.00000001", 1), (".5", 50_000_000),
                          ("100000000", 100_000_000 * PEB), (" 7 ", 7 * PEB), ("3.", 3 * PEB)]:
            self.assertEqual(WC.parse_crn(text), peb, text)
        for bad, why in [("", "Enter"), ("abc", "Enter"), ("-1", "Enter"), ("1e3", "Enter"), ("1,5", "without commas"),
                         ("0.000000001", "8 decimal"), ("0", "more than zero"), ("100000000.00000001", "total supply"),
                         ("nan", "Enter"), (".", "Enter"), ("1 000", "Enter")]:
            with self.assertRaises(WC.WalletError, msg=bad) as e: WC.parse_crn(bad)
            self.assertIn(why, str(e.exception), bad)
        self.assertEqual(WC.parse_crn("0", allow_zero=True), 0)
        for peb in (0, 1, 10, PEB, 1_234_567_890_123, 100_000_000 * PEB):
            self.assertEqual(WC.parse_crn(WC.format_crn(peb, False).replace(",", ""), allow_zero=True), peb)
        self.assertEqual(WC.format_crn(1_250_000_000), "12.5 CRN")
        self.assertEqual(WC.format_crn(123_456 * PEB + 1), "123,456.00000001 CRN")

    def test_addresses(self):
        pk = reg.get(SUITE).keygen()[0]; a = address(SUITE, pk)
        self.assertEqual(WC.check_address(a), a)
        self.assertEqual(WC.check_address("  " + a[:30] + "\n" + a[30:] + " "), a, "pasted with a line break")
        self.assertEqual(WC.check_address(a.upper()), a, "all capitals mean the same address")
        typo = a[:-1] + ("q" if a[-1] != "q" else "p")
        from .crypto_core import legacy_address
        for bad, why in [("", "Enter"), ("btc1" + a[4:], "starts with crn1"), (a[:-1], "65 characters; this one has 64"),
                         (a + "q", "has 66"), (a[:-1] + "b", "never use (b)"), (typo, "has a typo"),
                         (a[:40] + a[40:].upper(), "mixes capital"), (legacy_address(SUITE, pk), "old-style")]:
            with self.assertRaises(WC.WalletError) as e: WC.check_address(bad)
            self.assertIn(why, str(e.exception))
        self.assertEqual(WC.chunked("crn1qqqqabcd"), "crn1qqqq abcd")

    def test_passwords(self):
        WC.check_new_password(GOOD_PW, GOOD_PW)
        for pw, c, why in [("a" * 20, "a" * 20, "repetitive"), ("short", "short", "at least 12"),
                           (GOOD_PW, GOOD_PW + "x", "different"), (" " + GOOD_PW, " " + GOOD_PW, "space")]:
            with self.assertRaises(WC.WalletError) as e: WC.check_new_password(pw, c)
            self.assertIn(why, str(e.exception))


class TestKeystore(unittest.TestCase):
    def test_create_load_unlock(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "w.json")
            ks = WC.create_keystore(p, GOOD_PW, GOOD_PW)
            self.assertEqual(ks["enc_sk"]["kdf"], "scrypt-n131072-r8-p1")
            if os.name == "posix": self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
            self.assertEqual(os.listdir(d), ["w.json"], "no temporary files left behind")
            with self.assertRaises(WC.WalletError) as e: WC.create_keystore(p, GOOD_PW, GOOD_PW)
            self.assertIn("already exists", str(e.exception))
            loaded = WC.load_keystore(p); sk = WC.unlock(loaded, GOOD_PW); self.assertTrue(sk)
            with self.assertRaises(WC.WalletError) as e: WC.unlock(loaded, GOOD_PW + "!")
            self.assertEqual(str(e.exception), "Wrong password.")
            # the command-line wallet and the node program read the same file
            r = subprocess.run([sys.executable, "-m", "proto.wallet", "recover", p], env=dict(ENV, CAIRN_WALLET_PW=GOOD_PW),
                               cwd=ROOT, capture_output=True, text=True, timeout=60)
            self.assertIn("recovery OK", r.stdout, r.stdout + r.stderr)

    def test_damage_is_detected(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a.json"), os.path.join(d, "b.json")
            WC.create_keystore(a, GOOD_PW, GOOD_PW); WC.create_keystore(b, GOOD_PW, GOOD_PW)
            ka, kb = WC.load_keystore(a), WC.load_keystore(b)
            mixed = dict(ka, enc_sk=kb["enc_sk"])                    # b's key under a's address
            with self.assertRaises(WC.WalletError) as e: WC.unlock(mixed, GOOD_PW)
            self.assertIn("does not match its address", str(e.exception))
            flipped = json.loads(json.dumps(ka)); ct = flipped["enc_sk"]["ct"]
            flipped["enc_sk"]["ct"] = ("0" if ct[0] != "0" else "1") + ct[1:]
            with self.assertRaises(WC.WalletError): WC.unlock(flipped, GOOD_PW)
            for mutate, why in [(lambda k: k.update(address=kb["address"]), "does not match its public key"),
                                (lambda k: k["enc_sk"].update(kdf="scrypt-n1048576-r8-p1"), "unsupported"),
                                (lambda k: k.pop("pubkey"), "not a Cairn wallet file")]:
                k = json.loads(json.dumps(ka)); mutate(k); p = os.path.join(d, "m.json")
                with open(p, "w") as f: json.dump(k, f)
                with self.assertRaises(WC.WalletError) as e: WC.load_keystore(p)
                self.assertIn(why, str(e.exception)); os.unlink(p)
            p = os.path.join(d, "junk.json")
            with open(p, "w") as f: f.write("{not json")
            with self.assertRaises(WC.WalletError): WC.load_keystore(p)

    def test_older_keystores_still_open(self):
        """Keystores written before 2026-12-17 say n32768 but were derived with n=2^14; the CLI's own
        keystores say n16384. Both must still open."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        pk, sk = reg.get(SUITE).keygen()
        for label in ("scrypt-n32768-r8-p1", "scrypt-n16384-r8-p1"):
            salt, nonce = os.urandom(16), os.urandom(12)
            key = hashlib.scrypt(GOOD_PW.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
            ks = {"suite": SUITE, "pubkey": pk.hex(), "address": address(SUITE, pk),
                  "enc_sk": {"kdf": label, "salt": salt.hex(), "nonce": nonce.hex(), "ct": AESGCM(key).encrypt(nonce, sk, None).hex()}}
            self.assertEqual(WC.unlock(ks, GOOD_PW), sk, label)

    def test_backup(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "w.json"); WC.create_keystore(p, GOOD_PW, GOOD_PW)
            dest = os.path.join(d, "backup.json")
            with self.assertRaises(WC.WalletError) as e: WC.backup_keystore(p, dest, "wrong password!!")
            self.assertEqual(str(e.exception), "Wrong password."); self.assertFalse(os.path.exists(dest))
            self.assertEqual(WC.backup_keystore(p, dest, GOOD_PW), WC.load_keystore(p)["address"])
            with self.assertRaises(WC.WalletError) as e: WC.backup_keystore(p, dest, GOOD_PW)
            self.assertIn("already exists", str(e.exception))
            with self.assertRaises(WC.WalletError) as e: WC.backup_keystore(p, p, GOOD_PW)
            self.assertIn("different place", str(e.exception))


class TestServiceFiles(unittest.TestCase):
    def test_single_instance(self):
        with tempfile.TemporaryDirectory() as d:
            other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            try:
                with open(os.path.join(d, "wallet.lock"), "w") as f: f.write(str(other.pid))
                with self.assertRaises(WC.WalletError) as e: WC.WalletService(d).acquire()
                self.assertIn("already open", str(e.exception))
            finally:
                other.kill(); other.wait()
            s = WC.WalletService(d); s.acquire()                 # the holder is gone: a stale lock is cleared
            with open(os.path.join(d, "wallet.lock")) as f: self.assertEqual(f.read(), str(os.getpid()))
            s.release(); self.assertFalse(os.path.exists(os.path.join(d, "wallet.lock")))

    def test_chain_view_is_read_only(self):
        from .node import Node
        from .admission import AdmissionParams
        from .monetary import ScheduleGPolicy
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "chain.db"); a = address(SUITE, reg.get(SUITE).keygen()[0])
            n = Node(p, {}, reg, policy=ScheduleGPolicy(10 * PEB + 1000))
            n.genesis([(a, 10 * PEB, 1000)], admission=AdmissionParams(epoch=4, delay=2, min_bond=100, unbond_delay=8, evidence_max_age=2))
            cid = n.chain_id; n.close()
            def digest():
                with open(p, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
            before = digest()
            for _ in range(5):
                with WC.ChainView(p) as v:
                    self.assertEqual((v.chain_id, v.account(a)["bal"], v.height()), (cid, 10 * PEB, 0))
                    self.assertTrue(v.known(a)); self.assertFalse(v.known(a[:-1] + "0" if a[-1] != "0" else a[:-1] + "1"))
                    with self.assertRaises(RuntimeError): v.state._w(b"x", b"y")
            self.assertEqual(digest(), before, "reading never changes the database")
            if os.path.exists(p + "-wal"):              # SQLite's helper files for readers; never any data
                self.assertEqual(os.path.getsize(p + "-wal"), 0)
            with self.assertRaises(WC.NotReady): WC.ChainView(os.path.join(d, "missing.db"))
            self.assertEqual(WC.user_path(" ~/x/network.json "), os.path.join(os.path.expanduser("~"), "x", "network.json"))
            import sqlite3                                   # a node caught while creating its database
            for i, ddl in enumerate(["", "CREATE TABLE meta(k TEXT PRIMARY KEY, v BLOB NOT NULL)"]):
                q = os.path.join(d, f"starting{i}.db"); db = sqlite3.connect(q)
                if ddl: db.execute(ddl)
                db.commit(); db.close()
                with self.assertRaises(WC.NotReady): WC.ChainView(q)


class TestPaidBefore(unittest.TestCase):
    def test_only_payments_that_happened_or_are_on_their_way(self):
        to, other = "crn1qqq-to", "crn1qqq-other"
        def e(d, k, cp, st, t): return {"dir": d, "kind": k, "counterparty": cp, "status": st, "time": t}
        hist = {"entries": [e("in", "transfer", to, "finalized", 1), e("out", "transfer", to, "cancelled by you (never included)", 2),
                            e("out", "transfer", to, "replaced by another transaction", 3), e("out", "transfer", other, "finalized", 4),
                            e("out", "bond", to, "finalized", 5)], "pending": []}
        self.assertIsNone(WC.WalletService._last_sent_to(hist, to))
        hist["entries"].append(e("out", "transfer", to, "finalized", 6))
        self.assertEqual(WC.WalletService._last_sent_to(hist, to), 6)
        hist["pending"].append({"kind": "transfer", "to": to, "created": 7})
        self.assertEqual(WC.WalletService._last_sent_to(hist, to), 7)


class TestLive(unittest.TestCase):
    def test_wallet_with_its_own_node(self):
        WC_RESEND = WC.RESEND_AFTER
        with tempfile.TemporaryDirectory() as d:
            home = os.path.join(d, "home")
            kp = os.path.join(d, "mine.json"); WC.create_keystore(kp, GOOD_PW, GOOD_PW)
            me = WC.load_keystore(kp)["address"]
            vs = [keyfile(d, f"v{i}") for i in range(4)]
            friend = vs[3][1]                                    # a known address (a validator)
            unknown = address(SUITE, reg.get(SUITE).keygen()[0])
            ports = free_ports(4)
            netp, net = network(d, [a for _p, a in vs], me, ports)
            procs = []
            for i, (k, _a) in enumerate(vs):
                nd = os.path.join(d, f"v{i}")
                code, out = py("-m", "proto.cairn_node", "init", nd, netp, "--key", k, "--host", "127.0.0.1",
                               "--port", ports[i], "--local"); self.assertEqual(code, 0, out)
            s = WC.WalletService(home); s.acquire()
            try:
                for i in range(4):
                    nd = os.path.join(d, f"v{i}")
                    with open(nd + ".log", "a") as log:
                        procs.append(subprocess.Popen([sys.executable, "-m", "proto.cairn_node", "run", nd], env=ENV,
                                                      cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))
                s.setup_node(netp, local=True)
                s.open_wallet(kp, GOOD_PW)
                self.assertFalse(s.is_set_up(), "not set up until backed up")
                s.backup(os.path.join(d, "mine.backup.json"), GOOD_PW); self.assertTrue(s.is_set_up())
                with self.assertRaises(WC.WalletError) as e: s.prepare("transfer", unknown, "1")
                self.assertIn("Start the node first", str(e.exception))
                s.node.start()

                def wait(cond, secs, what):
                    t = time.time() + secs
                    while time.time() < t:
                        s.poll()
                        if cond(): return
                        time.sleep(0.5)
                    self.fail(f"timed out: {what}\n{s.node.log_tail(20)}")
                wait(lambda: s.node_status()["synced"] and (s.overview()["chain"] or {}).get("finalized", 0) >= 5,
                     120, "the wallet's node syncs")
                ov = s.overview()
                self.assertEqual(ov["chain"]["balance"], 1000 * PEB); self.assertEqual(ov["chain"]["chain_id"], net["chain_id"])
                self.assertFalse(ov["node"]["validator"])

                # an address the chain has never seen needs the user's explicit confirmation
                p = s.prepare("transfer", unknown, "1.5")
                self.assertTrue(p.confirm_unknown); self.assertIn(f"type its {p.check_label()}", " ".join(p.warnings))
                self.assertTrue(8 <= p.check_at <= 48, "V-090: a group from the middle, not the ground ends")
                self.assertEqual(p.exp, s.overview()["chain"]["height"] + s.expiry_blocks(), "V-091: about an hour")
                with self.assertRaises(WC.WalletError) as e: s.submit(p, GOOD_PW)
                self.assertIn(f"Type {p.check_label()}", str(e.exception))
                c = p.check_chars(); wrong_end = ("q" if c[0] != "q" else "p") + c[1:]
                with self.assertRaises(WC.WalletError) as e: s.submit(p, GOOD_PW, retyped=unknown[-8:] if
                                                                      unknown[-8:] != c else wrong_end)
                self.assertIn("do not match this address", str(e.exception), "the last 8 are no longer what counts")
                with self.assertRaises(WC.WalletError) as e: s.submit(p, GOOD_PW, retyped=wrong_end)
                self.assertIn("do not match this address", str(e.exception))
                with self.assertRaises(WC.WalletError) as e: s.submit(p, "wrong password!!", retyped=c)
                self.assertEqual(str(e.exception), "Wrong password.")
                real_send = s._send; s._send = lambda rec: None    # hold the first back: still pending
                r1 = s.submit(p, GOOD_PW, retyped=" " + c.upper()); s._send = real_send
                self.assertEqual(r1["tx"]["exp"], p.exp, "the expiry is signed into the transaction")
                p2 = s.prepare("transfer", friend, "2")            # known to the chain, but never paid by us
                self.assertTrue(p2.confirm_unknown); self.assertIsNone(p2.last_sent)
                self.assertIn("This wallet has never sent to this address", " ".join(p2.warnings))
                self.assertIn("1 earlier transaction(s) still pending", " ".join(p2.warnings))
                with self.assertRaises(WC.WalletError): s.submit(p2, GOOD_PW)
                r2 = s.submit(p2, GOOD_PW, retyped=p2.check_chars())
                p2b = s.prepare("transfer", friend, "0.01")        # a payment on its way counts as paid before
                self.assertFalse(p2b.confirm_unknown); self.assertAlmostEqual(p2b.last_sent, r2["created"], delta=1)
                self.assertEqual((r1["nonce"], r2["nonce"]), (1, 2), "pending-aware nonces")
                WC.RESEND_AFTER = 0.0                              # now let poll() deliver the first

                with self.assertRaises(WC.WalletError) as e: s.prepare("transfer", friend, "999")
                self.assertIn("Not enough CRN", str(e.exception))
                with self.assertRaises(WC.WalletError) as e: s.prepare("unbond", "", "5")
                self.assertTrue(str(e.exception))

                def entry(i): return next((x for x in s.overview()["history"] if x["id"] == i), None)
                wait(lambda: entry(r1["id"]) and entry(r2["id"]), 90, "both transfers finalized")
                self.assertEqual([entry(r1["id"])["status"], entry(r2["id"])["status"]], ["finalized"] * 2)
                self.assertEqual(s.overview()["pending"], [])
                FEE = s.min_fee(); self.assertEqual(FEE, 96_500, "the default minimum, filled in by prepare")
                self.assertEqual((r1["tx"]["fee"], r2["tx"]["fee"]), (FEE, FEE))
                self.assertEqual(s.overview()["chain"]["balance"], 1000 * PEB - 350_000_000 - 2 * FEE)
                with self.assertRaises(WC.WalletError) as e: s.prepare("transfer", friend, "1", "0.0009")
                self.assertIn("The fee must be at least 0.000965 CRN", str(e.exception))
                self.assertEqual(s.prepare("transfer", friend, "1", "0.002").fee, 200_000, "more than the minimum is fine")

                # an incoming payment (signed by a validator's key, sent to a validator node)
                import asyncio
                from .consensus_min import Tx, sign_tx
                with open(vs[0][0]) as f: vk = json.load(f)
                with WC.ChainView(s.chain_db) as v: vnonce = v.account(vk["addr"])["nonce"]; cid = v.chain_id
                tin = sign_tx(reg, Tx(vk["addr"], me, 3 * PEB, vnonce + 1, FEE, SUITE, bytes.fromhex(vk["pk"])),
                              bytes.fromhex(vk["sk"]), cid)
                asyncio.run(wallet.submit_open(tin, "127.0.0.1", ports[0], net["network"], vk["addr"], chain_id=cid))
                wait(lambda: any(x["dir"] == "in" and x["amount"] == 3 * PEB for x in s.overview()["history"]),
                     90, "the incoming payment appears")
                self.assertEqual(next(x for x in s.overview()["history"] if x["dir"] == "in")["counterparty"], vk["addr"])
                self.assertTrue(s.prepare("transfer", vk["addr"], "1").confirm_unknown, "being paid by an address is not paying it")

                # V-090: a tiny payment is flagged; an address resembling one in the history is a danger
                bait = sign_tx(reg, Tx(vk["addr"], me, 1000, vnonce + 2, FEE, SUITE, bytes.fromhex(vk["pk"])),
                               bytes.fromhex(vk["sk"]), cid)
                asyncio.run(wallet.submit_open(bait, "127.0.0.1", ports[0], net["network"], vk["addr"], chain_id=cid))
                wait(lambda: any(x["dir"] == "in" and x["amount"] == 1000 for x in s.overview()["history"]),
                     90, "the tiny payment appears")
                tiny = next(x for x in s.overview()["history"] if x["dir"] == "in" and x["amount"] == 1000)
                self.assertTrue(tiny.get("dust")); self.assertIn("address-poisoning", tiny["status"])
                real_alike = WC.looks_alike
                WC.looks_alike = lambda a, b: {a, b} == {friend, unknown}    # stand-in for a ground look-alike
                try: pa = s.prepare("transfer", unknown, "1")
                finally: WC.looks_alike = real_alike
                self.assertEqual(pa.lookalikes, [friend]); self.assertTrue(pa.confirm_unknown)
                self.assertIn("DANGER", " ".join(pa.warnings))
                pf = s.prepare("transfer", friend, "1")
                self.assertFalse(pf.confirm_unknown); self.assertIsNotNone(pf.last_sent)

                # signed but never delivered (the wallet crashed, say): resent by poll()
                WC.RESEND_AFTER = 1e9; s._send = lambda rec: None
                r3 = s.submit(s.prepare("transfer", friend, "0.25"), GOOD_PW)
                s._send = real_send; WC.RESEND_AFTER = 0.0
                wait(lambda: (entry(r3["id"]) or {}).get("status") == "finalized", 90, "an undelivered transaction is resent")
                WC.RESEND_AFTER = 1e9

                # forget an undelivered one: the next transaction reuses its nonce, and only that one counts
                s._send = lambda rec: None
                r4 = s.submit(s.prepare("transfer", friend, "0.5"), GOOD_PW); s._send = real_send
                self.assertEqual(s.forget_pending(), 1)
                r5 = s.submit(s.prepare("transfer", friend, "0.75"), GOOD_PW)
                self.assertEqual(r5["nonce"], r4["nonce"])
                wait(lambda: (entry(r5["id"]) or {}).get("status") == "finalized", 90, "the replacement is finalized")
                self.assertTrue(entry(r4["id"])["status"].startswith("cancelled: replaced"), entry(r4["id"]))

                # a pending transaction overtaken by another one with the same nonce (sent elsewhere)
                s._send = lambda rec: None
                r6 = s.submit(s.prepare("transfer", friend, "0.1"), GOOD_PW); s._send = real_send
                ks = WC.load_keystore(kp); sk = WC.unlock(ks, GOOD_PW)
                low = sign_tx(reg, Tx(me, friend, 4 * PEB // 10, r6["nonce"], 0, SUITE, bytes.fromhex(ks["pubkey"])), sk, cid)
                with self.assertRaises(wallet.SubmitError) as e:  # the node's greeting names its minimum
                    asyncio.run(wallet.submit_open(low, "127.0.0.1", ports[1], net["network"], vs[1][1], chain_id=cid))
                self.assertIn("relays only transactions paying at least 96,500 peb", str(e.exception))
                other = sign_tx(reg, Tx(me, friend, 4 * PEB // 10, r6["nonce"], FEE, SUITE, bytes.fromhex(ks["pubkey"])), sk, cid)
                asyncio.run(wallet.submit_open(other, "127.0.0.1", ports[1], net["network"], vs[1][1], chain_id=cid))
                wait(lambda: not s.overview()["pending"], 90, "the other transaction is finalized")
                self.assertTrue(any(x["id"] == r6["id"] and x["status"].startswith("replaced") for x in s.overview()["history"]))

                # V-091: a transaction never included expires, and a copy broadcast later is refused
                real_exp = s.expiry_blocks; s.expiry_blocks = lambda: 3
                WC.RESEND_AFTER = 1e9; s._send = lambda rec: None
                r7 = s.submit(s.prepare("transfer", friend, "0.2"), GOOD_PW)
                s._send = real_send; s.expiry_blocks = real_exp
                self.assertEqual(r7["nonce"], 6)
                wait(lambda: (entry(r7["id"]) or {}).get("status", "").startswith("expired"), 90, "it expires")
                self.assertEqual(s.overview()["pending"], [])
                asyncio.run(wallet.submit_open(tx_from_dict(r7["tx"]), "127.0.0.1", ports[0], net["network"],
                                               vs[0][1], chain_id=cid))
                h7 = s.overview()["chain"]["finalized"]
                wait(lambda: s.overview()["chain"]["finalized"] >= h7 + 4, 60, "blocks after the late copy")
                self.assertEqual(s.overview()["chain"]["nonce"], 5, "the late copy was not included")
                p8 = s.prepare("transfer", friend, "0.2")
                self.assertEqual(p8.nonce, 6, "its nonce is free again")

                # stopping the node: nothing can be sent, and it stops cleanly
                s.node.stop()
                self.assertEqual(s.node.p.returncode, 0)
                time.sleep(0.5)
                self.assertFalse(s.node_status()["running"])
                with self.assertRaises(WC.WalletError) as e: s.prepare("transfer", friend, "1")
                self.assertIn("Start the node first", str(e.exception))
                with WC.ChainView(s.chain_db) as v:
                    self.assertEqual(v.account(me)["nonce"], 5, "1, 2, 3, then 4 (r5 reused r4's) and 5 (the other one)")
                    self.assertEqual(v.account(me)["bal"], 1000 * PEB - 350_000_000 + 3 * PEB - 25_000_000 - 75_000_000 - 40_000_000
                                     - 5 * FEE + 1000, "fees for r1, r2, r3, r5 and the other one; the tiny payment")
            finally:
                WC.RESEND_AFTER = WC_RESEND
                if s.node: s.node.stop()
                for p_ in procs: p_.terminate()
                for p_ in procs:
                    try: p_.wait(30)
                    except subprocess.TimeoutExpired: p_.kill()
                s.release()


if __name__ == "__main__":
    unittest.main(verbosity=2)
