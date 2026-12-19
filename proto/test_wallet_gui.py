"""
proto.test_wallet_gui: the desktop wallet's window, driven the way a person would use it, against a
live network (four validators as separate processes; the wallet starts its own node).
Run: python -m proto.test_wallet_gui           (needs Tkinter and a display; skipped otherwise)

Setup: the network step, restoring a wallet file (copied into the wallet folder), the backup step
(the main window is not reachable before a checked backup). Main window: the node syncs and the
status says so; the balance card shows the genesis balance; a payment to an address the chain has
never seen cannot be signed until 8 of its characters (a group chosen at random) are typed (pasting is blocked; a wrong
ending is refused) and a password typed; a wrong password is refused in the dialog; the payment is followed to "finalized" in History and the balance drops by
exactly the amount; the staking tab describes the account; closing the window stops the node and
releases the wallet folder.
"""
import json, os, subprocess, sys, tempfile, time, unittest
try:
    import tkinter as tk
    HAVE_TK = bool(os.environ.get("DISPLAY") or sys.platform in ("win32", "darwin"))
except ImportError:
    HAVE_TK = False
from . import wallet_core as WC
from .crypto_core import address
from .evidence import SUITE
from .monetary import PEB
from .test_cairn_node import ENV, ROOT, keyfile, network, free_ports, py

PW = "correct horse battery"


@unittest.skipUnless(HAVE_TK, "needs Tkinter and a display")
class TestWindow(unittest.TestCase):
    def test_setup_send_close(self):
        from . import wallet_gui as G
        shown = []
        for name in ("showinfo", "showerror", "showwarning"):
            setattr(G.messagebox, name, lambda title, msg, _n=name, **k: shown.append((_n, title, msg)))
        G.messagebox.askyesno = lambda *a, **k: True
        with tempfile.TemporaryDirectory() as d:
            kp = os.path.join(d, "mine.json"); WC.create_keystore(kp, PW, PW)
            me = WC.load_keystore(kp)["address"]
            vs = [keyfile(d, f"v{i}") for i in range(4)]
            ports = free_ports(4); netp, net = network(d, [a for _p, a in vs], me, ports)
            dest = address(SUITE, WC.wallet.reg.get(SUITE).keygen()[0])
            procs = []
            for i, (k, _a) in enumerate(vs):
                nd = os.path.join(d, f"v{i}")
                code, out = py("-m", "proto.cairn_node", "init", nd, netp, "--key", k, "--host", "127.0.0.1",
                               "--port", ports[i], "--local"); self.assertEqual(code, 0, out)
                with open(nd + ".log", "a") as log:
                    procs.append(subprocess.Popen([sys.executable, "-m", "proto.cairn_node", "run", nd], env=ENV,
                                                  cwd=ROOT, stdout=log, stderr=subprocess.STDOUT))
            home = os.path.join(d, "home"); app = G.App(home)

            def until(cond, secs, what):
                t = time.time() + secs
                while time.time() < t:
                    app.update();
                    if cond(): return
                    time.sleep(0.05)
                self.fail(f"timed out: {what() if callable(what) else what}; dialogs: {shown[-3:]}")
            try:
                s = app.view; self.assertIsInstance(s, G.Setup)
                s.netfile.set(netp); s.local.set(True); s.do_network()
                until(lambda: hasattr(app.view, "mode"), 30, "the wallet step")
                s.mode.set("restore"); s._mode(); s.restore.set(kp); s.pw.set(PW); s.do_wallet()
                until(lambda: hasattr(app.view, "dest"), 60, "the backup step")
                self.assertEqual(app.svc.settings["keystore"], os.path.join(app.svc.home, "wallet.json"), "copied in")
                s.dest.set(os.path.join(d, "backup.json")); s.pw.set("wrong password!!"); s.do_backup()
                until(lambda: "Wrong password" in str(s.msg.cget("text")), 30, "a wrong backup password is refused")
                self.assertFalse(os.path.exists(os.path.join(d, "backup.json")))
                s.pw.set(PW); s.do_backup()
                until(lambda: isinstance(app.view, G.Main), 60, "the main window after a checked backup")
                self.assertTrue(any(t == "Backup saved" for _n, t, _m in shown))
                m = app.view; app.after(G.REFRESH_MS, app.tick)

                until(lambda: m.status.cget("text").startswith("Synced"), 120, "the node syncs")
                until(lambda: m.cards["bal"].cget("text") == "1,000 CRN", 30, "the balance card")

                self.assertEqual(m.fee.get(), "0.000965", "the fee starts at the node's minimum")
                m.to.set(" " + dest + "\n"); m.amount.set("12.5"); m.review_send()
                until(lambda: any(isinstance(w, G.Review) for w in app.winfo_children()), 30, "the review dialog")
                r = next(w for w in app.winfo_children() if isinstance(w, G.Review))
                self.assertIn("disabled", r.go.state(), "nothing to sign with yet")
                def texts(w):
                    out = [str(w.cget("text"))] if w.winfo_class() == "TLabel" else []
                    for c in w.winfo_children(): out += texts(c)
                    return out
                self.assertIn("No: first payment from this wallet to this address", texts(r))
                r.pw.set("wrong password!!"); app.update()
                self.assertIn("disabled", r.go.state(), "the unknown address is not confirmed")
                r.retype_entry.event_generate("<<Paste>>"); app.update()
                self.assertEqual(r.retyped.get(), "", "pasting into the confirmation box does nothing")
                c = r.p.check_chars()
                self.assertIn("[" + c + "]", " ".join(texts(r)), "the group to type is marked")
                r.retyped.set(("q" if c[0] != "q" else "p") + c[1:]); r._ready()
                self.assertNotIn("disabled", r.go.state(), "8 characters typed")
                r.send(); until(lambda: "do not match this address" in str(r.msg.cget("text")), 30, "a wrong ending is refused")
                self.assertEqual(r.pw.get(), "", "the password box is cleared after every attempt")
                r.retyped.set(c); r.pw.set("wrong password!!"); app.update()
                self.assertNotIn("disabled", r.go.state())
                r.send(); until(lambda: "Wrong password" in str(r.msg.cget("text")), 30, "wrong password refused")
                r.pw.set(PW); r.send()
                until(lambda: any(t == "Sent" for _n, t, _m in shown), 30,
                      lambda: "sent; the review says: " + str(r.msg.cget("text")))
                def row_status():
                    for iid in m.tree.get_children():
                        v = m.tree.item(iid, "values")
                        if v[2] == "−12.500965 CRN": return v[4]   # amount plus the minimum fee
                until(lambda: row_status() == "finalized", 90, "the payment is finalized in History")
                until(lambda: m.cards["bal"].cget("text") == "987.499035 CRN", 30, "the balance drops by amount and fee")
                self.assertIn("Not staking", m.stake_text.get())
                errors = [x for x in shown if x[0] == "showerror"]
                self.assertEqual(errors, [], errors)

                app.close()
                until(lambda: not app.winfo_exists(), 60, "the window closes")
            except tk.TclError:
                if not getattr(app, "_closing", False): raise   # a Tk error before closing is a failure
                # otherwise the window is gone: closed
            finally:
                if app.svc.node and app.svc.node.p and app.svc.node.p.poll() is None: app.svc.node.stop()
                for p_ in procs: p_.terminate()
                for p_ in procs:
                    try: p_.wait(30)
                    except subprocess.TimeoutExpired: p_.kill()
            self.assertEqual(app.svc.node.p.returncode, 0, "the wallet stopped its node cleanly")
            self.assertFalse(os.path.exists(os.path.join(home, "wallet.lock")), "the wallet folder is released")


if __name__ == "__main__":
    unittest.main(verbosity=2)
