"""
proto.wallet_gui: the Cairn desktop wallet (a window, built on proto.wallet_core).
Run: python -m proto.wallet_gui [wallet directory]      (default: ~/.cairn-wallet)

The window never does slow work itself: every wallet operation runs, one at a time, on a worker
thread, and the window shows the result. The wallet runs its own node (see proto.wallet_core) and
stops it when the window closes.
"""
from __future__ import annotations
import os, queue, sys, threading, time, traceback
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from . import wallet_core as WC
from .wallet_core import WalletError, format_crn, chunked, plain_crn
from .blocktime import iso as bt_iso

VOID, MIDNIGHT, SLATE, GLACIER, ICE = "#050810", "#101827", "#253D59", "#729BB9", "#E1EBF4"
WARN_BG, WARN_FG, BAD_FG, GOOD_FG = "#3A2E10", "#F2D27A", "#F29A8A", "#8FD6A8"
REFRESH_MS = 2000
KIND_LABEL = {"transfer": "Payment", "bond": "Stake", "unbond": "Unstake", "unjail": "Unjail"}


class Worker:
    """Runs wallet calls one at a time off the window's thread; results come back via `pump`."""
    def __init__(self, root, log_path):
        self.root = root; self.log_path = log_path
        self.jobs = queue.Queue(); self.done = queue.Queue(); self.busy = 0
        threading.Thread(target=self._run, daemon=True, name="wallet-worker").start()
        self._pump()

    def call(self, fn, *args, ok=None, err=None, **kw):
        self.busy += 1; self.jobs.put((fn, args, kw, ok, err))

    def _run(self):
        while True:
            fn, args, kw, ok, err = self.jobs.get()
            try:
                res = fn(*args, **kw); self.done.put((ok, res, None))
            except WalletError as e:
                self.done.put((err, None, str(e)))
            except Exception as e:                              # never lose an error: log it, then show it
                with open(self.log_path, "a") as f:
                    f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "".join(traceback.format_exception(e)) + "\n")
                self.done.put((err, None, f"Unexpected error: {e}. Details are in {self.log_path}."))

    def _pump(self):
        try:
            while True:
                cb, res, msg = self.done.get_nowait(); self.busy -= 1
                if msg is not None:
                    if cb: cb(msg)
                    else: messagebox.showerror("Cairn wallet", msg)
                elif cb:
                    cb(res)
        except queue.Empty:
            pass
        self.root.after(80, self._pump)


def style(root):
    s = ttk.Style(root); s.theme_use("clam")
    base = ("TkDefaultFont",)
    s.configure(".", background=MIDNIGHT, foreground=ICE, fieldbackground=VOID, bordercolor=SLATE,
                lightcolor=SLATE, darkcolor=SLATE, troughcolor=VOID, focuscolor=GLACIER, insertcolor=ICE)
    s.configure("TFrame", background=MIDNIGHT)
    s.configure("Card.TFrame", background=VOID)
    s.configure("TLabel", background=MIDNIGHT, foreground=ICE)
    s.configure("Card.TLabel", background=VOID, foreground=ICE)
    s.configure("Muted.TLabel", background=MIDNIGHT, foreground=GLACIER)
    s.configure("CardMuted.TLabel", background=VOID, foreground=GLACIER)
    s.configure("Big.TLabel", background=VOID, foreground=ICE, font=("TkDefaultFont", 20, "bold"))
    s.configure("Title.TLabel", background=MIDNIGHT, foreground=ICE, font=("TkDefaultFont", 15, "bold"))
    s.configure("Warn.TLabel", background=WARN_BG, foreground=WARN_FG, padding=8)
    s.configure("Bad.TLabel", background=MIDNIGHT, foreground=BAD_FG)
    s.configure("Good.TLabel", background=MIDNIGHT, foreground=GOOD_FG)
    s.configure("TButton", background=SLATE, foreground=ICE, padding=(12, 6), borderwidth=0)
    s.map("TButton", background=[("disabled", MIDNIGHT), ("active", GLACIER)], foreground=[("disabled", SLATE), ("active", VOID)])
    s.configure("Primary.TButton", background=GLACIER, foreground=VOID)
    s.map("Primary.TButton", background=[("disabled", SLATE), ("active", ICE)], foreground=[("disabled", GLACIER)])
    s.configure("TEntry", fieldbackground=VOID, foreground=ICE, padding=6)
    for w in ("TCheckbutton", "TRadiobutton"):
        s.configure(w, background=MIDNIGHT, foreground=ICE, indicatorforeground=VOID)
        s.map(w, background=[("active", MIDNIGHT)],
              indicatorbackground=[("selected", GLACIER), ("!selected", VOID)])
    s.configure("TNotebook", background=MIDNIGHT, borderwidth=0)
    s.configure("TNotebook.Tab", background=VOID, foreground=GLACIER, padding=(14, 6))
    s.map("TNotebook.Tab", background=[("selected", SLATE)], foreground=[("selected", ICE)])
    s.configure("Treeview", background=VOID, fieldbackground=VOID, foreground=ICE, rowheight=24, borderwidth=0)
    s.configure("Treeview.Heading", background=SLATE, foreground=ICE)
    s.map("Treeview", background=[("selected", SLATE)])
    root.configure(background=MIDNIGHT)
    root.option_add("*TCombobox*Listbox.background", VOID)


def mono():
    return ("Courier New", 11) if sys.platform == "win32" else ("Menlo", 12) if sys.platform == "darwin" else ("DejaVu Sans Mono", 11)


def labeled_entry(parent, label, var, show=None, width=60, font=None):
    ttk.Label(parent, text=label).pack(anchor="w", pady=(10, 2))
    e = ttk.Entry(parent, textvariable=var, show=show, width=width, font=font)
    e.pack(anchor="w", fill="x"); return e


# ---------------------------------------------------------------------------------------- setup
class Setup(ttk.Frame):
    """First run: network file -> wallet (new or restored) -> verified backup."""
    def __init__(self, app):
        super().__init__(app, padding=28); self.app = app; self.svc = app.svc
        self.body = None; self.show()

    def clear(self):
        if self.body: self.body.destroy()
        self.body = ttk.Frame(self); self.body.pack(fill="both", expand=True); return self.body

    def show(self):
        if not self.svc.settings.get("node"): self.step_network()
        elif not self.svc.ks: self.step_wallet()
        elif not self.svc.settings.get("backed_up"): self.step_backup()
        else: self.app.show_main()

    def header(self, b, n, title, text):
        ttk.Label(b, text=f"Step {n} of 3", style="Muted.TLabel").pack(anchor="w")
        ttk.Label(b, text=title, style="Title.TLabel").pack(anchor="w", pady=(2, 8))
        ttk.Label(b, text=text, wraplength=640, justify="left").pack(anchor="w")

    def step_network(self):
        b = self.clear()
        ttk.Label(b, text=WC.NOTICE, style="Warn.TLabel", wraplength=640).pack(anchor="w", fill="x", pady=(0, 16))
        self.header(b, 1, "Choose the network",
                    "Like Bitcoin's first wallet, this wallet runs its own copy of the network, so your "
                    "balance comes from your own computer, not someone else's server. Choose the network "
                    "file published by the network you want to join.")
        self.netfile = tk.StringVar(); self.local = tk.BooleanVar(value=False)
        row = ttk.Frame(b); row.pack(anchor="w", fill="x", pady=(12, 0))
        ttk.Entry(row, textvariable=self.netfile, width=56).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse…", command=lambda: self.netfile.set(
            filedialog.askopenfilename(title="Network file", filetypes=[("Network file", "*.json"), ("All files", "*")]) or self.netfile.get())
        ).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(b, text="Advanced: allow addresses on this computer or local network (test networks only)",
                        variable=self.local).pack(anchor="w", pady=(10, 0))
        self.msg = ttk.Label(b, text="", style="Bad.TLabel", wraplength=640); self.msg.pack(anchor="w", pady=8)
        self.next = ttk.Button(b, text="Continue", style="Primary.TButton", command=self.do_network); self.next.pack(anchor="e")

    def do_network(self):
        if not self.netfile.get().strip(): self.msg.config(text="Choose the network file first."); return
        self.next.state(["disabled"]); self.msg.config(text="")
        self.app.worker.call(self.svc.setup_node, self.netfile.get().strip(), self.local.get(),
                             ok=lambda _: self.show(), err=self.fail)

    def fail(self, m):
        self.msg.config(text=m)
        try: self.next.state(["!disabled"])
        except tk.TclError: pass

    def step_wallet(self):
        b = self.clear()
        self.header(b, 2, "Create your wallet",
                    "Your wallet is a file holding your key, locked with a password. The password is asked "
                    "for every transaction. There is no password reset: if you forget it, nobody can open "
                    "the wallet, including you.")
        try:                                               # V-089: the network the node was set up for
            n = WC.CN._jload(os.path.join(self.svc.node_dir, "network.json"))
            ttk.Label(b, text=f"Network {n['network']}, chain ID {n['chain_id']}. Check that this ID is the one "
                              "the network publishes (on its website, for example).", style="Muted.TLabel",
                      wraplength=640, justify="left").pack(anchor="w", pady=(8, 0))
        except (OSError, ValueError, KeyError):
            pass
        self.mode = tk.StringVar(value="new")
        ttk.Radiobutton(b, text="Create a new wallet", variable=self.mode, value="new", command=self._mode).pack(anchor="w", pady=(12, 0))
        ttk.Radiobutton(b, text="Restore from a backup file", variable=self.mode, value="restore", command=self._mode).pack(anchor="w")
        self.form = ttk.Frame(b); self.form.pack(anchor="w", fill="x")
        self.pw, self.pw2, self.restore = tk.StringVar(), tk.StringVar(), tk.StringVar()
        self.msg = ttk.Label(b, text="", style="Bad.TLabel", wraplength=640); self.msg.pack(anchor="w", pady=8)
        self.next = ttk.Button(b, text="Continue", style="Primary.TButton", command=self.do_wallet); self.next.pack(anchor="e")
        self._mode()

    def _mode(self):
        for w in self.form.winfo_children(): w.destroy()
        if self.mode.get() == "restore":
            row = ttk.Frame(self.form); ttk.Label(self.form, text="Backup file").pack(anchor="w", pady=(10, 2)); row.pack(anchor="w", fill="x")
            ttk.Entry(row, textvariable=self.restore, width=56).pack(side="left", fill="x", expand=True)
            ttk.Button(row, text="Browse…", command=lambda: self.restore.set(
                filedialog.askopenfilename(title="Wallet backup", filetypes=[("Wallet file", "*.json"), ("All files", "*")]) or self.restore.get())
            ).pack(side="left", padx=(8, 0))
            labeled_entry(self.form, "Password of that wallet", self.pw, show="•")
        else:
            labeled_entry(self.form, f"Password (at least {WC.MIN_PASSWORD} characters; a few unrelated words work well)", self.pw, show="•")
            labeled_entry(self.form, "Type it again", self.pw2, show="•")

    def do_wallet(self):
        self.next.state(["disabled"]); self.msg.config(text="Working… (protecting the key takes a moment)", style="Muted.TLabel")
        pw, pw2 = self.pw.get(), self.pw2.get()
        def done(_):
            self.pw.set(""); self.pw2.set(""); self.show()
        def bad(m): self.msg.config(style="Bad.TLabel"); self.fail(m)
        if self.mode.get() == "restore":
            self.app.worker.call(self.svc.open_wallet, self.restore.get().strip(), pw, ok=done, err=bad)
        else:
            self.app.worker.call(self.svc.create_wallet, pw, pw2, ok=done, err=bad)

    def step_backup(self):
        b = self.clear()
        self.header(b, 3, "Back up your wallet",
                    "Save a copy of your wallet file somewhere other than this computer, such as a USB stick. "
                    "The copy is encrypted: it needs your password. Anyone with the file and the password can "
                    "spend your CRN; with neither, nobody can, including you. The wallet checks the copy by "
                    "opening it with your password.")
        ttk.Label(b, text="Your address", style="Muted.TLabel").pack(anchor="w", pady=(14, 0))
        ttk.Label(b, text=chunked(self.svc.address), font=mono()).pack(anchor="w")
        self.dest, self.pw = tk.StringVar(), tk.StringVar()
        row = ttk.Frame(b); ttk.Label(b, text="Save the backup as").pack(anchor="w", pady=(12, 2)); row.pack(anchor="w", fill="x")
        ttk.Entry(row, textvariable=self.dest, width=56).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Choose…", command=lambda: self.dest.set(
            filedialog.asksaveasfilename(title="Save wallet backup", defaultextension=".json",
                                         initialdir=os.path.expanduser("~"),
                                         initialfile=f"cairn-wallet-backup-{self.svc.address[-8:]}.json") or self.dest.get())
        ).pack(side="left", padx=(8, 0))
        labeled_entry(b, "Wallet password", self.pw, show="•")
        self.msg = ttk.Label(b, text="", style="Bad.TLabel", wraplength=640); self.msg.pack(anchor="w", pady=8)
        self.next = ttk.Button(b, text="Save and check the backup", style="Primary.TButton", command=self.do_backup); self.next.pack(anchor="e")

    def do_backup(self):
        if not self.dest.get().strip(): self.msg.config(text="Choose where to save the backup."); return
        self.next.state(["disabled"]); self.msg.config(text="Saving and checking…", style="Muted.TLabel")
        def done(_):
            self.pw.set("")
            messagebox.showinfo("Backup saved", f"Backup saved and checked:\n{self.dest.get()}\n\n"
                                "Now move or copy it off this computer.")
            self.show()
        def bad(m): self.msg.config(style="Bad.TLabel"); self.fail(m)
        self.app.worker.call(self.svc.backup, self.dest.get().strip(), self.pw.get(), ok=done, err=bad)


# ---------------------------------------------------------------------------------------- review
class Review(tk.Toplevel):
    """Everything about a transaction, then the password; nothing is signed before this."""
    def __init__(self, app, p: WC.Prepared, on_sent):
        super().__init__(app); self.app = app; self.p = p; self.on_sent = on_sent
        self.title("Review transaction"); self.configure(background=MIDNIGHT); self.transient(app); self.resizable(False, False)
        f = ttk.Frame(self, padding=22); f.pack(fill="both")
        ttk.Label(f, text=f"Review: {KIND_LABEL[p.kind]}", style="Title.TLabel").pack(anchor="w")
        grid = ttk.Frame(f); grid.pack(anchor="w", pady=10)
        rows = []
        if p.kind == "transfer":
            shown = chunked(p.to)
            if p.confirm_unknown:                          # V-090: mark the group the user must type
                g = shown.split(" "); k = p.check_at // WC.RETYPE; g[k] = "[" + g[k] + "]"; shown = " ".join(g)
            rows.append(("To", shown, True))
            if p.to != self.app.svc.address:
                rows.append(("Paid before", "No: first payment from this wallet to this address" if p.last_sent is None
                             else "Yes, last on " + time.strftime("%d %b %Y %H:%M", time.localtime(p.last_sent)), False))
        if p.kind != "unjail":
            rows.append(("Amount", format_crn(p.amount), False))
        rows += [("Fee", format_crn(p.fee), False)]
        if p.kind == "transfer":
            rows.append(("Total leaving your wallet", format_crn(p.amount + p.fee), False))
        rows += [("Available balance afterwards", format_crn(p.balance_after), False),
                 ("Transaction number (nonce)", str(p.nonce), False)]
        if p.exp:
            rows.append(("Valid until", f"block {p.exp:,} (about an hour); if it is not included by then, "
                                        "it never will be", False))
        for i, (k, v, big) in enumerate(rows):
            ttk.Label(grid, text=k, style="Muted.TLabel").grid(row=i, column=0, sticky="nw", padx=(0, 16), pady=3)
            ttk.Label(grid, text=v, font=mono() if big else None, wraplength=460).grid(row=i, column=1, sticky="w", pady=3)
        for w in p.warnings:
            ttk.Label(f, text=w, style="Warn.TLabel", wraplength=560, justify="left").pack(anchor="w", fill="x", pady=(4, 0))
        self.retyped = tk.StringVar(); self.retyped.trace_add("write", lambda *a: self._ready())
        if p.confirm_unknown:
            ttk.Label(f, text=f"Type {p.check_label()} of the address, the group marked [ ] above, from wherever "
                              "you got it (not from this window; pasting is turned off here)",
                      wraplength=560).pack(anchor="w", pady=(10, 2))
            r = ttk.Entry(f, textvariable=self.retyped, width=14, font=mono()); r.pack(anchor="w")
            for ev in ("<<Paste>>", "<<PasteSelection>>", "<Control-v>", "<Shift-Insert>", "<Button-2>"):
                r.bind(ev, lambda e: "break")              # typed, not pasted
            self.retype_entry = r
        self.pw = tk.StringVar(); self.pw.trace_add("write", lambda *a: self._ready())
        e = labeled_entry(f, "Wallet password (to sign this one transaction)", self.pw, show="•", width=44)
        e.bind("<Return>", lambda ev: self.send())
        self.msg = ttk.Label(f, text="", style="Bad.TLabel", wraplength=560); self.msg.pack(anchor="w", pady=6)
        row = ttk.Frame(f); row.pack(anchor="e")
        ttk.Button(row, text="Cancel", command=self.destroy).pack(side="left", padx=(0, 8))
        self.go = ttk.Button(row, text="Sign and send", style="Primary.TButton", command=self.send); self.go.pack(side="left")
        self._ready(); (self.retype_entry if p.confirm_unknown else e).focus_set(); self.grab_set()

    def _retype_ok(self):
        return not self.p.confirm_unknown or len("".join(self.retyped.get().split())) == WC.RETYPE

    def _ready(self):
        ok = self._retype_ok() and bool(self.pw.get()) and not getattr(self, "_busy", False)
        self.go.state(["!disabled"] if ok else ["disabled"])

    def send(self):
        if getattr(self, "_busy", False): return           # one attempt at a time (Enter pressed twice)
        if not (self._retype_ok() and self.pw.get()): return
        self._busy = True
        self.go.state(["disabled"]); self.msg.config(text="Signing and sending…", style="Muted.TLabel")
        pw = self.pw.get(); self.pw.set("")
        def ok(rec):
            self._busy = False; self.destroy(); self.on_sent(rec)
        def bad(m):
            self._busy = False
            self.msg.config(text=m, style="Bad.TLabel"); self._ready()
        self.app.worker.call(self.app.svc.submit, self.p, pw, retyped=self.retyped.get(), ok=ok, err=bad)


# ---------------------------------------------------------------------------------------- main
class Main(ttk.Frame):
    def __init__(self, app):
        super().__init__(app); self.app = app; self.svc = app.svc; self.ov = None
        top = ttk.Frame(self, padding=(18, 12)); top.pack(fill="x")
        ttk.Label(top, text="Cairn", style="Title.TLabel").pack(side="left")
        self.status = ttk.Label(top, text="Starting…", style="Muted.TLabel"); self.status.pack(side="right")
        ttk.Label(self, text=WC.NOTICE, style="Warn.TLabel", wraplength=860).pack(fill="x", padx=18)
        self.nb = ttk.Notebook(self); self.nb.pack(fill="both", expand=True, padx=18, pady=12)
        self.tabs = {}
        for name in ("Overview", "Send", "Staking", "History", "Node"):
            f = ttk.Frame(self.nb, padding=16); self.nb.add(f, text=name); self.tabs[name] = f
        self.build_overview(); self.build_send(); self.build_staking(); self.build_history(); self.build_node()

    # ---- overview ----
    def build_overview(self):
        f = self.tabs["Overview"]
        ttk.Label(f, text="Your address (share this to receive CRN)", style="Muted.TLabel").pack(anchor="w")
        row = ttk.Frame(f); row.pack(anchor="w", fill="x", pady=(2, 14))
        self.addr_var = tk.StringVar(value=self.svc.address)
        ttk.Entry(row, textvariable=self.addr_var, state="readonly", font=mono(), width=76).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Copy", command=self.copy_addr).pack(side="left", padx=(8, 0))
        cards = ttk.Frame(f); cards.pack(fill="x")
        self.cards = {}
        for i, (key, label) in enumerate([("bal", "Available"), ("stake", "Staked"), ("locked", "Locked (part of staked)"),
                                          ("unb", "Being unstaked")]):
            c = ttk.Frame(cards, style="Card.TFrame", padding=14); c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1)
            ttk.Label(c, text=label, style="CardMuted.TLabel").pack(anchor="w")
            v = ttk.Label(c, text="–", style="Big.TLabel"); v.pack(anchor="w"); self.cards[key] = v
        self.final_note = ttk.Label(f, text="", style="Muted.TLabel", wraplength=820); self.final_note.pack(anchor="w", pady=(12, 0))
        self.pending_note = ttk.Label(f, text="", style="Muted.TLabel", wraplength=820); self.pending_note.pack(anchor="w")

    def copy_addr(self):
        self.clipboard_clear(); self.clipboard_append(self.svc.address)
        self.status.config(text="Address copied")

    # ---- send ----
    def build_send(self):
        f = self.tabs["Send"]
        least = plain_crn(self.svc.min_fee())
        self.to, self.amount, self.fee = tk.StringVar(), tk.StringVar(), tk.StringVar(value=least)
        labeled_entry(f, "Send to (paste the address; do not type it)", self.to, font=mono(), width=76)
        labeled_entry(f, "Amount (CRN)", self.amount, width=24)
        labeled_entry(f, f"Fee (CRN; at least {least}, paid to the validator that includes it)", self.fee, width=24)
        self.send_msg = ttk.Label(f, text="", style="Bad.TLabel", wraplength=820); self.send_msg.pack(anchor="w", pady=8)
        self.review_btn = ttk.Button(f, text="Review…", style="Primary.TButton", command=self.review_send)
        self.review_btn.pack(anchor="w")

    def review_send(self):
        self.send_msg.config(text="")
        def ok(p):
            Review(self.app, p, self.sent)
        self.app.worker.call(self.svc.prepare, "transfer", self.to.get(), self.amount.get(), self.fee.get(),
                             ok=ok, err=lambda m: self.send_msg.config(text=m))

    def sent(self, rec):
        self.to.set(""); self.amount.set(""); self.fee.set(plain_crn(self.svc.min_fee()))
        self.stake_fee.set(plain_crn(self.svc.min_fee()))
        note = f" ({rec['note']})" if rec.get("note") else ""
        messagebox.showinfo("Sent", f"{KIND_LABEL[rec['kind']]} handed to your node{note}.\n\n"
                            "It is final once a finalized block includes it: follow it under History.")
        self.nb.select(self.tabs["History"]); self.app.refresh()

    # ---- staking ----
    def build_staking(self):
        f = self.tabs["Staking"]
        self.stake_text = tk.StringVar(value="")
        ttk.Label(f, textvariable=self.stake_text, wraplength=820, justify="left").pack(anchor="w")
        least = plain_crn(self.svc.min_fee())
        self.stake_amount, self.stake_fee = tk.StringVar(), tk.StringVar(value=least)
        labeled_entry(f, "Amount (CRN)", self.stake_amount, width=24)
        labeled_entry(f, f"Fee (CRN; at least {least})", self.stake_fee, width=24)
        row = ttk.Frame(f); row.pack(anchor="w", pady=10)
        for kind, label in (("bond", "Stake…"), ("unbond", "Unstake…"), ("unjail", "Unjail…")):
            ttk.Button(row, text=label, command=lambda k=kind: self.review_stake(k)).pack(side="left", padx=(0, 8))
        self.stake_msg = ttk.Label(f, text="", style="Bad.TLabel", wraplength=820); self.stake_msg.pack(anchor="w")
        ttk.Label(f, text="Staking makes you a validator candidate; your node must then run as a validator "
                          "(see the node guide). Staked CRN can be burned for double-signing, and unstaked CRN "
                          "returns to your balance only after the unbonding delay.",
                  style="Muted.TLabel", wraplength=820, justify="left").pack(anchor="w", pady=(14, 0))

    def review_stake(self, kind):
        self.stake_msg.config(text="")
        self.app.worker.call(self.svc.prepare, kind, "", self.stake_amount.get() if kind != "unjail" else "0",
                             self.stake_fee.get(), ok=lambda p: Review(self.app, p, self.sent),
                             err=lambda m: self.stake_msg.config(text=m))

    # ---- history ----
    def build_history(self):
        f = self.tabs["History"]
        cols = ("when", "type", "amount", "address", "status", "block")
        self.tree = ttk.Treeview(f, columns=cols, show="headings", height=14)
        for c, w, t in zip(cols, (125, 70, 130, 235, 230, 70), ("When", "Type", "Amount", "Address", "Status", "Block")):
            self.tree.heading(c, text=t, anchor="w"); self.tree.column(c, width=w, minwidth=50, anchor="w", stretch=(c == "status"))
        self.tree.pack(fill="both", expand=True)
        row = ttk.Frame(f); row.pack(anchor="w", pady=(10, 0))
        ttk.Button(row, text="Copy transaction ID", command=self.copy_txid).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="Cancel pending transactions…", command=self.forget).pack(side="left")
        self.hist_note = ttk.Label(f, text="", style="Muted.TLabel", wraplength=820); self.hist_note.pack(anchor="w", pady=(8, 0))

    def copy_txid(self):
        sel = self.tree.selection()
        if sel: self.clipboard_clear(); self.clipboard_append(sel[0]); self.status.config(text="Transaction ID copied")

    def forget(self):
        if not (self.ov and self.ov.get("pending")):
            messagebox.showinfo("Nothing pending", "No transactions are waiting."); return
        if messagebox.askyesno("Cancel pending transactions",
                               "The wallet stops resending its pending transactions, and your next transaction "
                               "takes their place. A node may still hold a copy, so until each one expires "
                               "(about an hour after you made it) it could still be included instead; never "
                               "both. History shows when each one can no longer be included. Continue?"):
            self.app.worker.call(self.svc.forget_pending, ok=lambda n: self.app.refresh())

    # ---- node ----
    def build_node(self):
        f = self.tabs["Node"]
        self.node_vars = {}
        grid = ttk.Frame(f); grid.pack(anchor="w")
        for i, (k, label) in enumerate([("state", "Node"), ("network", "Network"), ("chain_id", "Chain ID"),
                                        ("node", "Node identity"),
                                        ("height", "Height (finalized)"), ("peers", "Connections"),
                                        ("validators", "Validators"), ("software", "Software"), ("dir", "Data folder")]):
            ttk.Label(grid, text=label, style="Muted.TLabel").grid(row=i, column=0, sticky="w", padx=(0, 16), pady=2)
            v = tk.StringVar(value="–"); self.node_vars[k] = v
            ttk.Label(grid, textvariable=v).grid(row=i, column=1, sticky="w", pady=2)
        self.node_vars["dir"].set(self.svc.node_dir)
        row = ttk.Frame(f); row.pack(anchor="w", pady=10)
        self.start_btn = ttk.Button(row, text="Start node", command=self.app.start_node); self.start_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(row, text="Stop node", command=self.app.stop_node); self.stop_btn.pack(side="left")
        self.log = tk.Text(f, height=12, background=VOID, foreground=GLACIER, insertbackground=ICE, relief="flat",
                           font=mono(), wrap="none")
        self.log.pack(fill="both", expand=True); self.log.configure(state="disabled")

    # ---- refresh ----
    def render(self, ov):
        self.ov = ov; nd = ov["node"]; ch = ov.get("chain")
        if nd.get("running"):
            if nd["synced"]:
                self.status.config(text=f"Synced · block {nd.get('height', 0):,} · {nd.get('peers', 0)} connections", style="Good.TLabel")
            else:
                self.status.config(text=f"Catching up · block {nd.get('height', 0):,} of {max(nd.get('best_peer_height') or 0, nd.get('height') or 0):,}"
                                   + ("" if nd.get("peers") else " · looking for peers"), style="Muted.TLabel")
        elif nd.get("exit_code") not in (None, 0):
            self.status.config(text=f"Node stopped with an error (code {nd['exit_code']}): see the Node tab", style="Bad.TLabel")
        else:
            self.status.config(text="Node stopped · balances may be out of date", style="Bad.TLabel")
        if ch:
            st = ov.get("stake") or {}
            lk = st.get("lock"); unb = sum(a for _h, a in st.get("unbonding", []))
            self.cards["bal"].config(text=format_crn(ch["balance"]))
            self.cards["stake"].config(text=format_crn(ch["stake"]))
            self.cards["locked"].config(text=format_crn(lk["locked_now"]) if lk else "none")
            self.cards["unb"].config(text=format_crn(unb))
            self.final_note.config(text="Balances are final." if ch["finalized"] >= ch["height"] else
                                   f"Balances include {ch['height'] - ch['finalized']} block(s) not yet final.")
            pend = ov.get("pending") or []
            self.pending_note.config(text=f"{len(pend)} transaction(s) waiting to be included." if pend else "")
            self.stake_text.set(stake_summary(st, ch) if st else "Staking is not available on this network.")
            self.fill_history(pend, ov.get("history") or [])
        for k in ("network", "chain_id", "node", "software"):
            self.node_vars[k].set(nd.get(k) or "–")
        self.node_vars["state"].set("running" + (" (synced)" if nd.get("synced") else " (catching up)") if nd.get("running") else "stopped")
        self.node_vars["height"].set(f"{nd.get('height', 0):,} ({nd.get('finalized', 0):,})" if nd.get("height") is not None else "–")
        self.node_vars["peers"].set(f"{nd.get('peers', 0)} ({nd.get('inbound', 0)} inbound)")
        self.node_vars["validators"].set(str(nd.get("validators", "–")))
        self.start_btn.state(["disabled"] if nd.get("running") else ["!disabled"])
        self.stop_btn.state(["!disabled"] if nd.get("ours") else ["disabled"])
        self.log.configure(state="normal"); self.log.delete("1.0", "end"); self.log.insert("end", ov.get("log", "")); self.log.configure(state="disabled")

    def fill_history(self, pending, entries):
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        def when(t): return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "–"
        for p in sorted(pending, key=lambda p: p["nonce"]):
            st = p["status"] + (f" · {p['note']}" if p.get("note") else "")
            self.tree.insert("", "end", iid=p["id"], values=(when(p["created"]), KIND_LABEL[p["kind"]],
                             "−" + format_crn(p["amount"] + p["fee"]), chunked(p["to"])[:31] + "…", st, "–"))
        for e in entries:
            if self.tree.exists(e["id"]): continue
            sign = "+" if e["dir"] == "in" else "−"
            amt = e["amount"] if e["dir"] == "in" else e["amount"] + e["fee"]
            self.tree.insert("", "end", iid=e["id"], values=(when(e["time"]), KIND_LABEL.get(e["kind"], e["kind"]),
                             sign + format_crn(amt), chunked(e["counterparty"] or "")[:31] + "…", e["status"], e["height"] or "–"))
        keep = [s for s in sel if self.tree.exists(s)]
        if keep: self.tree.selection_set(keep)
        self.hist_note.config(text="History shows payments this wallet sent or received since it started "
                                   "following the chain. Never copy an address from here to pay it: scammers send "
                                   "tiny payments from addresses that look like ones you use.")


def stake_summary(st, ch) -> str:
    pb = st.get("params", {}); lines = []
    if st.get("tombstoned"): lines.append("Removed for double-signing: this address can never validate again.")
    elif st.get("jailed_until"):
        lines.append(f"Jailed for being offline. You can unjail from block {st['jailed_until']:,}.")
    elif st.get("in_set_now"): lines.append(f"Validating, with a voting weight of {format_crn(st['weight_now'])}, in a set of {st['set_size_now']} validators.")
    if st.get("in_set_scheduled") and st.get("weight_scheduled", ch["stake"]) < ch["stake"]:   # V-103
        lines.append(f"{format_crn(ch['stake'] - st['weight_scheduled'])} of your stake does not vote yet: the stake "
                     "entering the set in one epoch must stay below a third of it, so it joins over the next epochs.")
    if st.get("penalty_pending"):                                                                  # V-107
        lines.append("A double-sign penalty is not settled yet; your stake is held until it is.")
    elif st.get("in_set_scheduled"): lines.append("Admitted: joins the validator set at a scheduled block.")
    elif st.get("candidate"): lines.append(f"Candidate: considered at block {st.get('next_boundary', 0):,}.")
    elif ch["stake"]: lines.append("Staked but not a candidate (larger stakes filled the list). Stake more or unstake.")
    else: lines.append("Not staking.")
    if pb: lines.append(f"Minimum stake: {format_crn(pb['min_bond'])}. Unstaked CRN returns after {pb['unbond_delay']:,} blocks"
                        + (f" and at least {pb['unbond_time'] / 86400:.1f} days." if pb.get("unbond_time") else "."))
    lk = st.get("lock")
    if lk:
        free = max(0, ch["stake"] - lk["locked_now"])
        lines.append(f"Locked: {format_crn(lk['locked_now'])} of a starting lock of {format_crn(lk['amount'])}. Nothing is "
                     f"released until after {lk.get('cliff_utc', lk['cliff'])}; all of it by {lk.get('end_utc', lk['end'])} "
                     f"(UTC, by the chain's clock). You can unstake {format_crn(free)} now.")
    for u in st.get("unbonding_detail") or [{"amount": a, "height": r, "not_before": None} for r, a in st.get("unbonding", [])]:
        lines.append(f"Unstaking {format_crn(u['amount'])}: back in your balance at block {u['height']:,}"
                     + (f", and not before {bt_iso(u['not_before'])} UTC (chain time)." if u.get("not_before") else "."))
    return "\n".join(lines)


# ---------------------------------------------------------------------------------------- app
class App(tk.Tk):
    def __init__(self, home: str):
        super().__init__()
        self.title("Cairn wallet"); self.geometry("940x660"); self.minsize(820, 560)
        style(self)
        self.svc = WC.WalletService(home)
        self.worker = Worker(self, os.path.join(self.svc.home, "wallet.log"))
        self.report_callback_exception = self._tk_error
        self.view = None; self._refreshing = False; self._closing = False
        self.protocol("WM_DELETE_WINDOW", self.close)
        try:
            self.svc.acquire()
        except WalletError as e:
            messagebox.showerror("Cairn wallet", str(e)); self.destroy(); return
        self.show_setup() if not self.svc.is_set_up() else self.show_main()

    def _tk_error(self, exc, val, tb):
        with open(os.path.join(self.svc.home, "wallet.log"), "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + "".join(traceback.format_exception(exc, val, tb)) + "\n")
        messagebox.showerror("Cairn wallet", f"Unexpected error: {val}. Details are in wallet.log.")

    def swap(self, view):
        if self.view: self.view.destroy()
        self.view = view; view.pack(fill="both", expand=True)

    def show_setup(self): self.swap(Setup(self))

    def show_main(self):
        self.swap(Main(self)); self.start_node(); self.after(300, self.refresh)

    def start_node(self):
        self.worker.call(self.svc.node.start, ok=lambda _: self.refresh())

    def stop_node(self):
        self.worker.call(self.svc.node.stop, ok=lambda _: self.refresh())

    def refresh(self):
        if self._refreshing or self._closing or not isinstance(self.view, Main): return
        self._refreshing = True
        def job():
            self.svc.poll(); ov = self.svc.overview(); ov["log"] = self.svc.node.log_tail(60); return ov
        def done(ov):
            self._refreshing = False
            if isinstance(self.view, Main) and not self._closing: self.view.render(ov)
        def bad(m):
            self._refreshing = False
            if isinstance(self.view, Main): self.view.status.config(text=m, style="Bad.TLabel")
        self.worker.call(job, ok=done, err=bad)

    def tick(self):
        self.refresh(); self.after(REFRESH_MS, self.tick)

    def close(self):
        if self._closing: return
        self._closing = True
        if isinstance(self.view, Main): self.view.status.config(text="Stopping the node…", style="Muted.TLabel")
        def done(_=None):
            self.svc.release(); self.destroy()
        self.worker.call(lambda: self.svc.node and self.svc.node.stop(), ok=done, err=lambda m: done())


def main(argv):
    home = argv[0] if argv else os.path.join(os.path.expanduser("~"), ".cairn-wallet")
    app = App(home)
    try:
        if app.winfo_exists():
            app.after(REFRESH_MS, app.tick); app.mainloop()
    except tk.TclError:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
