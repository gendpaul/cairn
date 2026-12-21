"""
proto.wallet_core: the engine of the desktop wallet (proto.wallet_gui), with no user interface code.

Like Bitcoin's first release, the desktop wallet runs its own full node: balances and history come
from this computer's copy of the chain, checked block by block, not from someone else's server. The
wallet starts and stops that node (python -m proto.cairn_node) and reads the node's database
read-only; it submits transactions to the node over the node's authenticated connection, pinned to the
node's network and identity.

Safety rules this module enforces (the GUI only displays them):
- the keystore is encrypted (scrypt n=2^17, 128 MiB, + AES-GCM); the key is decrypted only to sign
  one transaction, after the password is entered for that transaction, and is checked against its
  address before use;
- the wallet must be backed up, and a backup counts only once it has been read back and unlocked;
- amounts are exact integers (no floating point anywhere);
- every transaction is run against the chain's own rules first, after this wallet's still-pending
  ones, so a mistake is reported before anything is signed; nonces account for pending transactions;
- addresses carry a checksum (Bech32m), so a mistyped address is refused outright; a valid address
  the chain has never seen must be confirmed by typing its last 8 characters (from wherever the user
  got it: a wrong but valid address copied from the wrong place passes a checksum);
- the first payment from this wallet to any address must be confirmed by typing its last 8
  characters (whether or not other people have used it); later payments show when it was last used;
- sending needs a running, synced node;
- a signed transaction is saved before it is sent, followed until a finalized block contains it,
  and resent while it is not included; one wallet process per wallet directory.
"""
from __future__ import annotations
import asyncio, hashlib, json, os, re, secrets, socket, sqlite3, subprocess, sys, time
from dataclasses import dataclass, field
from pathlib import Path

from . import admission as adm
from . import cairn_node as CN
from . import blocktime, codec, wallet
from . import transport as T
from .admission import AdmissionParams
from .consensus_min import Tx, sign_tx, apply_tx, overlay
from .crypto_core import address, address_of_record, parse_address, AddressError, ADDR_LEN
from .monetary import PEB
from .p2p import tx_to_dict, tx_from_dict
from .txmodel import State, ACCT

APP_KDF = "scrypt-n131072-r8-p1"
SUITE = wallet.SUITE
MIN_PASSWORD = 12
RETYPE = 8                    # characters of a never-seen address the user must type to confirm it
# V-090: which 8 characters is chosen at random for each payment, from the middle of the address.
# Address-poisoning look-alikes are made to match the start and the end (what people glance at),
# so a fixed check on the last characters asked for exactly what an attacker grinds.
CHECK_GROUPS = range(1, 7)    # groups of 8 (as on the review screen): characters 9 to 56 of 65
ADDR_FIXED = len("crn1qqq")   # the part every address shares
DUST = 100_000                # pebbles: an incoming payment below this is flagged (V-090)


def looks_alike(a: str, b: str) -> bool:
    """Two different addresses that share the start and end people compare by eye (V-090). Random
    addresses match like this about once in a billion pairs; poisoning look-alikes are made to."""
    if a == b: return False
    x, y = a[ADDR_FIXED:], b[ADDR_FIXED:]
    pre = len(os.path.commonprefix([x, y])); suf = len(os.path.commonprefix([x[::-1], y[::-1]]))
    return (pre >= 3 and suf >= 3) or pre >= 5 or suf >= 5
CAP_PEB = 100_000_000 * PEB
RESEND_AFTER = 20.0           # seconds a submitted transaction may stay unincluded before it is resent
STATUS_FRESH = 15.0           # the node writes status.json every 5 s
SYNC_SLACK = 3                # blocks behind the best peer that still count as synced
REPO_ROOT = str(Path(__file__).resolve().parent.parent)
NOTICE = ("Pre-release software. No public Cairn network has launched; test-network CRN has no value. "
          "Transactions are public.")


class WalletError(Exception):
    """A problem to show the user as is (the message is written for them)."""


class NotReady(WalletError):
    """The node's database is not readable yet (the node is starting)."""


# ---------------------------------------------------------------- amounts, addresses, passwords
def parse_crn(text: str, what: str = "amount", allow_zero: bool = False) -> int:
    """'12.5' -> 1,250,000,000 pebbles, exactly. Up to 8 decimal places; no signs, exponents or
    thousands separators (a comma means a decimal point in many countries)."""
    s = (text or "").strip()
    if "," in s:
        raise WalletError(f"Write the {what} without commas, with a dot for decimals (for example 1250.5).")
    m = re.fullmatch(r"(\d*)(?:\.(\d*))?", s)
    if not s or not m or (m.group(1) == "" and not m.group(2)):
        raise WalletError(f"Enter the {what} in CRN, for example 12.5.")
    whole, frac = m.group(1) or "0", m.group(2) or ""
    if len(frac) > 8:
        raise WalletError(f"The {what} can have at most 8 decimal places (1 pebble = 0.00000001 CRN).")
    peb = int(whole) * PEB + int(frac.ljust(8, "0"))
    if peb == 0 and not allow_zero:
        raise WalletError(f"The {what} must be more than zero.")
    if peb > CAP_PEB:
        raise WalletError(f"The {what} is larger than the total supply of CRN.")
    return peb


def plain_crn(peb: int) -> str:
    """Pebbles as text parse_crn reads back exactly: no thousands separators, no unit."""
    peb = int(peb); frac = f"{peb % PEB:08d}".rstrip("0")
    return f"{peb // PEB}" + ("." + frac if frac else "")


def format_crn(peb: int, unit: bool = True) -> str:
    sign = "-" if peb < 0 else ""; peb = abs(int(peb))
    s = f"{peb // PEB:,}"
    frac = f"{peb % PEB:08d}".rstrip("0")
    if frac: s += "." + frac
    return sign + s + (" CRN" if unit else "")


def check_address(text: str) -> str:
    """Normalize a pasted address (whitespace removed) or explain what is wrong. The checksum catches
    any change to up to 4 characters, so a mistyped address is refused here."""
    s = "".join((text or "").split())
    if not s:
        raise WalletError("Enter the address to send to.")
    if s.startswith("crn1") and len(s) == 72 and all(c in "0123456789abcdef" for c in s[4:]):
        raise WalletError("This is an old-style Cairn address (without a checksum). Ask for the address "
                          "as a current wallet shows it.")
    try:
        suite, _h = parse_address(s)
    except AddressError as e:
        raise WalletError(str(e))
    if suite != SUITE:                   # V-099: the chain accepts one signature scheme, ML-DSA-44
        raise WalletError(f"This address uses a signature scheme the Cairn chain does not accept (type {suite}). "
                          "Coins sent there could never be spent, so the wallet will not send to it.")
    return s.lower()


def chunked(addr: str, n: int = 8) -> str:
    """crn1qqqu hkvjjz3u… in groups of eight, for comparing an address by eye."""
    return " ".join(addr[i:i + n] for i in range(0, len(addr), n))


def check_new_password(pw: str, confirm: str):
    if pw != confirm:
        raise WalletError("The two passwords are different.")
    if len(pw) < MIN_PASSWORD:
        raise WalletError(f"Use at least {MIN_PASSWORD} characters. A few unrelated words make a good password.")
    if len(set(pw)) < 5:
        raise WalletError("That password is too repetitive.")
    if pw.strip() != pw:
        raise WalletError("The password starts or ends with a space; remove it to avoid typing mistakes later.")


# ---------------------------------------------------------------- files
def _fsync_dir(d):
    if os.name == "posix":
        fd = os.open(d, os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)


def write_new_file(path: str, data: bytes):
    """Write a file that must not exist yet, completely or not at all (owner-only permissions)."""
    path = os.path.abspath(path); d = os.path.dirname(path)
    if os.path.exists(path):
        raise WalletError(f"{path} already exists; choose another name.")
    tmp = os.path.join(d, f".{os.path.basename(path)}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        try:
            os.link(tmp, path)                       # fails if `path` appeared meanwhile: never overwrites
        except FileExistsError:
            raise WalletError(f"{path} already exists; choose another name.")
        except OSError:
            # V-088: FAT32/exFAT (most USB sticks) have no hard links. Create the file exclusively
            # instead (still never overwrites); callers read it back to check it.
            try: fd2 = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError: raise WalletError(f"{path} already exists; choose another name.")
            try:
                with os.fdopen(fd2, "wb") as f:
                    f.write(data); f.flush(); os.fsync(f.fileno())
            except BaseException:
                try: os.unlink(path)
                except OSError: pass
                raise
        _fsync_dir(d)
    finally:
        try: os.unlink(tmp)
        except FileNotFoundError: pass


def replace_file(path: str, data: bytes):
    """Atomically replace a state file (a crash leaves the old or the new version, never a mix)."""
    path = os.path.abspath(path); d = os.path.dirname(path)
    tmp = os.path.join(d, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, path); _fsync_dir(d)


# ---------------------------------------------------------------- keystore
def create_keystore(path: str, pw: str, confirm: str) -> dict:
    check_new_password(pw, confirm)
    pk, sk = wallet.reg.get(SUITE).keygen()
    addr = address(SUITE, pk)
    data = {"network": wallet.NETWORK_ID.decode(), "suite": SUITE, "pubkey": pk.hex(), "address": addr,
            "label": "TESTNET", "kdf": APP_KDF, "enc_sk": wallet._encrypt(sk, pw, APP_KDF)}
    write_new_file(path, json.dumps(data, indent=2).encode())
    unlock(load_keystore(path), pw)                  # read back: what is on disk opens with this password
    return data


def load_keystore(path: str) -> dict:
    try:
        with open(path, "rb") as f: raw = f.read(1 << 20)
        d = json.loads(raw)
        pk = bytes.fromhex(d["pubkey"]); enc = d["enc_sk"]
        for k in ("salt", "nonce", "ct"): bytes.fromhex(enc[k])
        suite = d["suite"]; addr = d["address"]
    except FileNotFoundError:
        raise WalletError(f"No wallet file at {path}.")
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise WalletError(f"{path} is not a Cairn wallet file ({type(e).__name__}).")
    if suite != SUITE:                   # V-099
        raise WalletError(f"{path} holds a key of a signature scheme the Cairn chain does not accept "
                          f"(type {suite!r}; only ML-DSA-44, type {SUITE}). It cannot send coins.")
    try:
        d["address"] = address_of_record(suite, pk, addr)   # files from before 2026-12-18: old form, still fine
    except AddressError:
        raise WalletError(f"{path} is damaged: its address does not match its public key.")
    if enc.get("kdf", wallet.KDF_DEFAULT) not in wallet.KDFS:
        raise WalletError(f"{path} uses an unsupported key-protection setting.")
    return d


def unlock(ks: dict, pw: str) -> bytes:
    """The secret key, after checking it really is the key of this wallet's address."""
    from cryptography.exceptions import InvalidTag
    try:
        sk = wallet._decrypt(ks["enc_sk"], pw)
    except InvalidTag:
        raise WalletError("Wrong password.")
    pk = bytes.fromhex(ks["pubkey"]); probe = os.urandom(32)
    ok = wallet.reg.verify(SUITE, "keycheck", pk, probe,
                           wallet.reg.sign(SUITE, "keycheck", sk, probe))
    if not ok:
        raise WalletError("The wallet file is damaged: its key does not match its address. Restore your backup.")
    return sk


def user_path(p: str) -> str:
    """A path as a person types it: surrounding spaces dropped, ~ means the home folder."""
    return os.path.abspath(os.path.expanduser((p or "").strip()))


def backup_keystore(src: str, dest: str, pw: str) -> str:
    """Copy the encrypted wallet file to `dest`, then prove the copy opens with `pw`."""
    if os.path.exists(dest) and os.path.samefile(src, dest):
        raise WalletError("Choose a different place for the backup.")
    ks = load_keystore(src); unlock(ks, pw)
    write_new_file(dest, json.dumps(ks, indent=2).encode())
    back = load_keystore(dest)
    if (back["address"], back["pubkey"], back["enc_sk"]) != (ks["address"], ks["pubkey"], ks["enc_sk"]):
        raise WalletError("The backup does not read back the same; try another location.")
    unlock(back, pw)
    return back["address"]


# ---------------------------------------------------------------- read-only chain view
class _ROTree:
    def __init__(self, db): self.db = db
    def get(self, key):
        r = self.db.execute("SELECT value FROM leaves WHERE key=?", (key,)).fetchone()
        return r[0] if r else None
    def update(self, key, value): raise RuntimeError("read-only view")


def _ro_connect(path):
    if not os.path.exists(path):
        raise NotReady("The node has no chain data yet.")
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=5,
                         isolation_level=None, check_same_thread=False)
    db.execute("BEGIN")                              # one read transaction: a single consistent snapshot
    return db


class ChainView:
    """A consistent, read-only snapshot of a node's chain database (never writes to it)."""
    def __init__(self, path: str):
        self.db = _ro_connect(path)
        try:
            try:                                         # a node that is still writing its genesis
                started = self.db.execute("SELECT 1 FROM meta WHERE k='root'").fetchone()
            except sqlite3.Error:
                started = None
            if not started:
                raise NotReady("The node is still setting up its copy of the chain.")
            self.state = State(_ROTree(self.db))
            a = self._meta("admission", None)
            self.admission = AdmissionParams.from_dict(a) if a else None
            self.chain_id = adm.chain_id(self.state) if self.admission else None
            if self.chain_id is None:
                raise NotReady("This chain has no on-chain admission, which the wallet needs.")
        except Exception:
            self.close(); raise

    def _meta(self, k, default=None):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return codec.decode(r[0]) if r else default

    def height(self): return self._meta("height", 0)
    def finalized_height(self): return self._meta("final_h", 0)
    def median_time_past(self): return blocktime.median_time_past(self.state)     # as proto.node.Node
    def block_time(self):
        r = blocktime.recent_times(self.state)
        return r[-1] if r else None

    def validator_set_at(self, height) -> dict:
        try:                                         # one row per set change (proto.node.Node._history)
            r = self.db.execute("SELECT v FROM vsets WHERE eff <= ? ORDER BY eff DESC LIMIT 1",
                                (height,)).fetchone()
            return dict(codec.decode(r[0])) if r else {}
        except sqlite3.OperationalError:             # a database not yet opened by this node software
            pass
        active = {}
        for h, s in sorted(self._meta("vset_transitions", []) or [], key=lambda x: x[0]):
            if h <= height: active = dict(s)
            else: break
        return active

    def account(self, addr) -> dict: return self.state._get_acct(addr)
    def known(self, addr) -> bool: return self.state.t.get(ACCT + addr.encode()) is not None

    def close(self):
        try: self.db.execute("ROLLBACK")
        except sqlite3.Error: pass
        self.db.close()

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def finalized_blocks(chain_db: str, after: int, upto: int, limit: int = 500) -> list:
    """Finalized blocks (dicts) with after < height <= upto, ascending, from the node's certificate store."""
    p = chain_db + ".certs"
    if not os.path.exists(p): return []
    from .certstore import Interned, decode
    db = _ro_connect(p)
    try:
        rows = db.execute("SELECT height, blk FROM certs WHERE height > ? AND height <= ? ORDER BY height LIMIT ?",
                          (after, upto, limit)).fetchall()
        lk = Interned(db)                     # keys and addresses are stored once (proto.certstore)
        return [decode(b, lk) for _, b in rows]
    finally:
        db.close()


def tx_id(d: dict) -> str:
    """Identifier of a signed transaction: sha256 of its canonical encoding."""
    return hashlib.sha256(json.dumps(d, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ---------------------------------------------------------------- the node process
def free_port() -> int:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def _pid_alive(pid) -> bool:
    if not pid: return False
    if os.name == "nt":                     # V-097: on Windows os.kill(pid, 0) TERMINATES the process
        return _pid_alive_windows(pid)
    try: os.kill(int(pid), 0); return True
    except ProcessLookupError: return False
    except PermissionError: return True
    except (OSError, ValueError): return False


def _pid_alive_windows(pid) -> bool:
    """Ask Windows whether the process exists, without touching it (query rights only)."""
    import ctypes
    from ctypes import wintypes
    try: pid = int(pid)
    except (TypeError, ValueError): return False
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    h = k32.OpenProcess(0x1000, False, pid)            # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return ctypes.get_last_error() == 5           # access denied: it exists, owned by someone else
    try:
        code = wintypes.DWORD()
        ok = k32.GetExitCodeProcess(h, ctypes.byref(code))
        return bool(ok) and code.value == 259          # STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


class NodeProcess:
    """Starts and stops the wallet's own node (python -m proto.cairn_node run <datadir>)."""
    LOG_MAX = 20 * 1024 * 1024

    def __init__(self, datadir: str, python: str | None = None):
        self.datadir = datadir; self.python = python or sys.executable; self.p = None

    def status(self) -> dict:
        try:
            with open(os.path.join(self.datadir, "status.json")) as f: st = json.load(f)
        except (OSError, ValueError):
            st = {}
        age = time.time() - st.get("t", 0)
        st["running"] = bool(st) and not st.get("stopped") and age < STATUS_FRESH and _pid_alive(st.get("pid"))
        st["ours"] = self.p is not None and self.p.poll() is None
        if self.p is not None and self.p.poll() is not None:
            st["exit_code"] = self.p.returncode
        return st

    def start(self):
        if self.p is not None and self.p.poll() is None: return
        st = self.status()
        if st["running"]:
            raise WalletError("This node is already running (started outside the wallet). Stop it first.")
        log = os.path.join(self.datadir, "node.log")
        if os.path.exists(log) and os.path.getsize(log) > self.LOG_MAX:
            os.replace(log, log + ".1")
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1")
        env.pop("CAIRN_NODE_PW", None)
        with open(log, "ab") as out:
            self.p = subprocess.Popen([self.python, "-m", "proto.cairn_node", "run", self.datadir], cwd=REPO_ROOT,
                                      stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
                                      start_new_session=(os.name == "posix"))

    def stop(self, timeout: float = 30.0):
        if self.p is None or self.p.poll() is not None: return
        self.p.terminate()                               # SIGTERM: the node stops cleanly
        try: self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.p.kill(); self.p.wait(10)

    def log_tail(self, n: int = 40) -> str:
        try:
            with open(os.path.join(self.datadir, "node.log"), "rb") as f:
                f.seek(0, 2); f.seek(max(0, f.tell() - 16384))
                return "\n".join(f.read().decode("utf-8", "replace").splitlines()[-n:])
        except OSError:
            return ""


# ---------------------------------------------------------------- the wallet
@dataclass
class Prepared:
    kind: str; to: str; amount: int; fee: int; nonce: int
    warnings: list = field(default_factory=list)     # shown on the review screen
    confirm_unknown: bool = False                    # first payment to this address: type RETYPE of its characters
    balance_after: int = 0
    last_sent: float | None = None                   # when this wallet last paid this address (None: never)
    exp: int = 0                                     # V-091: valid until this block height
    check_at: int = 0                                # V-090: where the RETYPE characters to type start
    lookalikes: list = field(default_factory=list)   # addresses in this wallet's history it resembles

    def check_chars(self) -> str:
        return self.to[self.check_at:self.check_at + RETYPE]

    def check_label(self) -> str:
        return f"characters {self.check_at + 1} to {self.check_at + RETYPE}"


class WalletService:
    """One wallet directory: settings, the wallet's node, its history. Not thread-safe: the GUI calls
    it from one worker thread."""

    def __init__(self, home: str):
        self.home = os.path.abspath(home); os.makedirs(self.home, exist_ok=True)
        try: os.chmod(self.home, 0o700)
        except OSError: pass
        self._lockfd = None; self.settings = self._read_json("settings.json", {})
        self.node = NodeProcess(self.node_dir) if self.settings.get("node") else None
        self.ks = load_keystore(self.settings["keystore"]) if self.settings.get("keystore") else None
        self.hist = None

    # ---- one wallet process per directory ----
    def acquire(self):
        p = os.path.join(self.home, "wallet.lock")
        for _ in range(2):
            try:
                self._lockfd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.write(self._lockfd, str(os.getpid()).encode()); return
            except FileExistsError:
                try:
                    with open(p) as f: pid = int(f.read().strip() or 0)
                except (OSError, ValueError): pid = 0
                if _pid_alive(pid) and pid != os.getpid():
                    raise WalletError("The wallet is already open in another window.")
                os.unlink(p)                             # left behind by a wallet that crashed
        raise WalletError("Could not lock the wallet directory.")

    def release(self):
        if self._lockfd is not None:
            os.close(self._lockfd); self._lockfd = None
            try: os.unlink(os.path.join(self.home, "wallet.lock"))
            except FileNotFoundError: pass

    # ---- settings ----
    def _read_json(self, name, default):
        try:
            with open(os.path.join(self.home, name)) as f: return json.load(f)
        except FileNotFoundError: return default

    def _save_settings(self): replace_file(os.path.join(self.home, "settings.json"), json.dumps(self.settings, indent=2).encode())

    @property
    def node_dir(self): return os.path.join(self.home, "node")

    def expiry_blocks(self) -> int:
        try: iv = CN._jload(os.path.join(self.node_dir, "network.json")).get("block_interval")
        except (OSError, ValueError, AttributeError): iv = None
        return wallet.expiry_blocks(iv)

    def min_fee(self) -> int:
        """The smallest fee (pebbles) the wallet's own node relays for this wallet's transactions."""
        from .mempool import DEFAULT_MIN_FEE_PER_BYTE, suite_min_fee
        try: per_byte = CN.min_fee_setting(CN._jload(os.path.join(self.node_dir, "config.json")))
        except (OSError, ValueError, CN.NodeError): per_byte = DEFAULT_MIN_FEE_PER_BYTE
        return suite_min_fee(wallet.reg, SUITE, per_byte)
    @property
    def chain_db(self): return os.path.join(self.node_dir, CN.DB)
    @property
    def address(self): return self.ks["address"] if self.ks else None
    def is_set_up(self): return bool(self.ks and self.node and self.settings.get("backed_up"))

    def setup_node(self, network_file: str, local: bool = False):
        """Make the wallet's node directory for a network (a full node: it holds no account key and
        listens on this computer only; it connects out to the network's seeds)."""
        if self.settings.get("node"): raise WalletError("This wallet already has a node.")
        try:
            CN.cmd_init(self.node_dir, user_path(network_file), port=free_port(), host="127.0.0.1", local=local)
        except CN.NodeError as e:
            raise WalletError(str(e))
        self.settings["node"] = True; self._save_settings(); self.node = NodeProcess(self.node_dir)

    def create_wallet(self, pw: str, confirm: str, path: str | None = None) -> str:
        if self.ks: raise WalletError("This wallet directory already has a wallet.")
        path = path or os.path.join(self.home, "wallet.json")
        self.ks = create_keystore(path, pw, confirm)
        self.settings.update(keystore=path, backed_up=False); self._save_settings(); return self.address

    def open_wallet(self, path: str, pw: str) -> str:
        """Restore an existing wallet file (for example a backup): the password is checked, and the file is
        copied into the wallet directory, so the wallet keeps working when the backup drive is removed."""
        if self.ks: raise WalletError("This wallet directory already has a wallet.")
        ks = load_keystore(user_path(path)); unlock(ks, pw)
        own = os.path.join(self.home, "wallet.json")
        write_new_file(own, json.dumps(ks, indent=2).encode())
        self.ks = load_keystore(own)
        self.settings.update(keystore=own, backed_up=False); self._save_settings()
        return self.address

    def backup(self, dest: str, pw: str):
        dest = user_path(dest)
        backup_keystore(self.settings["keystore"], dest, pw)
        self.settings["backed_up"] = True; self.settings.setdefault("backups", []).append(dest)
        self._save_settings()

    # ---- history and pending transactions ----
    def _hist_path(self, chain_id):
        return os.path.join(self.home, f"history-{chain_id[:16]}-{self.address[-16:]}.json")

    def _history(self, chain_id):
        if self.hist is None or self.hist.get("chain") != chain_id:
            try:
                with open(self._hist_path(chain_id)) as f: self.hist = json.load(f)
            except FileNotFoundError:
                self.hist = {"chain": chain_id, "address": self.address, "scanned": 0, "entries": [], "pending": []}
        return self.hist

    def _save_history(self):
        replace_file(self._hist_path(self.hist["chain"]), json.dumps(self.hist, indent=1).encode())

    def _pending_txs(self):
        return [tx_from_dict(p["tx"]) for p in sorted(self.hist["pending"], key=lambda p: p["nonce"])]

    # ---- status ----
    def node_status(self) -> dict:
        st = self.node.status() if self.node else {"running": False}
        best = max(st.get("best_peer_height") or 0, st.get("height") or 0)
        st["synced"] = bool(st.get("running") and st.get("peers", 0) > 0 and not st.get("syncing")
                            and best - (st.get("height") or 0) <= SYNC_SLACK)
        return st

    def overview(self) -> dict:
        out = {"address": self.address, "node": self.node_status(), "notice": NOTICE}
        try:
            view = ChainView(self.chain_db)
        except NotReady:
            out["chain"] = None; return out
        with view as v:
            a = v.account(self.address); h = v.height()
            out["chain"] = {"height": h, "finalized": v.finalized_height(), "chain_id": v.chain_id,
                            "balance": a["bal"], "stake": a["stake"], "nonce": a["nonce"]}
            if v.admission is not None:
                out["stake"] = wallet.stake_status(v, self.address)
            hist = self._history(v.chain_id)
            out["pending"] = [dict(p) for p in hist["pending"]]
            out["history"] = list(reversed(hist["entries"][-500:]))
        return out

    # ---- building, signing, sending ----
    def prepare(self, kind: str, to_text: str = "", amount_text: str = "0", fee_text: str = "") -> Prepared:
        if kind not in ("transfer", "bond", "unbond", "unjail", "setkey"):
            raise WalletError(f"unknown transaction type {kind}")
        # setkey (V-094): `to` is the validator node's consensus key address; nothing moves
        to = check_address(to_text) if kind in ("transfer", "setkey") else self.address
        amount = 0 if kind in ("unjail", "setkey") else parse_crn(amount_text)
        least = self.min_fee()
        fee = parse_crn(fee_text, "fee", allow_zero=True) if (fee_text or "").strip() else least
        if fee < least:
            raise WalletError(f"The fee must be at least {plain_crn(least)} CRN: your node does not pass on "
                              "transactions that pay less. (Fees go to the validator that includes it.)")
        st = self.node_status()
        if not st.get("running"):
            raise WalletError("Start the node first: the wallet sends through its own node.")
        if not st["synced"]:
            raise WalletError("The node is still catching up with the network. Wait until it shows Synced.")
        with ChainView(self.chain_db) as v:
            if kind != "transfer" and v.admission is None:
                raise WalletError("This network does not support staking transactions.")
            hist = self._history(v.chain_id)
            chain_nonce = v.account(self.address)["nonce"]
            scratch = overlay(v.state); h = v.height() + 1
            nonce = chain_nonce
            for t in self._pending_txs():                # this wallet's own still-pending transactions first
                if t.nonce != nonce + 1: break
                try: apply_tx(wallet.reg, scratch, t, h, "crn1-fee-check", v.admission)
                except Exception: break
                nonce = t.nonce
            exp = v.height() + self.expiry_blocks()
            tx = Tx(self.address, to, amount, nonce + 1, fee, SUITE, bytes.fromhex(self.ks["pubkey"]), kind=kind,
                    exp=exp)
            try:
                apply_tx(wallet.reg, scratch, tx, h, "crn1-fee-check", v.admission)
            except Exception as e:
                raise WalletError(_explain(kind, e))
            p = Prepared(kind, to, amount, fee, tx.nonce, balance_after=scratch.balance(self.address), exp=exp)
            if kind == "transfer":
                p.check_at = RETYPE * secrets.choice(CHECK_GROUPS)
                p.lookalikes = sorted({a for a in self._counterparties(hist) if looks_alike(a, to)})
                if p.lookalikes:
                    p.confirm_unknown = True
                    p.warnings.append(
                        "DANGER: this address looks like one in your history (" + ", ".join(
                            a[:12] + "…" + a[-6:] for a in p.lookalikes[:3]) + ") but it is a DIFFERENT address. "
                        "Scammers make addresses that start and end like ones you use, and send you tiny payments "
                        "so that you copy theirs. Compare every character with where you got the address.")
                if to == self.address:
                    p.warnings.append("This sends to your own address: only the fee leaves your wallet.")
                elif (last := self._last_sent_to(hist, to)) is not None:
                    p.last_sent = last
                else:
                    p.confirm_unknown = True
                    first = ("The chain has never seen this address." if not v.known(to) else
                             "This wallet has never sent to this address (other people may have).")
                    p.warnings.append(first + " Its check characters are valid, so it is not a typo, but make "
                                      "sure it is the address you meant: CRN sent to the wrong address cannot be "
                                      f"recovered. To continue, type its {p.check_label()} (marked on the review "
                                      "screen) from wherever you got it.")
                start = v.account(self.address)["bal"]
                if amount * 2 > start:
                    p.warnings.append("This is more than half of your balance.")
            if nonce != chain_nonce:
                p.warnings.append(f"You have {nonce - chain_nonce} earlier transaction(s) still pending; "
                                  "this one is included after them.")
        return p

    @staticmethod
    def _counterparties(hist):
        return ({e["counterparty"] for e in hist["entries"] if e.get("counterparty")}
                | {p["to"] for p in hist["pending"]} | {c["to"] for c in hist.get("cancelled", [])})

    @staticmethod
    def _last_sent_to(hist, to):
        """When this wallet last paid `to`: a finalized payment, or one still on its way (which the user
        already confirmed). Cancelled and replaced ones do not count."""
        times = [e["time"] for e in hist["entries"] if e["dir"] == "out" and e["kind"] == "transfer"
                 and e["counterparty"] == to and e["status"] == "finalized"]
        times += [p["created"] for p in hist["pending"] if p["kind"] == "transfer" and p["to"] == to]
        return max(times) if times else None

    def submit(self, p: Prepared, pw: str, retyped: str = "") -> dict:
        """Sign `p` and hand it to the wallet's node. Re-checks everything first: if anything changed
        since the review, the user has to review again. For the first payment to an address, `retyped`
        must be the RETYPE characters of the address at p.check_at, typed by the user."""
        if p.confirm_unknown:
            r = "".join((retyped or "").split()).lower()
            if not r:
                raise WalletError(f"Type {p.check_label()} of the address to confirm it.")
            if r != p.check_chars():
                raise WalletError(f"The {p.check_label()} you typed do not match this address. "
                                  "Check that this is the address you were given.")
        again = self.prepare(p.kind, p.to, plain_crn(p.amount) if p.kind not in ("unjail", "setkey") else "0",
                             plain_crn(p.fee))   # V-098: no thousands separators (parse_crn refuses commas)
        if (again.nonce, again.amount, again.fee, again.to) != (p.nonce, p.amount, p.fee, p.to):
            raise WalletError("Something changed since you reviewed this transaction. Review it again.")
        with ChainView(self.chain_db) as v:
            if p.exp and v.height() + 1 > p.exp:
                raise WalletError("This review has expired. Review the transaction again.")
        sk = unlock(self.ks, pw)
        with ChainView(self.chain_db) as v: chain = v.chain_id
        tx = sign_tx(wallet.reg, Tx(self.address, p.to, p.amount, p.nonce, p.fee, SUITE,
                                    bytes.fromhex(self.ks["pubkey"]), kind=p.kind, exp=p.exp), sk, chain)
        del sk
        d = tx_to_dict(tx)
        rec = {"id": tx_id(d), "nonce": tx.nonce, "kind": p.kind, "to": p.to, "amount": p.amount, "fee": p.fee,
               "exp": p.exp, "tx": d, "created": time.time(), "sent": 0.0, "status": "pending", "note": ""}
        hist = self._history(chain); hist["pending"].append(rec); self._save_history()   # saved before sending
        self._send(rec)
        self._save_history()
        return dict(rec)

    def _send(self, rec):
        try:
            net, node_id, port = self._node_target()
            with ChainView(self.chain_db) as v: chain = v.chain_id     # V-105: the node must be on it
            asyncio.run(wallet.submit_open(tx_from_dict(rec["tx"]), "127.0.0.1", port, net, node_id,
                                           chain_id=T.chain_tag(chain)))
            rec["sent"] = time.time(); rec["note"] = ""
        except (WalletError, wallet.SubmitError, OSError, ValueError, KeyError, asyncio.IncompleteReadError,
                asyncio.TimeoutError) as e:
            rec["note"] = f"not delivered yet ({e}); the wallet will retry"

    def _node_target(self):
        cfg = CN._jload(os.path.join(self.node_dir, "config.json"))
        net = CN._jload(os.path.join(self.node_dir, "network.json"))["network"]
        st = self.node.status()
        if not st.get("node"): raise WalletError("The node has not reported its identity yet.")
        return net, st["node"], int(cfg["listen"][1])

    def forget_pending(self) -> int:
        """Stop resending the transactions that are not in a block yet. The next transaction reuses
        their nonce, so at most one of the two can ever be included. A node may still hold a copy, so
        a cancelled one stays watched until it expires (V-091), its nonce is used, or it is included."""
        with ChainView(self.chain_db) as v:
            hist = self._history(v.chain_id); n = len(hist["pending"])
            for p in hist["pending"]:
                hist.setdefault("cancelled", []).append(p)
                hist["entries"].append(self._entry(p, "out", None, self._cancel_status(p)))
            hist["pending"] = []
        self._save_history(); return n

    @staticmethod
    def _cancel_status(p):
        if p.get("exp"):
            return (f"cancelled by you: not sent again, but a copy could still be included until block "
                    f"{p['exp']}, unless your next transaction takes its place first")
        return ("cancelled by you: not sent again, but it has no expiry; a copy could still be included "
                "until your next transaction takes its place")

    @staticmethod
    def _drop_entry(hist, txid):
        hist["entries"] = [e for e in hist["entries"] if not (e["id"] == txid and e["height"] is None)]

    # ---- following the chain ----
    def _entry(self, rec, direction, height, status, counterparty=None):
        return {"id": rec["id"], "kind": rec["kind"], "dir": direction, "amount": rec["amount"], "fee": rec["fee"],
                "nonce": rec["nonce"], "counterparty": counterparty or rec.get("to"), "height": height,
                "status": status, "time": rec.get("created") or time.time()}

    def poll(self) -> dict:
        """Read new finalized blocks into the history, settle pending transactions, resend stuck ones."""
        if not self.ks: return {}
        try:
            view = ChainView(self.chain_db)
        except NotReady:
            return {}
        with view as v:
            hist = self._history(v.chain_id); fin = v.finalized_height(); me = self.address
            chain_nonce = v.account(me)["nonce"]
            while hist["scanned"] < fin:
                blocks = finalized_blocks(self.chain_db, hist["scanned"], fin)
                if not blocks: break
                for b in blocks:
                    if b["height"] != hist["scanned"] + 1:
                        hist.setdefault("gaps", []).append([hist["scanned"] + 1, b["height"] - 1])
                    for t in b["txs"]:
                        kind = t.get("kind", "transfer")
                        if t["frm"] == me:
                            mine = next((p for p in hist["pending"] if p["nonce"] == t["nonce"]), None)
                            rec = {"id": tx_id(t), "kind": kind, "amount": t["amount"], "fee": t["fee"],
                                   "nonce": t["nonce"], "to": t["to"], "created": mine["created"] if mine else None}
                            gone = next((c for c in hist.get("cancelled", []) if c["nonce"] == t["nonce"]), None)
                            if gone:                       # V-091: a cancelled one is settled by this nonce
                                hist["cancelled"].remove(gone)
                                if gone["id"] == rec["id"]:
                                    self._drop_entry(hist, gone["id"])     # it was included after all
                                    rec["created"] = gone["created"]
                                else:
                                    for e in hist["entries"]:
                                        if e["id"] == gone["id"] and e["height"] is None:
                                            e["status"] = ("cancelled: replaced by another transaction with "
                                                           "the same nonce, so it can never be included")
                            hist["entries"].append(self._entry(rec, "out", b["height"], "finalized"))
                            if mine:
                                hist["pending"].remove(mine)
                                if mine["id"] != rec["id"]:
                                    hist["entries"].append(self._entry(mine, "out", None,
                                        "replaced: another transaction with the same nonce was included"))
                        elif t["to"] == me and kind == "transfer":
                            rec = {"id": tx_id(t), "kind": kind, "amount": t["amount"], "fee": t["fee"],
                                   "nonce": t["nonce"], "created": None}
                            e = self._entry(rec, "in", b["height"], "finalized", t["frm"])
                            if t["amount"] < DUST:         # V-090: the bait of address poisoning
                                e["status"] = ("finalized; a tiny payment: possibly an address-poisoning scam. "
                                               "Never copy an address from your history")
                                e["dust"] = True
                            hist["entries"].append(e)
                    hist["scanned"] = b["height"]
            # V-091: a transaction whose expiry height is finalized without it can never be included
            for c in list(hist.get("cancelled", [])):
                if c.get("exp") and fin > c["exp"] and c["nonce"] > chain_nonce:
                    hist["cancelled"].remove(c)
                    for e in hist["entries"]:
                        if e["id"] == c["id"] and e["height"] is None:
                            e["status"] = f"cancelled: expired at block {c['exp']}, so it can never be included"
            for p in list(hist["pending"]):
                if p.get("exp") and fin > p["exp"] and p["nonce"] > chain_nonce:
                    hist["pending"].remove(p)
                    hist["entries"].append(self._entry(p, "out", None,
                        f"expired: no block included it by block {p['exp']}, so it never will. Send it again "
                        "if you still want to"))
            now = time.time()
            for p in sorted(hist["pending"], key=lambda p: p["nonce"]):
                if p["nonce"] <= chain_nonce:
                    p["status"] = "in a block, waiting for finality"
                    continue
                p["status"] = "pending"
                if now - (p["sent"] or p["created"]) >= RESEND_AFTER and self.node_status().get("running"):
                    if p["nonce"] == chain_nonce + 1:
                        try:
                            apply_tx(wallet.reg, overlay(v.state), tx_from_dict(p["tx"]), v.height() + 1,
                                     "crn1-fee-check", v.admission)
                        except Exception as e:
                            p["status"] = "stuck"; p["note"] = ("the chain would refuse it now: " + _explain(p["kind"], e)
                                                                + ". Cancel pending transactions to replace it.")
                            continue
                    self._send(p)
            self._save_history()
            return {"scanned": hist["scanned"], "pending": len(hist["pending"])}


def _explain(kind, e) -> str:
    m = str(e)
    if "insufficient" in m.lower() or "balance" in m.lower():
        return f"Not enough CRN for this {kind} (amount plus fee). {m}"
    if "stake is locked" in m:
        return "Part of your stake is locked: " + m.split("stake is locked: ", 1)[1]
    if "min_bond" in m:
        return f"Staking has a minimum amount: {m}"
    if m.startswith("exit limit: "):
        return "Validators can leave only gradually: " + m[len("exit limit: "):]
    return m[:1].upper() + m[1:]
