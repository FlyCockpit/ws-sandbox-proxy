# wssp ssh-ready-helper (host-pushed per exec, run as guest root through
# `incus exec --user 0`; never an in-image copy). Arguments are host-derived
# only: check <nonce> <budget-seconds>. Exactly one record on stderr, exit 0,
# before the budget ends:
#
#   WSSP_SSH <nonce> <state>
#
# `state` is a constant token, never guest text (ssh_ready.rs decides):
# - skip: the image has no `/etc/cloud/cloud-init.disabled` marker, so
#   cloud-init (or the image) owns SSH; nothing is checked or touched.
# - none: the marker is there, but no sshd is installed and no sshd unit is
#   enabled at boot.
# - ok:   the three host key pairs `ssh-keygen -A` creates (rsa, ecdsa,
#   ed25519 in /etc/ssh, sshd's default HostKey set) are complete, private
#   as sshd requires and parseable; every required sshd unit is active; and
#   every sshd service that was running when this helper replaced a pair has
#   reloaded.
# - keys / sshd: the budget ended with a key defect (missing, incomplete,
#   unparseable or still being written) / a unit or reload defect observed
#   and not yet seen resolved (keys first).
# - late: the budget ended with no defect observed and the check unfinished.
# - error: the check itself failed.
#
# Mechanisms (each enforced in one place):
# - Observation ledger (`Ledger`): every fact is recorded where it is
#   observed and cleared only by a positive observation of its resolution
#   (keys: a complete scan with every pair ok; a unit: it was seen active or
#   is no longer required; a reload: its service completed it). The record
#   is computed from the ledger, so a budget cut never loses a defect.
# - Tools (`run`): one that does not answer (its own timeout, a failed
#   spawn, a signal) is UNAVAILABLE: retried, never a verdict. Only the end
#   of the helper's budget stops the loop.
# - Keys (`replace_pairs`): repaired only when every non-ok pair is
#   positively bad and settled (unchanged for SETTLE_S; nothing unknown).
#   New pairs are generated in a fixed staging tree under /etc/ssh
#   (`ssh-keygen -A -f`), validated, the originals re-checked, the reload
#   debt written, and only then each replacement renamed into place. An
#   original is never removed without a validated replacement.
# - Reloads (`Reloads`): a durable per-service ledger in /run (boot-local)
#   of the sshd services still owing a reload of replaced keys; written
#   before the first rename, one completion per service (blocking
#   `systemctl reload-or-restart`, then `active`), attempts spaced RESTART_S
#   apart, kept across passes and helper runs. A service that is down owes
#   nothing (its next start reads the new keys); the alias `sshd.service`
#   of `ssh.service` is the same service.
# - One helper at a time per guest (an exclusive lock in /run).
# - Required units: `ssh.socket` / `sshd.socket` linked from
#   `sockets.target.wants`; if none is, `ssh.service` / `sshd.service`
#   linked from `multi-user.target.wants` (socket activation starts the
#   service on demand). A masked unit, or any unit while
#   `/etc/ssh/sshd_not_to_be_run` exists, is never required. One that is
#   down is reset and started, at most every RESTART_S.
# Every path and unit name is a constant; tool output stays in the guest.
import base64
import errno
import fcntl
import os
import stat
import struct
import subprocess
import sys
import time

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
# Test hooks only (the unit tests exec this source under another __name__
# and point these at a temp tree they own). Production never changes them.
ETC = "/etc"
RUN_DIR = "/run"
SSHD_BINARIES = ("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd")
SSH_DIR = "/etc/ssh"
POLL_S = 0.5
# Seconds between two starts (or reload attempts) of one unit: a unit that
# keeps failing is not restarted in a loop (reset-failed clears systemd's).
RESTART_S = 5.0
# A pair whose files changed this recently may still be being written (by
# the identity step's keygen, or a distribution's sshd-keygen unit).
SETTLE_S = 3.0
# Seconds kept back from the budget for the final record.
RESERVE_S = 0.5
PUB_MAX = 16384
STAGE = ".wssp-keygen"
RELOADS = "wssp-ssh-reloads"
ATTEMPTS = "wssp-ssh-attempts"
LOCK = "wssp-ssh-ready.lock"
KINDS = {
    "rsa": ("ssh-rsa",),
    "ecdsa": ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"),
    "ed25519": ("ssh-ed25519",),
}
SOCKETS = ("ssh.socket", "sshd.socket")
SERVICES = ("ssh.service", "sshd.service")
DEADLINE = None
# A tool's result that says nothing (not installed, could not start, killed
# by a signal, or its own timeout): retried, never a verdict.
UNAVAILABLE = None
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Late(Exception):
    """The helper's budget has ended."""


def at(root, path):
    return root.rstrip("/") + path


def remaining():
    if DEADLINE is None:
        return 3600.0
    return max(0.0, DEADLINE - time.monotonic())


def run(argv, timeout, capture=False):
    """(exit status, stdout bytes) of a tool that ran to its end, or
    UNAVAILABLE. Raises Late once the budget has no time left for it. Its
    output never leaves this helper."""
    timeout = min(timeout, remaining() - RESERVE_S)
    if timeout <= 0:
        raise Late()
    try:
        done = subprocess.run(
            argv,
            env=ENV,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        if remaining() <= RESERVE_S:
            raise Late()
        return UNAVAILABLE
    except (OSError, subprocess.SubprocessError):
        return UNAVAILABLE
    if done.returncode < 0 or done.returncode in (126, 127):
        return UNAVAILABLE
    return done.returncode, (done.stdout or b"")[:PUB_MAX]


class Ledger:
    """The defects observed and not yet seen resolved."""

    def __init__(self):
        self.keys = False
        self.units = set()
        self.reload = False

    def token(self):
        if self.keys:
            return "keys"
        if self.units or self.reload:
            return "sshd"
        return "late"


# --- environment ----------------------------------------------------------


def cloud_init_disabled():
    # The same predicate as root-grow-helper.py's identity step (it generates
    # the keys when this marker is there).
    return os.path.exists(at(ETC, "/cloud/cloud-init.disabled"))


def linked(target, unit):
    return os.path.lexists(at(ETC, "/systemd/system/%s/%s" % (target, unit)))


def link_target(unit):
    try:
        return os.readlink(at(ETC, "/systemd/system/" + unit))
    except OSError:
        return None


def masked(unit):
    return link_target(unit) == "/dev/null"


def canonical(unit):
    """A unit's identity: `sshd.service` installed as an alias of
    `ssh.service` (Debian, Ubuntu) is `ssh.service`. Every per-unit record
    (reload debt, attempts, required units) is keyed by this."""
    if unit == "sshd.service":
        target = link_target("sshd.service")
        if target is not None and os.path.basename(target) == "ssh.service":
            return "ssh.service"
    return unit


def required_units():
    if os.path.lexists(at(ETC, "/ssh/sshd_not_to_be_run")):
        return []
    sockets = [u for u in SOCKETS if linked("sockets.target.wants", u) and not masked(u)]
    if sockets:
        return sockets
    units = []
    for unit in SERVICES:
        if linked("multi-user.target.wants", unit) and not masked(unit):
            if canonical(unit) not in units:
                units.append(canonical(unit))
    return units


def services():
    """The distinct sshd services."""
    return sorted(set(canonical(unit) for unit in SERVICES))


def sshd_installed():
    return any(os.path.lexists(path) for path in SSHD_BINARIES)


def open_ssh_dir():
    """A descriptor of /etc/ssh, a real directory (a link is never
    followed); None when it is missing or not one."""
    try:
        return os.open(at(ETC, "/ssh"), DIR_FLAGS)
    except OSError:
        return None


# --- key observation -------------------------------------------------------


def ssh_keys_gid():
    """The gid of the `ssh_keys` group (Fedora/RHEL host keys may be
    0640 root:ssh_keys, which their sshd accepts), else None."""
    try:
        with open(at(ETC, "/group"), "rb") as handle:
            for line in handle.read(1 << 20).split(b"\n"):
                fields = line.split(b":")
                if len(fields) >= 3 and fields[0] == b"ssh_keys" and fields[2].isdigit():
                    return int(fields[2])
    except OSError:
        pass
    return None


def private_mode_ok(st):
    """sshd's rule for a host private key: no access for others, and group
    access only to read it as the `ssh_keys` group."""
    if st.st_mode & 0o077 == 0:
        return True
    return st.st_mode & 0o077 == 0o040 and st.st_gid == ssh_keys_gid()


def observe_file(dfd, name, private=False):
    """("ok", bytes), ("bad", None) for a positively unusable file (missing,
    a link or anything not a non-empty regular file, too large, unsafe
    mode), or ("unavailable", None) when it could not be read."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except OSError as err:
        if err.errno in (errno.ENOENT, errno.ELOOP, errno.ENXIO):
            return "bad", None
        return "unavailable", None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > PUB_MAX * 4:
            return "bad", None
        if private and not private_mode_ok(st):
            return "bad", None
        data = b""
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            data += chunk
            if len(data) > PUB_MAX * 4:
                return "bad", None
        return ("ok", data) if data else ("bad", None)
    except OSError:
        return "unavailable", None
    finally:
        os.close(fd)


def public_key(data, kind):
    """(type, blob) of a well-formed one-line public key of `kind`, else None.
    The comment may be any bytes."""
    if data is None or len(data) > PUB_MAX or b"\n" in data.rstrip(b"\n"):
        return None
    fields = data.split(None, 2)
    if len(fields) < 2:
        return None
    try:
        kind_name = fields[0].decode("ascii")
        blob_text = fields[1].decode("ascii")
    except UnicodeDecodeError:
        return None
    if kind_name not in KINDS[kind]:
        return None
    try:
        blob = base64.b64decode(blob_text, validate=True)
    except ValueError:
        return None
    # The blob starts with its own type as an SSH string.
    if len(blob) < 4:
        return None
    (size,) = struct.unpack(">I", blob[:4])
    if blob[4 : 4 + size] != fields[0] or len(blob) <= 4 + size:
        return None
    return kind_name, blob_text


def recent(dfd, kind):
    now = time.time()
    for name in ("ssh_host_%s_key" % kind, "ssh_host_%s_key.pub" % kind):
        try:
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        except OSError:
            continue
        if abs(now - st.st_mtime) < SETTLE_S:
            return True
    return False


def pair_state(dfd, path, kind, settle=True):
    """(state, defect). state: `ok`; `bad` (positively unusable and settled:
    may be replaced); `settling` (unusable, changed within SETTLE_S: left to
    its writer); `unknown` (not fully observed: kept). `defect` says a half
    was positively seen unusable, whatever the state. `path` is the constant
    directory path of `dfd` (for the parser)."""
    key = "ssh_host_%s_key" % kind
    pub_state, pub = observe_file(dfd, key + ".pub")
    key_state, _ = observe_file(dfd, key, private=True)
    public = public_key(pub, kind) if pub_state == "ok" else None
    defect = key_state == "bad" or pub_state == "bad" or (pub_state == "ok" and public is None)
    if defect:
        if "unavailable" in (pub_state, key_state):
            return "unknown", True
        return ("settling" if settle and recent(dfd, kind) else "bad"), True
    if "unavailable" in (pub_state, key_state):
        return "unknown", False
    # The private key parses and matches its public half. The path is a
    # constant; the output is compared here and never reported.
    out = run(["ssh-keygen", "-y", "-P", "", "-f", path + "/" + key], 10, capture=True)
    if out is UNAVAILABLE:
        return "unknown", False
    if out[0] != 0 or public_key(out[1], kind) != public:
        return ("settling" if settle and recent(dfd, kind) else "bad"), True
    return "ok", False


def scan(ledger):
    """{kind: state} of /etc/ssh (None when it is not a real directory),
    recording key defects as they are seen; a complete all-ok scan clears
    them."""
    dfd = open_ssh_dir()
    if dfd is None:
        ledger.keys = True
        return None
    try:
        states = {}
        for kind in KINDS:
            states[kind], defect = pair_state(dfd, SSH_DIR, kind)
            if defect:
                ledger.keys = True
    finally:
        os.close(dfd)
    if all(state == "ok" for state in states.values()):
        ledger.keys = False
    return states


# --- key replacement -------------------------------------------------------


def remove_tree(parent, name):
    """Remove `name` in the directory `parent` and everything below it,
    descriptor-relative (a link is removed, never followed)."""
    try:
        st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(name, dir_fd=parent)
        return
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        for entry in os.listdir(fd):
            remove_tree(fd, entry)
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=parent)


def clear_stage(dfd):
    remove_tree(dfd, STAGE)


def make_stage(dfd):
    """A fresh `<STAGE>/etc/ssh` under /etc/ssh, root only; its descriptor."""
    clear_stage(dfd)
    os.mkdir(STAGE, 0o700, dir_fd=dfd)
    fd = os.open(STAGE, DIR_FLAGS, dir_fd=dfd)
    try:
        os.mkdir("etc", 0o700, dir_fd=fd)
        etc = os.open("etc", DIR_FLAGS, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        os.mkdir("ssh", 0o700, dir_fd=etc)
        return os.open("ssh", DIR_FLAGS, dir_fd=etc)
    finally:
        os.close(etc)


def admitted(states):
    """The one repair admission rule: the kinds to replace when every pair
    not ok is positively bad and settled, else None (wait)."""
    if states is None or any(state in ("settling", "unknown") for state in states.values()):
        return None
    return [kind for kind, state in states.items() if state == "bad"] or None


def replace_pairs(dfd, ledger, reloads):
    """Generate and validate a full set of new pairs, re-admit the originals
    (the same rule, over all of them: generation takes time), then rename a
    replacement over each pair admitted. An original is never removed
    without a validated replacement: a tool that does not answer, or any
    pair that changed meanwhile, leaves every original as it is."""
    prefix = SSH_DIR + "/" + STAGE
    stage = make_stage(dfd)
    try:
        out = run(["ssh-keygen", "-A", "-f", prefix], 60)
        if out is UNAVAILABLE or out[0] != 0:
            return
        staged = prefix + "/etc/ssh"
        if any(pair_state(stage, staged, kind, settle=False)[0] != "ok" for kind in KINDS):
            return
        todo = admitted(scan(ledger))
        if todo is None:
            return
        reloads.owe()
        for kind in todo:
            key = "ssh_host_%s_key" % kind
            for name in (key, key + ".pub"):
                os.rename(name, name, src_dir_fd=stage, dst_dir_fd=dfd)
        os.sync()
    finally:
        os.close(stage)
        clear_stage(dfd)


def keys_ready(ledger, reloads):
    """Whether every pair is ok, repairing when every non-ok pair is bad and
    settled; anything settling or unknown waits for a later pass."""
    states = scan(ledger)
    if states is None:
        return False
    if all(state == "ok" for state in states.values()):
        return True
    if admitted(states) is None:
        return False
    dfd = open_ssh_dir()
    if dfd is None:
        return False
    try:
        replace_pairs(dfd, ledger, reloads)
    finally:
        os.close(dfd)
    states = scan(ledger)
    return states is not None and all(state == "ok" for state in states.values())


# --- sshd units --------------------------------------------------------------


def write_atomic(path, text):
    """Replace `path` (in /run) through a fresh temp file; no link followed."""
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o600)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)
    os.rename(tmp, path)


class Reloads:
    """The durable per-service reload debt: `/run/<RELOADS>` lists the
    services still owing a reload of replaced keys (boot-local; a reboot
    restarts sshd anyway)."""

    def __init__(self, attempts):
        self.path = at(RUN_DIR, "/" + RELOADS)
        self.attempts = attempts

    def owed(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return []
        try:
            text = os.read(fd, 4096).decode("ascii", "replace")
        finally:
            os.close(fd)
        return [unit for unit in SERVICES if unit in text.split()]

    def write(self, units):
        if not units:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            return
        write_atomic(self.path, "\n".join(units) + "\n")

    def owe(self):
        """Before any key changes: every service owes a reload (again)."""
        self.write(services())

    def settle(self, ledger):
        """Discharge what can be: a service that is down owes nothing; an
        active one reloads (blocking) and completes once active again. True
        when nothing is owed."""
        owed = [unit for unit in self.owed() if unit in services()]
        if not owed:
            self.write([])
            ledger.reload = False
            return True
        ledger.reload = True
        for unit in list(owed):
            current = unit_state(unit)
            if current == "down":
                owed.remove(unit)
                self.write(owed)
                continue
            if current != "active" or not self.attempts.admit(unit):
                continue
            out = run(["systemctl", "reload-or-restart", unit], 30)
            if out is not UNAVAILABLE and out[0] == 0 and unit_state(unit) == "active":
                owed.remove(unit)
                self.write(owed)
        if owed:
            return False
        ledger.reload = False
        return True


def unit_state(unit):
    """`active`, `pending` (on its way up or down, or reloading), `down`
    (inactive or failed), or `unavailable` (systemctl did not answer: no
    verdict)."""
    out = run(["systemctl", "is-active", unit], 10, capture=True)
    if out is UNAVAILABLE:
        return "unavailable"
    state = out[1].strip()
    if state == b"active":
        return "active"
    if state in (b"inactive", b"failed"):
        return "down"
    return "pending"


class Attempts:
    """When each unit was last started or reloaded (one history for both
    actions), kept in /run across passes and helper runs in this boot (the
    monotonic clock is the boot's), so attempts stay RESTART_S apart."""

    def __init__(self):
        self.path = at(RUN_DIR, "/" + ATTEMPTS)
        self.last = {}
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return
        try:
            text = os.read(fd, 4096).decode("ascii", "replace")
        finally:
            os.close(fd)
        for line in text.split("\n"):
            fields = line.split()
            if len(fields) == 2 and fields[0] in SOCKETS + SERVICES:
                try:
                    stamp = float(fields[1])
                except ValueError:
                    continue
                unit = canonical(fields[0])
                self.last[unit] = max(stamp, self.last.get(unit, stamp))

    def admit(self, unit):
        """Whether `unit` may be started or reloaded now; if so the attempt
        is recorded before it is issued."""
        unit = canonical(unit)
        now = time.monotonic()
        if now - self.last.get(unit, now - RESTART_S) < RESTART_S:
            return False
        self.last[unit] = now
        write_atomic(self.path, "".join("%s %.3f\n" % item for item in sorted(self.last.items())))
        return True


def units_ready(ledger, attempts):
    required = required_units()
    ledger.units &= set(required)
    ready = True
    for unit in required:
        current = unit_state(unit)
        if current == "active":
            ledger.units.discard(unit)
            continue
        ready = False
        if current == "unavailable":
            # No answer is no evidence: what was known stays known.
            continue
        ledger.units.add(unit)
        if current == "down" and attempts.admit(unit):
            run(["systemctl", "reset-failed", unit], 10)
            run(["systemctl", "start", "--no-block", unit], 10)
    return ready


def check(ledger, reloads, attempts):
    """One pass: True once keys, reloads and required units are all ready."""
    if not keys_ready(ledger, reloads):
        return False
    synced = reloads.settle(ledger)
    return units_ready(ledger, attempts) and synced


# --- main ----------------------------------------------------------------------


def lock():
    """An exclusive lock on /run/<LOCK> (one helper at a time per guest),
    waited for within the budget; its descriptor."""
    fd = os.open(at(RUN_DIR, "/" + LOCK), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if remaining() <= RESERVE_S + POLL_S:
                os.close(fd)
                raise Late()
            time.sleep(POLL_S)


def record(nonce, state):
    sys.stderr.write("WSSP_SSH %s %s\n" % (nonce, state))
    sys.stderr.flush()


def main():
    global DEADLINE
    if len(sys.argv) != 4 or sys.argv[1] != "check" or not sys.argv[3].isdigit():
        sys.exit(2)
    nonce = sys.argv[2]
    DEADLINE = time.monotonic() + int(sys.argv[3])
    ledger = Ledger()
    try:
        if not cloud_init_disabled():
            state = "skip"
        elif not sshd_installed() and not required_units():
            state = "none"
        else:
            held = lock()
            try:
                attempts = Attempts()
                reloads = Reloads(attempts)
                while True:
                    if check(ledger, reloads, attempts):
                        state = "ok"
                        break
                    if remaining() <= RESERVE_S + POLL_S:
                        raise Late()
                    time.sleep(POLL_S)
            finally:
                os.close(held)
    except Late:
        state = ledger.token()
    except Exception:
        state = "error"
    record(nonce, state)
    sys.exit(0)


if __name__ == "__main__":
    main()
