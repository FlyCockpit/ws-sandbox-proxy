# wssp root-grow-helper (host-pushed per exec, run as guest root through
# `incus exec --user 0`; never an in-image copy). Arguments are host-derived
# only: grow <nonce> <expected-disk-bytes> <budget-seconds> <hostname>.
# Exactly one record on stderr, exit 0, before the budget ends:
#
#   WSSP_ROOT <nonce> <disk> <part_end> <part> <fstype> <fs> <layout> <statvfs>
#
# Integers in bytes and constant tokens only, never guest text. The daemon
# decides (root_grow.rs); this helper only grows and measures:
# - the block device holding `/` (the mount source's device number, else
#   mountinfo's major:minor; btrfs reports an anonymous one), through sysfs.
#   A partition not ending at its disk's end is grown with `growpart`;
# - the filesystem from its own superblock (ext4, xfs, btrfs). One smaller
#   than its partition is grown online (resize2fs, xfs_growfs, btrfs
#   filesystem resize max), then measured again for a few seconds;
# - layout `partition`, `whole` (a filesystem on the whole disk) or
#   `unsupported` (device mapper, LVM, LUKS, md, anything else): nothing is
#   attempted, and only `statvfs` speaks for the root.
# Failures of the tools are not reported (their output is guest text): the
# measurement after them is the verdict.
#
# Then, best effort and never part of the record (after it, within its own
# IDENTITY_S cap, ending POST_RESERVE_S before the budget), the guest's identity
# (wssp images carry no Incus create templates and no active cloud-init):
# - the hostname `wssp-sbx-<id>` (the instance name, checked against the
#   managed-name format here too) in `/etc/hostname` and the kernel, and the
#   `127.0.1.1` line of `/etc/hosts` (other lines are kept byte for byte);
#   both files are replaced through a fresh temp file and a rename; a link at
#   `/etc/hostname` is replaced, one at `/etc/hosts` is left alone, neither is
#   followed;
# - missing SSH host keys (`ssh-keygen -A`, which creates only missing ones;
#   an incomplete pair is removed first), unless cloud-init is active in the
#   image: it then owns the host keys. With complete keys, an sshd unit
#   enabled at boot that is not active (it failed for want of keys) is reset
#   and started again.
import os
import socket
import stat
import struct
import subprocess
import sys
import time

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": SAFE_PATH, "LC_ALL": "C", "LANG": "C"}
FSTYPES = ("ext4", "xfs", "btrfs")
SECTOR = 512
# Test hooks only (the unit tests exec this source under another __name__
# and point these at a temp tree they own). Production never changes them.
SYS = "/sys"
DEV = "/dev"
MOUNTINFO = "/proc/self/mountinfo"
RUN = True
SETTLE_S = 10.0
ETC = "/etc"
CLOUD_INIT = "/usr/bin/cloud-init"
HOSTS_MAX = 1024 * 1024
HOSTNAME_PREFIX = "wssp-sbx-"
KEYGEN = ["ssh-keygen", "-A"]
# Seconds the best-effort identity step may use after the root's record.
IDENTITY_S = 30.0
POST_RESERVE_S = 20.0
IDENTITY_DEADLINE = 0.0
DEFAULT_HOSTS = (
    "127.0.0.1 localhost\n"
    "127.0.1.1 %s\n"
    "\n"
    "::1 localhost ip6-localhost ip6-loopback\n"
    "ff02::1 ip6-allnodes\n"
    "ff02::2 ip6-allrouters\n"
)
# Seconds kept back from the budget for the final measurement and record.
RESERVE_S = 3.0
DEADLINE = None


def at(root, path):
    return root.rstrip("/") + path


def read_int(path):
    with open(path) as handle:
        return int(handle.read().strip())


def remaining():
    if DEADLINE is None:
        return 3600.0
    return max(0.0, DEADLINE - time.monotonic())


def root_mount():
    """(major:minor, fstype) of the mount at `/` (the last one wins)."""
    found = None
    with open(MOUNTINFO) as handle:
        for line in handle:
            left, sep, right = line.partition(" - ")
            fields = left.split()
            tail = right.split()
            if not sep or len(fields) < 5 or fields[4] != "/" or len(tail) < 2:
                continue
            found = (fields[2], tail[0], tail[1])
    if found is None:
        raise RuntimeError("no root mount")
    majmin, fstype, source = found
    # btrfs (and some others) report an anonymous device number: the mount
    # source names the real block device.
    if source.startswith("/dev/"):
        try:
            st = os.stat(at(DEV, source[len("/dev") :]))
            if stat.S_ISBLK(st.st_mode):
                majmin = "%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev))
        except OSError:
            pass
    return (majmin, fstype)


def device(majmin):
    """(layout, disk sysfs dir, part sysfs dir, disk node, part node, number)."""
    node = os.path.realpath(at(SYS, "/dev/block/" + majmin))
    name = os.path.basename(node)
    if not os.path.isdir(node) or name.startswith(("dm-", "md", "loop", "zram")):
        return ("unsupported", None, node, None, None, None)
    if os.path.exists(os.path.join(node, "partition")):
        disk = os.path.dirname(node)
        return (
            "partition",
            disk,
            node,
            at(DEV, "/" + os.path.basename(disk)),
            at(DEV, "/" + name),
            read_int(os.path.join(node, "partition")),
        )
    return ("whole", node, node, at(DEV, "/" + name), at(DEV, "/" + name), None)


def geometry(layout, disk, part):
    """(disk bytes, partition end bytes, partition bytes) from sysfs."""
    if layout == "unsupported":
        # Only statvfs speaks for such a root; an unresolvable device is 0.
        try:
            size = read_int(os.path.join(part, "size")) * SECTOR
        except (OSError, ValueError):
            size = 0
        return (size, size, size)
    disk_bytes = read_int(os.path.join(disk, "size")) * SECTOR
    if layout == "whole":
        return (disk_bytes, disk_bytes, disk_bytes)
    start = read_int(os.path.join(part, "start")) * SECTOR
    size = read_int(os.path.join(part, "size")) * SECTOR
    return (disk_bytes, start + size, size)


def superblock_bytes(fstype, node):
    """The filesystem's own size from its superblock, or 0."""
    try:
        with open(node, "rb") as handle:
            if fstype == "ext4":
                handle.seek(1024)
                sb = handle.read(1024)
                if len(sb) < 0x158 or struct.unpack_from("<H", sb, 0x38)[0] != 0xEF53:
                    return 0
                blocks = struct.unpack_from("<I", sb, 0x04)[0]
                if struct.unpack_from("<I", sb, 0x60)[0] & 0x80:
                    blocks |= struct.unpack_from("<I", sb, 0x150)[0] << 32
                return blocks * (1024 << struct.unpack_from("<I", sb, 0x18)[0])
            if fstype == "xfs":
                sb = handle.read(16)
                if len(sb) < 16 or sb[:4] != b"XFSB":
                    return 0
                return struct.unpack_from(">I", sb, 4)[0] * struct.unpack_from(">Q", sb, 8)[0]
            if fstype == "btrfs":
                handle.seek(65536)
                sb = handle.read(0x78)
                if len(sb) < 0x78 or sb[0x40:0x48] != b"_BHRfS_M":
                    return 0
                return struct.unpack_from("<Q", sb, 0x70)[0]
    except OSError:
        return 0
    return 0


def statvfs_bytes():
    st = os.statvfs("/")
    return st.f_blocks * st.f_frsize


def run(argv, timeout):
    """The tool's exit status (never its output), or None when it did not run."""
    timeout = min(timeout, remaining() - RESERVE_S)
    if not RUN or timeout <= 0:
        return None
    try:
        return subprocess.run(
            argv,
            env=ENV,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        ).returncode
    except (OSError, subprocess.SubprocessError):
        return None


def grow(nonce, expected):
    majmin, fstype = root_mount()
    fstype = fstype if fstype in FSTYPES else "other"
    layout, disk, part, disk_node, part_node, number = device(majmin)
    disk_bytes, part_end, part_bytes = geometry(layout, disk, part)
    # 2 MiB: growpart's 1 MiB alignment plus the 33-sector backup GPT.
    if layout == "partition" and disk_bytes - part_end > 2 * 1024 * 1024:
        run(["growpart", disk_node, str(number)], 120)
        disk_bytes, part_end, part_bytes = geometry(layout, disk, part)
    fs_bytes = superblock_bytes(fstype, part_node) if layout != "unsupported" else 0
    if layout != "unsupported" and fstype != "other" and fs_bytes < part_bytes - 4 * 1024 * 1024:
        timeout = 120 + part_bytes // (16 * 1024 ** 3)
        if fstype == "ext4":
            run(["resize2fs", part_node], timeout)
        elif fstype == "xfs":
            run(["xfs_growfs", "/"], timeout)
        else:
            run(["btrfs", "filesystem", "resize", "max", "/"], timeout)
        settle = time.monotonic() + min(SETTLE_S, max(0.0, remaining() - RESERVE_S))
        while True:
            fs_bytes = superblock_bytes(fstype, part_node)
            if fs_bytes >= part_bytes - 4 * 1024 * 1024 or time.monotonic() >= settle:
                break
            time.sleep(0.5)
    record(
        nonce,
        "%d %d %d %s %d %s %d"
        % (disk_bytes, part_end, part_bytes, fstype, fs_bytes, layout, statvfs_bytes()),
    )


def valid_hostname(name):
    """The managed instance name format (trait.rs), nothing else."""
    rest = name[len(HOSTNAME_PREFIX) :]
    return (
        name.startswith(HOSTNAME_PREFIX)
        and 1 <= len(rest) <= 54
        and len(name) <= 63
        and rest[0].isascii()
        and rest[0].isalnum()
        and all(c.isascii() and (c.isalnum() or c in "-_") for c in rest)
    )


def read_regular(dfd, name, limit):
    """Bytes of the regular file `name` in `dfd` (no link followed); None
    when it is missing; raises when it is anything else or too large."""
    # O_NONBLOCK: opening a FIFO planted there never waits for a writer.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dfd)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, 65536)
            if not chunk:
                return data
            data += chunk
        raise OSError("too large")
    finally:
        os.close(fd)


def replace_file(dfd, name, data):
    """Replace `name` in `dfd` with `data` (0644) through a fresh temp file."""
    tmp = ".wssp-%s.tmp" % name
    try:
        os.unlink(tmp, dir_fd=dfd)
    except FileNotFoundError:
        pass
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(tmp, flags, 0o644, dir_fd=dfd)
    try:
        os.fchmod(fd, 0o644)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    os.fsync(dfd)


def hosts_text(old, name):
    """`old` with exactly one `127.0.1.1 <name>` line (replacing the first
    such line and dropping later ones, else after the first `127.0.0.1`
    line, else first). Latin-1 keeps every other byte as it was."""
    line = "127.0.1.1 " + name
    lines = old.split("\n")
    out = []
    done = False
    for current in lines:
        fields = current.split("#", 1)[0].split()
        if fields and fields[0] == "127.0.1.1":
            if not done:
                out.append(line)
                done = True
            continue
        out.append(current)
    if not done:
        after = next(
            (i + 1 for i, current in enumerate(out) if current.split("#", 1)[0].split()[:1] == ["127.0.0.1"]),
            0,
        )
        out.insert(after, line)
    text = "\n".join(out)
    return text if text.endswith("\n") else text + "\n"


def set_hostname(dfd, name):
    wanted = (name + "\n").encode("ascii")
    try:
        current = read_regular(dfd, "hostname", 4096)
    except OSError:
        current = None
    if current != wanted:
        replace_file(dfd, "hostname", wanted)
    kernel_hostname(name)


def kernel_hostname(name):
    if socket.gethostname() != name:
        socket.sethostname(name)


def set_hosts(dfd, name):
    old = read_regular(dfd, "hosts", HOSTS_MAX)
    if old is None:
        new = (DEFAULT_HOSTS % name).encode("ascii")
    else:
        new = hosts_text(old.decode("latin-1"), name).encode("latin-1")
    if new != old:
        replace_file(dfd, "hosts", new)


def complete(dfd, name):
    try:
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size > 0


def reset_incomplete_host_keys(check_only=False):
    """Whether an SSH host key pair is missing or incomplete (a link, empty,
    or one half). Unless `check_only`, an incomplete pair is removed:
    `ssh-keygen -A` skips every type whose private file exists. No /etc/ssh:
    no sshd, nothing to do."""
    try:
        dfd = os.open(at(ETC, "/ssh"), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return check_only
    missing = False
    try:
        for kind in ("rsa", "ecdsa", "ed25519"):
            key = "ssh_host_%s_key" % kind
            if complete(dfd, key) and complete(dfd, key + ".pub"):
                continue
            missing = True
            if check_only:
                continue
            for name in (key, key + ".pub"):
                try:
                    os.unlink(name, dir_fd=dfd)
                except OSError:
                    pass
    finally:
        os.close(dfd)
    return missing


def cloud_init_active():
    return os.path.lexists(CLOUD_INIT) and not os.path.exists(at(ETC, "/cloud/cloud-init.disabled"))


def identity(name):
    dfd = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for step in (set_hostname, set_hosts):
            try:
                step(dfd, name)
            except Exception:
                pass
    finally:
        os.close(dfd)
    # An image with active cloud-init (a revision published before wssp
    # turned it off) generates its own host keys on its first boot.
    if cloud_init_active():
        return
    if reset_incomplete_host_keys():
        optional(KEYGEN, 30)
    # Every pass, not only the one that generated the keys: a recovery
    # rerun of this helper finishes what an interrupted pass left.
    if not reset_incomplete_host_keys(check_only=True):
        recover_sshd()


def optional(argv, timeout):
    """`run` for the identity step: also bounded by its own budget."""
    timeout = min(timeout, IDENTITY_DEADLINE - time.monotonic())
    if timeout <= 0:
        return None
    return run(argv, timeout)


def recover_sshd():
    """An sshd enabled at boot (its `multi-user.target.wants` link) fails
    before the keys exist: its `sshd -t` refuses to start without host keys.
    Such a unit that is not active is cleared and started, without waiting.
    The state checked is "enabled and not active", not "failed", so a later
    pass still finishes an interrupted one. A socket-activated, static or
    disabled sshd has no such link and stays as the image has it."""
    for unit in ("ssh.service", "sshd.service"):
        if not os.path.lexists(at(ETC, "/systemd/system/multi-user.target.wants/" + unit)):
            continue
        active = optional(["systemctl", "is-active", "--quiet", unit], 10)
        if active is not None and active != 0:
            optional(["systemctl", "reset-failed", unit], 10)
            optional(["systemctl", "start", "--no-block", unit], 10)


def record(nonce, body):
    sys.stderr.write("WSSP_ROOT %s %s\n" % (nonce, body))
    sys.stderr.flush()


def main():
    global DEADLINE, IDENTITY_DEADLINE
    if (
        len(sys.argv) != 6
        or sys.argv[1] != "grow"
        or not sys.argv[3].isdigit()
        or not sys.argv[4].isdigit()
        or not valid_hostname(sys.argv[5])
    ):
        sys.exit(2)
    nonce = sys.argv[2]
    DEADLINE = time.monotonic() + int(sys.argv[4])
    try:
        grow(nonce, int(sys.argv[3]))
    except Exception:
        record(nonce, "error")
    # Identity after the root and its record: optional work never takes the
    # growth's time. Its own cap, and it stops POST_RESERVE_S before this
    # exec's budget ends: when readiness clamped that budget, the steps after
    # this helper (guest sudo, nested virtualization, the network wait) keep
    # their share of it.
    IDENTITY_DEADLINE = min(time.monotonic() + IDENTITY_S, DEADLINE - POST_RESERVE_S)
    try:
        identity(sys.argv[5])
    except Exception:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()
