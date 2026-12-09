# Fixed per-boot guest action. /dev is volatile; no passwd, group, udev or
# on-disk permission grant can be inherited by a captured template.
import fcntl
import os
import stat
import sys

nonce, uid, gid = sys.argv[1:]
uid, gid = int(uid), int(gid)
if uid <= 0 or gid <= 0:
    raise SystemExit(1)
# Refuse a device baked into the root filesystem: the grant must be volatile.
if os.stat("/dev").st_dev == os.stat("/").st_dev:
    raise SystemExit(1)
fd = os.open("/dev/kvm", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
device = os.fstat(fd)
if not stat.S_ISCHR(device.st_mode) or os.major(device.st_rdev) != 10 or os.minor(device.st_rdev) != 232:
    raise SystemExit(1)
os.fchown(fd, uid, gid)
os.fchmod(fd, 0o600)
os.close(fd)
# The ordinary command helper initializes account groups. Prove the stronger
# condition: even without supplementary groups this uid can open working KVM.
os.setgroups([])
os.setgid(gid)
os.setuid(uid)
fd = os.open("/dev/kvm", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
if fcntl.ioctl(fd, 0xAE00, 0) != 12:  # KVM_GET_API_VERSION
    raise SystemExit(1)
os.close(fd)
sys.stderr.write("WSSP_KVM " + nonce + " ready\n")
