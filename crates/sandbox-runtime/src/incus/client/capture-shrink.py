"""Fixed host helper. Only the appliance parses or mounts guest filesystems."""

import contextlib
import json
import os
import re
import shlex
import struct
import sys
import tarfile
import time
import zlib

import guestfs

DISK = "/dev/sda"
RAW = "disk.raw"
QCOW = "rootfs.img"
BACKUP = "capture.tar.gz"
PREFIX = "backup/virtual-machine/"
RAW_MEMBER = "backup/virtual-machine.img"
METADATA_LIMIT = 4 * 1024 * 1024


def require(ok):
    if not ok:
        raise ValueError("unsupported or inconsistent capture disk")


def without_templates(data):
    """metadata.yaml without its top-level `templates` mapping. Incus writes
    block YAML, so the mapping's entries are the indented (or blank) lines
    after its key. Anything still naming templates at the top level fails."""
    out = []
    skipping = False
    for line in data.splitlines(keepends=True):
        if skipping and (line[:1] in (b" ", b"\t") or not line.strip()):
            continue
        skipping = re.match(rb"templates\s*:", line) is not None
        if not skipping:
            out.append(line)
    stripped = b"".join(out)
    require(re.search(rb"^[\"']?templates[\"']?\s*:", stripped, re.M) is None)
    return stripped


def unpack(size, architecture):
    """Materialize one sparse raw disk and flat metadata in private staging."""
    seen = set()
    remaining = METADATA_LIMIT
    with tarfile.open(BACKUP, "r|gz") as archive:
        for entry in archive:
            name = entry.name
            if name == RAW_MEMBER:
                require(entry.isreg() and entry.size == size and name not in seen)
                # Skipping zero blocks avoids allocating the provisioned size
                # for a mostly empty root. Only this file gets disk-sized I/O.
                with archive.extractfile(entry) as source, open(RAW, "xb") as out:
                    zero = bytes(1024 * 1024)
                    while chunk := source.read(len(zero)):
                        if chunk == zero:
                            out.seek(len(chunk), os.SEEK_CUR)
                        else:
                            out.write(chunk)
                    out.truncate(size)
                seen.add(name)
                continue
            if not name.startswith(PREFIX):
                continue
            filename = name[len(PREFIX):]
            # A wssp image carries no Incus templates (the runtime already
            # removed them from the capture copy): template files are skipped.
            if filename != "metadata.yaml":
                continue
            require(entry.isreg() and name not in seen and 0 <= entry.size <= remaining)
            with archive.extractfile(entry) as source, open(filename, "xb") as out:
                data = source.read(entry.size)
                require(len(data) == entry.size)
                out.write(without_templates(data))
            remaining -= entry.size
            seen.add(name)
    require(RAW_MEMBER in seen)
    if PREFIX + "metadata.yaml" not in seen:
        with open("metadata.yaml", "x", encoding="utf-8") as out:
            # JSON is valid YAML. The original has no metadata to preserve.
            json.dump({"architecture": architecture, "creation_date": int(time.time())}, out)
    os.unlink(BACKUP)


@contextlib.contextmanager
def appliance(path, fmt="raw", readonly=False):
    with contextlib.closing(guestfs.GuestFS(python_return_dict=True)) as guest:
        guest.set_backend("direct")
        guest.set_network(False)
        guest.set_memsize(768)
        guest.set_smp(1)
        if os.uname().machine == "x86_64":
            guest.config("-cpu", "host,-vmx,-svm")
        guest.add_drive_opts(os.path.abspath(path), format=fmt, readonly=readonly)
        guest.launch()
        require(guest.list_devices() == [DISK])
        yield guest
        guest.shutdown()


def gpt(guest):
    """Read both GPT headers and tables. Parted alone can mask a bad backup."""
    sector = guest.blockdev_getss(DISK)
    disk_bytes = guest.blockdev_getsize64(DISK)
    require(sector in (512, 4096) and disk_bytes % sector == 0)
    last = disk_bytes // sector - 1
    tables = []
    for current, other in ((1, last), (last, 1)):
        header = guest.pread_device(DISK, sector, current * sector)
        require(len(header) == sector and header[:8] == b"EFI PART")
        size, checksum = struct.unpack_from("<II", header, 12)
        require(92 <= size <= sector)
        require(zlib.crc32(header[:16] + bytes(4) + header[20:size]) == checksum)
        own, alternate, start, end = struct.unpack_from("<QQQQ", header, 24)
        require((own, alternate) == (current, other) and 1 < start <= end < last)
        entries, count, width, crc = struct.unpack_from("<QIII", header, 72)
        length = count * width
        require(count > 0 and width >= 128 and length <= 128 * 1024)
        sectors = (length + sector - 1) // sector
        if current == 1:
            require(1 < entries and entries + sectors <= start)
        else:
            require(end < entries and entries + sectors <= last)
        table = guest.pread_device(DISK, length, entries * sector)
        require(len(table) == length and zlib.crc32(table) == crc)
        tables.append((start, end, header[56:72], count, width, table))
    require(tables[0] == tables[1])
    return tables[0]


def fs_size(guest, root):
    info = guest.tune2fs_l(root)
    block = int(info["Block size"])
    count = int(info["Block count"])
    free = int(info["Free blocks"])
    require(block > 0 and count >= free >= 0)
    return block, count * block, (count - free) * block


def inspect(disk_bytes, architecture):
    unpack(disk_bytes, architecture)
    with appliance(RAW) as guest:
        require(guest.part_get_parttype(DISK) == "gpt")
        # The source image may have grown since boot and still carry its old
        # backup GPT location. Relocate it on the scratch disk before inspection.
        guest.part_expand_gpt(DISK)
        _, _, guid, count, width, table = gpt(guest)
        parts = guest.part_list(DISK)
        require(parts)
        part = max(parts, key=lambda part: part["part_end"])
        number = part["part_num"]
        root = f"{DISK}{number}"
        require(1 <= number <= count and guest.inspect_os() == [root])
        guest.umount_all()
        require(guest.vfs_type(root) == "ext4")
        guest.e2fsck(root, correct=True)
        block, size, used = fs_size(guest, root)
        with open("layout.json", "x", encoding="utf-8") as out:
            json.dump({"number": number, "guid": guid.hex(), "width": width, "table": table.hex(),
                       "uuid": guest.vfs_uuid(root)}, out)
        print(json.dumps({
            "diskBytes": guest.blockdev_getsize64(DISK),
            "partitionStart": part["part_start"],
            "partitionBytes": part["part_size"],
            "filesystemBytes": size,
            "usedBytes": used,
            "minimumBytes": guest.vfs_minimum_size(root),
            "sectorBytes": guest.blockdev_getss(DISK),
            "blockBytes": block,
        }))


def layout():
    with open("layout.json", encoding="utf-8") as source:
        return json.load(source)


def shrink_partition(guest, number, end_sector):
    sector = guest.blockdev_getss(DISK)
    part = next(part for part in guest.part_list(DISK) if part["part_num"] == number)
    start = part["part_start"] // sector
    previous_end = (part["part_start"] + part["part_size"]) // sector - 1
    require(start < end_sector <= previous_end)
    if end_sector == previous_end:
        return
    # Parted's script mode refuses a shrink on supported libguestfs versions.
    # Recreate the entry with sgdisk, then compare the entire table at verify.
    attributes = guest.part_get_gpt_attributes(DISK, number) & ((1 << 64) - 1)
    argv = [
        "sgdisk", "--set-alignment=1", f"--delete={number}",
        f"--new={number}:{start}:{end_sector}",
        f"--typecode={number}:{guest.part_get_gpt_type(DISK, number)}",
        f"--partition-guid={number}:{guest.part_get_gpt_guid(DISK, number)}",
        f"--change-name={number}:{guest.part_get_name(DISK, number)}",
        f"--attributes={number}:=:0x{attributes:x}", DISK,
    ]
    guest.debug("sh", [shlex.join(argv)])


def resize(disk_bytes, filesystem_bytes, end_sector):
    info = layout()
    number = info["number"]
    root = f"{DISK}{number}"
    with appliance(RAW) as guest:
        _, size, _ = fs_size(guest, root)
        if filesystem_bytes < size:
            guest.resize2fs_size(root, filesystem_bytes)
        shrink_partition(guest, number, end_sector)
    os.truncate(RAW, disk_bytes)
    with appliance(RAW) as guest:
        guest.part_expand_gpt(DISK)
    info["end"] = end_sector
    info["maxFsBytes"] = filesystem_bytes
    with open("layout.json", "w", encoding="utf-8") as out:
        json.dump(info, out)


def verify(disk_bytes):
    info = layout()
    number = info["number"]
    root = f"{DISK}{number}"
    with appliance(QCOW, "qcow2", readonly=True) as guest:
        require(guest.blockdev_getsize64(DISK) == disk_bytes)
        _, _, guid, _, width, table = gpt(guest)
        require(guid.hex() == info["guid"] and width == info["width"])
        # The last-LBA field of the root is the only partition entry change
        # allowed. In particular, all boot partition IDs and offsets survive.
        expected = bytearray.fromhex(info["table"])
        struct.pack_into("<Q", expected, (number - 1) * width + 40, info["end"])
        require(expected == table)
        require(guest.vfs_type(root) == "ext4" and guest.vfs_uuid(root) == info["uuid"])
        _, size, _ = fs_size(guest, root)
        require(size == info["maxFsBytes"] and size <= guest.blockdev_getsize64(root))
        # Run the appliance's own checker even on libguestfs releases whose
        # e2fsck binding has no -n option. Nothing runs from the guest disk.
        guest.debug("sh", [f"e2fsck -f -n {root}"])
    os.unlink(RAW)
    with tarfile.open("image.tar", "x") as image:
        image.add("metadata.yaml")
        image.add(QCOW)


if __name__ == "__main__":
    mode, *args = sys.argv[1:]
    if mode == "inspect":
        inspect(int(args[0]), args[1])
    elif mode == "resize":
        resize(*(int(arg) for arg in args))
    elif mode == "verify":
        verify(int(args[0]))
    else:
        require(mode == "available" and not args and os.access("/dev/kvm", os.R_OK | os.W_OK))
