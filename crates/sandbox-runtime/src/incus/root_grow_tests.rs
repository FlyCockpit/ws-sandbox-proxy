//! Root growth: argv, the strict record, the decision, and the real helper run
//! against a temp sysfs/dev/mountinfo tree with a crafted superblock (never a
//! real disk, and the grow tools are not run).
use super::*;
use std::io::Write;
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const NONCE: &str = "0123456789abcdef0123456789abcdef";
const GIB: u64 = 1 << 30;
const HOST: &str = "wssp-sbx-abc123";

fn out(stderr: &str) -> IncusCommandOutput {
    IncusCommandOutput {
        stdout: String::new(),
        stderr: stderr.into(),
        exit_code: 0,
    }
}

fn grown(disk: u64) -> RootRecord {
    // The community layout: a 100 MiB EFI partition at 1 MiB, then the root
    // to the end of the disk (minus the 33-sector backup GPT); ext4 rounds
    // to 4 KiB blocks.
    let part_end = disk - 33 * 512;
    let part = part_end - 206_848 * 512;
    RootRecord {
        disk_bytes: disk,
        part_end_bytes: part_end,
        part_bytes: part,
        fstype: RootFsType::Ext4,
        fs_bytes: part / 4096 * 4096,
        layout: RootLayout::Partition,
        statvfs_bytes: part / 100 * 97,
    }
}

#[test]
fn argv_is_host_derived() {
    let argv = root_grow_argv(NONCE, 48 * GIB, Duration::from_secs(120), HOST);
    assert_eq!(argv[..5], ["python3", "-I", "-S", "-B", "-c"]);
    assert_eq!(argv[5], ROOT_GROW_HELPER);
    // The helper's budget leaves the daemon's wait a margin for the record.
    assert_eq!(argv[6..], ["grow", NONCE, "51539607552", "115", HOST]);
    assert_eq!(
        root_grow_argv(NONCE, GIB, Duration::from_secs(2), HOST)[9],
        "1"
    );
    assert!(ROOT_GROW_HELPER.contains("wssp root-grow-helper"));
}

#[test]
fn records_are_strict_and_nonce_bound() {
    let good = format!(
        "WSSP_ROOT {NONCE} 51539607552 51539590656 51433684480 ext4 51433680896 partition 49778450432\n"
    );
    // The live 48 GiB community sandbox (cloud-init growpart, 2026-11-16).
    assert_eq!(
        parse_root_record(NONCE, &out(&good)),
        Some(RootRecord {
            disk_bytes: 51_539_607_552,
            part_end_bytes: 51_539_590_656,
            part_bytes: 51_433_684_480,
            fstype: RootFsType::Ext4,
            fs_bytes: 51_433_680_896,
            layout: RootLayout::Partition,
            statvfs_bytes: 49_778_450_432,
        })
    );
    for bad in [
        good.trim_end().to_string(),
        good.replace("ext4", "zfs"),
        good.replace("partition", "lvm"),
        good.replace("51433680896", "-1"),
        good.replace("51433680896", "5143368089x"),
        good.replace(" 49778450432", ""),
        good.replace(" 49778450432", " 49778450432 1"),
        format!("WSSP_ROOT ffff{} 1 1 1 ext4 1 whole 1\n", &NONCE[4..]),
        format!("WSSP_ROOT {NONCE} error\n"),
        format!("x\n{good}"),
    ] {
        assert!(parse_root_record(NONCE, &out(&bad)).is_none(), "{bad}");
    }
    let mut failed = out(&good);
    failed.exit_code = 1;
    assert!(parse_root_record(NONCE, &failed).is_none());
    let mut chatty = out(&good);
    chatty.stdout = "guest text".into();
    assert!(parse_root_record(NONCE, &chatty).is_none());
}

#[test]
fn a_root_grown_to_its_disk_passes() {
    for disk in [8 * GIB, 24 * GIB, 32 * GIB, 48 * GIB, 2048 * GIB] {
        assert_eq!(decide_root(disk, Some(grown(disk))), Ok(()), "{disk}");
    }
    // A volume the storage driver rounded up is still the configured disk.
    assert_eq!(
        decide_root(32 * GIB, Some(grown(32 * GIB + 4 * MIB))),
        Ok(())
    );
    let whole = RootRecord {
        layout: RootLayout::Whole,
        part_end_bytes: 32 * GIB,
        part_bytes: 32 * GIB,
        fs_bytes: 32 * GIB,
        ..grown(32 * GIB)
    };
    assert_eq!(decide_root(32 * GIB, Some(whole)), Ok(()));
    let btrfs = RootRecord {
        fstype: RootFsType::Btrfs,
        fs_bytes: grown(32 * GIB).part_bytes - 12 * MIB,
        ..grown(32 * GIB)
    };
    assert_eq!(decide_root(32 * GIB, Some(btrfs)), Ok(()));
}

#[test]
fn a_root_that_did_not_grow_fails_with_its_label() {
    let disk = 48 * GIB;
    assert_eq!(
        decide_root(disk, None),
        Err(ReadinessCheck::NoRecord(ReadinessRecord::Root))
    );
    // The 32 GiB image root on a 48 GiB disk: nothing grew.
    let image = grown(32 * GIB);
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                disk_bytes: disk,
                ..image
            })
        ),
        Err(ReadinessCheck::PartitionNotGrown)
    );
    // The partition grew, the filesystem did not (even by 1 GiB).
    let partition = grown(disk);
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                fs_bytes: partition.part_bytes - GIB,
                ..partition
            })
        ),
        Err(ReadinessCheck::FsNotGrown)
    );
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                fs_bytes: 0,
                ..partition
            })
        ),
        Err(ReadinessCheck::FsNotGrown)
    );
    // The guest sees less disk than wssp configured.
    assert_eq!(
        decide_root(disk, Some(grown(32 * GIB))),
        Err(ReadinessCheck::DiskSmall)
    );
    // Inconsistent geometry is never a pass.
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                part_end_bytes: disk + 1,
                ..partition
            })
        ),
        Err(ReadinessCheck::RecordInvalid)
    );
}

#[test]
fn an_unsupported_layout_passes_only_when_it_already_fills_the_disk() {
    let disk = 32 * GIB;
    let lvm = RootRecord {
        layout: RootLayout::Unsupported,
        fstype: RootFsType::Ext4,
        fs_bytes: 0,
        ..grown(disk)
    };
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                statvfs_bytes: disk / 100 * 96,
                ..lvm
            })
        ),
        Ok(())
    );
    assert_eq!(
        decide_root(
            disk,
            Some(RootRecord {
                statvfs_bytes: disk / 2,
                ..lvm
            })
        ),
        Err(ReadinessCheck::LayoutUnsupported)
    );
    let other = RootRecord {
        fstype: RootFsType::Other,
        statvfs_bytes: 8 * GIB,
        ..grown(disk)
    };
    assert_eq!(
        decide_root(disk, Some(other)),
        Err(ReadinessCheck::LayoutUnsupported)
    );
    // An LVM root: the helper reports the 31 GiB logical volume, not the
    // 32 GiB disk. Judged against the configured disk, never `disk_small`.
    let lv = RootRecord {
        layout: RootLayout::Unsupported,
        fstype: RootFsType::Ext4,
        disk_bytes: 31 * GIB,
        part_end_bytes: 31 * GIB,
        part_bytes: 31 * GIB,
        fs_bytes: 0,
        statvfs_bytes: 30 * GIB,
    };
    assert_eq!(decide_root(disk, Some(lv)), Ok(()));
}

#[test]
fn failures_are_typed_root_disk_not_grown_with_a_constant_label() {
    for check in ReadinessCheck::ALL
        .into_iter()
        .filter(|check| check.fits(ReadinessFailureReason::RootDiskNotGrown))
    {
        let check = check
            .for_reason(ReadinessFailureReason::RootDiskNotGrown)
            .unwrap();
        let error = not_grown(check);
        assert_eq!(error.code, SandboxErrorCode::GuestUnavailable);
        assert_eq!(
            error.readiness_reason(),
            Some(ReadinessFailureReason::RootDiskNotGrown)
        );
        assert_eq!(error.readiness_check(), Some(check));
        assert_eq!(error.diagnostic(), Some(check.as_str()));
    }
    assert_eq!(
        ReadinessFailureReason::RootDiskNotGrown.as_str(),
        "root_disk_not_grown"
    );
}

#[test]
fn root_grow_exec_bound_distinguishes_budget_cut_from_helper_deadline() {
    assert_eq!(
        bound_exec_deadline(ROOT_GROW_DEADLINE, Duration::from_secs(120)),
        (Duration::from_secs(120), ExecBound::Budget)
    );
    assert_eq!(
        bound_exec_deadline(ROOT_GROW_DEADLINE, ROOT_GROW_DEADLINE),
        (ROOT_GROW_DEADLINE, ExecBound::Budget)
    );
    assert_eq!(
        bound_exec_deadline(ROOT_GROW_DEADLINE, Duration::from_secs(300)),
        (ROOT_GROW_DEADLINE, ExecBound::HelperDeadline)
    );
}

#[test]
fn root_grow_keeps_readiness_exec_error_distinguishes_budget_vs_own_deadline() {
    let timeout = RuntimeError::new(SandboxErrorCode::Timeout, "timed out");
    let agent_timeout = RuntimeError::new(SandboxErrorCode::GuestUnavailable, "budget exhausted")
        .with_readiness_reason(ReadinessFailureReason::AgentTimeout);
    let unavailable = RuntimeError::new(SandboxErrorCode::GuestUnavailable, "broken");

    // Budget-bound or pre-spawn (not_issued) timeouts propagate so readiness
    // reports `agent_timeout`.
    assert!(keeps_readiness_exec_error(
        ExecBound::Budget,
        false,
        &timeout
    ));
    assert!(keeps_readiness_exec_error(
        ExecBound::Budget,
        true,
        &timeout
    ));
    assert!(keeps_readiness_exec_error(
        ExecBound::HelperDeadline,
        true,
        &timeout
    ));
    // Own-deadline hang with readiness budget remaining collapses to `None` ->
    // `root_disk_not_grown` (`no_record`).
    assert!(!keeps_readiness_exec_error(
        ExecBound::HelperDeadline,
        false,
        &timeout
    ));
    // Non-timeout guest errors still collapse to `None`.
    assert!(!keeps_readiness_exec_error(
        ExecBound::Budget,
        false,
        &unavailable
    ));

    // Fence, cancel, not-running, unknown-outcome, inconclusive enforcement and
    // already-classified AgentTimeout propagate under every bound.
    let kept = [
        RuntimeError::new(SandboxErrorCode::IdempotencyConflict, "fence"),
        RuntimeError::new(SandboxErrorCode::UnknownOutcome, "unknown"),
        RuntimeError::new(SandboxErrorCode::Cancelled, "cancelled"),
        RuntimeError::new(SandboxErrorCode::SandboxNotRunning, "stopped"),
        RuntimeError::new(SandboxErrorCode::Internal, "inconclusive").enforcement_inconclusive(),
        agent_timeout,
    ];
    for err in &kept {
        assert!(
            keeps_readiness_exec_error(ExecBound::HelperDeadline, false, err),
            "{err:?}"
        );
        assert!(
            keeps_readiness_exec_error(ExecBound::Budget, false, err),
            "{err:?}"
        );
    }
}

// --- the real helper, against a temp tree -------------------------------

struct Tree {
    root: PathBuf,
}
impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// An ext4 superblock image (1 KiB at offset 1024) with `blocks` 4 KiB blocks.
fn ext4_image(path: &Path, blocks: u64) {
    let mut image = vec![0u8; 4096];
    let sb = &mut image[1024..2048];
    sb[0x04..0x08].copy_from_slice(&((blocks & 0xffff_ffff) as u32).to_le_bytes());
    sb[0x18..0x1c].copy_from_slice(&2u32.to_le_bytes()); // 1024 << 2 = 4096
    sb[0x38..0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
    sb[0x60..0x64].copy_from_slice(&0x80u32.to_le_bytes()); // 64bit
    sb[0x150..0x154].copy_from_slice(&((blocks >> 32) as u32).to_le_bytes());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, image).unwrap();
}

/// `/` on sda2 (8:2): disk `disk_sectors`, root partition from sector
/// 206848 for `part_sectors`, ext4 of `fs_blocks`.
fn tree(name: &str, disk_sectors: u64, part_sectors: u64, fs_blocks: u64) -> Tree {
    let root = std::env::temp_dir().join(format!(
        "wssp-root-grow-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let disk = root.join("sys/devices/pci0000:00/virtio1/host0/block/sda");
    write(&disk.join("size"), &format!("{disk_sectors}\n"));
    write(&disk.join("sda2/partition"), "2\n");
    write(&disk.join("sda2/start"), "206848\n");
    write(&disk.join("sda2/size"), &format!("{part_sectors}\n"));
    std::fs::create_dir_all(root.join("sys/dev/block")).unwrap();
    symlink(disk.join("sda2"), root.join("sys/dev/block/8:2")).unwrap();
    ext4_image(&root.join("dev/sda2"), fs_blocks);
    write(
        &root.join("mountinfo"),
        "22 1 0:21 / /proc rw - proc proc rw\n28 1 8:2 / / rw,relatime shared:1 - ext4 /dev/sda2 rw\n",
    );
    std::fs::create_dir_all(root.join("etc")).unwrap();
    Tree { root }
}

fn run_helper(tree: &Tree) -> String {
    let (code, stderr) = run_helper_as(tree, HOST);
    assert_eq!(code, 0, "{stderr}");
    stderr
}

/// The real helper with every guest seam inside `tree`: `/etc` is
/// `<tree>/etc`, the kernel hostname is written to `<tree>/kernel-hostname`,
/// cloud-init counts as installed when `<tree>/cloud-init` exists, and tools
/// are logged to `<tree>/ran` instead of run (the record logs `RECORD`
/// there too): they succeed, except that `systemctl is-active` succeeds
/// only for units listed in `<tree>/active-units`. With `<tree>/real-keygen`, `ssh-keygen -A` really
/// runs, with `-f <tree>` (so it writes `<tree>/etc/ssh` only);
/// `<tree>/identity-s` overrides the identity step's own cap and
/// `<tree>/budget` the helper's budget argument (default 30). Returns
/// (exit code, stderr). Only simulated sleeps consume the helper's budgets;
/// host scheduling and the real keygen cannot exhaust a synchronous fixture.
fn run_helper_as(tree: &Tree, hostname: &str) -> (i32, String) {
    let root = tree.root.to_str().unwrap();
    let harness = format!(
        "import os, sys\nsrc = sys.stdin.read()\ng = {{'__name__': 'wssp_test'}}\nexec(compile(src, 'root-grow-helper', 'exec'), g)\n\
         ns = g\n{clock}\n\
         g['SYS'] = {sys:?}\ng['DEV'] = {dev:?}\ng['MOUNTINFO'] = {mi:?}\ng['RUN'] = False\ng['SETTLE_S'] = 0.0\n\
         g['ETC'] = {etc:?}\ng['CLOUD_INIT'] = {cloud:?}\ng['KEYGEN'] = ['ssh-keygen', '-A', '-f', {root:?}]\n\
         def kernel(name):\n    open({kernel:?}, 'w').write(name)\n\
         def ran(argv, timeout):\n    open({ran:?}, 'a').write(' '.join(argv) + '\\n')\n    \
             if argv[0] == 'ssh-keygen' and os.path.exists({root:?} + '/real-keygen'):\n        \
                 import subprocess\n        \
                 return subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode\n    \
             for verb, listed in (('is-active', '/active-units'),):\n        \
                 if argv[:2] == ['systemctl', verb]:\n            \
                     units = open({root:?} + listed).read().split() if os.path.exists({root:?} + listed) else []\n            \
                     return 0 if argv[-1] in units else 1\n    \
             return 0\n\
         real_record = g['record']\n\
         def record(nonce, body):\n    open({ran:?}, 'a').write('RECORD\\n')\n    real_record(nonce, body)\n\
         g['kernel_hostname'] = kernel\ng['run'] = ran\ng['record'] = record\n\
         if os.path.exists({root:?} + '/identity-s'):\n    g['IDENTITY_S'] = float(open({root:?} + '/identity-s').read())\n\
         budget = open({root:?} + '/budget').read().strip() if os.path.exists({root:?} + '/budget') else '30'\n\
         sys.argv = ['helper', 'grow', {NONCE:?}, '1', budget, {hostname:?}]\n\
         code = 0\ntry:\n    g['main']()\nexcept SystemExit as e:\n    code = e.code\n\
         open({exit:?}, 'w').write(str(code))\n",
        sys = format!("{root}/sys"),
        dev = format!("{root}/dev"),
        mi = format!("{root}/mountinfo"),
        etc = format!("{root}/etc"),
        cloud = format!("{root}/cloud-init"),
        kernel = format!("{root}/kernel-hostname"),
        ran = format!("{root}/ran"),
        exit = format!("{root}/exit"),
        clock = crate::capture::VIRTUAL_CLOCK_PY,
    );
    let mut child = Command::new("python3")
        .args(["-I", "-S", "-B", "-c", &harness])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(ROOT_GROW_HELPER.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.stdout.is_empty(), "no stdout");
    let code = std::fs::read_to_string(tree.root.join("exit"))
        .unwrap_or_else(|_| panic!("harness: {}", String::from_utf8_lossy(&out.stderr)));
    (
        code.parse().unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn helper_record(tree: &Tree) -> RootRecord {
    let stderr = run_helper(tree);
    parse_root_record(NONCE, &out(&stderr)).unwrap_or_else(|| panic!("record: {stderr}"))
}

#[test]
fn helper_measures_a_grown_root_from_sysfs_and_the_superblock() {
    // The live 48 GiB community sandbox's geometry.
    let t = tree("grown", 100_663_296, 100_456_415, 12_557_051);
    let r = helper_record(&t);
    assert_eq!(r.disk_bytes, 51_539_607_552);
    assert_eq!(r.part_end_bytes, (206_848 + 100_456_415) * 512);
    assert_eq!(r.part_bytes, 100_456_415 * 512);
    assert_eq!(r.fstype, RootFsType::Ext4);
    assert_eq!(r.fs_bytes, 12_557_051 * 4096);
    assert_eq!(r.layout, RootLayout::Partition);
    assert!(r.statvfs_bytes > 0);
    assert_eq!(decide_root(48 * GIB, Some(r)), Ok(()));
}

#[test]
fn helper_reports_an_ungrown_root_without_guest_text() {
    // An 8 GiB image root on a 48 GiB disk (the tools are not run here).
    let t = tree("ungrown", 100_663_296, 16_570_335, 2_071_291);
    let stderr = run_helper(&t);
    assert!(stderr.starts_with(&format!("WSSP_ROOT {NONCE} ")));
    assert_eq!(stderr.lines().count(), 1);
    let r = parse_root_record(NONCE, &out(&stderr)).unwrap();
    assert_eq!(
        decide_root(48 * GIB, Some(r)),
        Err(ReadinessCheck::PartitionNotGrown)
    );
}

#[test]
fn helper_reports_error_when_nothing_is_mounted_at_root() {
    let t = tree("nomount", 100_663_296, 100_456_415, 12_557_051);
    write(
        &t.root.join("mountinfo"),
        "22 1 0:21 / /proc rw - proc proc rw\n",
    );
    let stderr = run_helper(&t);
    assert_eq!(stderr, format!("WSSP_ROOT {NONCE} error\n"));
    assert_eq!(
        decide_root(48 * GIB, parse_root_record(NONCE, &out(&stderr))),
        Err(ReadinessCheck::NoRecord(ReadinessRecord::Root))
    );
}

#[test]
fn helper_treats_device_mapper_roots_as_unsupported() {
    let t = tree("dm", 100_663_296, 100_456_415, 12_557_051);
    let dm = t.root.join("sys/devices/virtual/block/dm-0");
    write(&dm.join("size"), "100663296\n");
    std::fs::remove_file(t.root.join("sys/dev/block/8:2")).unwrap();
    symlink(dm, t.root.join("sys/dev/block/8:2")).unwrap();
    let r = helper_record(&t);
    assert_eq!(r.layout, RootLayout::Unsupported);
    assert_eq!(r.fs_bytes, 0);
}

#[test]
fn helper_reports_an_unresolvable_root_device_as_unsupported_not_an_error() {
    // btrfs-style anonymous device number with no block device behind it.
    let t = tree("anon", 100_663_296, 100_456_415, 12_557_051);
    write(
        &t.root.join("mountinfo"),
        "28 1 0:33 / / rw,relatime shared:1 - btrfs /dev/vda2 rw\n",
    );
    let r = helper_record(&t);
    assert_eq!(r.layout, RootLayout::Unsupported);
    assert_eq!(r.fstype, RootFsType::Btrfs);
    assert_eq!((r.disk_bytes, r.fs_bytes), (0, 0));
    assert!(r.statvfs_bytes > 0);
}

// --- guest identity (no create templates, cloud-init disabled) ----------

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn identity_tree(name: &str) -> Tree {
    tree(name, 100_663_296, 100_456_415, 12_557_051)
}

#[test]
fn identity_sets_hostname_and_only_the_127_0_1_1_hosts_line() {
    let t = identity_tree("ident");
    let etc = t.root.join("etc");
    write(&etc.join("hostname"), "wssp-cap-old\n");
    write(
        &etc.join("hosts"),
        "127.0.0.1 localhost\n127.0.1.1 wssp-cap-old\n10.0.0.5 db # mine\n127.0.1.1 stale\n\n::1 ip6-localhost",
    );
    let stderr = run_helper(&t);
    // The record is unchanged by the identity step.
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(parse_root_record(NONCE, &out(&stderr)).is_some());
    assert_eq!(read(&etc.join("hostname")), format!("{HOST}\n"));
    assert_eq!(read(&t.root.join("kernel-hostname")), HOST);
    assert_eq!(
        read(&etc.join("hosts")),
        format!("127.0.0.1 localhost\n127.0.1.1 {HOST}\n10.0.0.5 db # mine\n\n::1 ip6-localhost\n")
    );
    use std::os::unix::fs::PermissionsExt as _;
    for file in ["hostname", "hosts"] {
        let mode = std::fs::metadata(etc.join(file))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o644, "{file}");
    }
    assert!(
        std::fs::read_dir(&etc)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")),
        "no temp file left"
    );
}

#[test]
fn identity_adds_a_missing_hosts_line_and_creates_missing_files() {
    let t = identity_tree("ident-add");
    let etc = t.root.join("etc");
    write(
        &etc.join("hosts"),
        "# comment\n127.0.0.1 localhost\n::1 ip6-localhost\n",
    );
    run_helper(&t);
    assert_eq!(
        read(&etc.join("hosts")),
        format!("# comment\n127.0.0.1 localhost\n127.0.1.1 {HOST}\n::1 ip6-localhost\n")
    );
    assert_eq!(read(&etc.join("hostname")), format!("{HOST}\n"));
    let t = identity_tree("ident-none");
    run_helper(&t);
    let hosts = read(&t.root.join("etc/hosts"));
    assert!(
        hosts.starts_with(&format!("127.0.0.1 localhost\n127.0.1.1 {HOST}\n")),
        "{hosts}"
    );
}

#[test]
fn identity_never_follows_links_and_keeps_a_linked_hosts_file() {
    let t = identity_tree("ident-link");
    let etc = t.root.join("etc");
    let outside = t.root.join("outside");
    write(&outside, "keep\n");
    symlink(&outside, etc.join("hostname")).unwrap();
    symlink(&outside, etc.join("hosts")).unwrap();
    run_helper(&t);
    assert_eq!(read(&outside), "keep\n", "a link target is never written");
    // The hostname link is replaced by a regular file; the hosts link (not a
    // regular file wssp can edit in place) is left as it is.
    let hostname = std::fs::symlink_metadata(etc.join("hostname")).unwrap();
    assert!(hostname.file_type().is_file());
    assert_eq!(read(&etc.join("hostname")), format!("{HOST}\n"));
    assert!(
        std::fs::symlink_metadata(etc.join("hosts"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn identity_refuses_a_hostname_outside_the_managed_format() {
    for bad in [
        "wssp-sbx-",
        "other-abc",
        "wssp-sbx-a b",
        "wssp-sbx-a\n127.0.0.1 evil",
        "wssp-sbx--lead",
        "wssp-sbx-é",
        &format!("wssp-sbx-{}", "a".repeat(55)),
    ] {
        let t = identity_tree("ident-bad");
        let (code, stderr) = run_helper_as(&t, bad);
        assert_eq!(code, 2, "{bad:?}");
        assert!(stderr.is_empty(), "no record: {stderr}");
        assert!(!t.root.join("etc/hostname").exists(), "{bad:?}");
        assert!(!t.root.join("kernel-hostname").exists(), "{bad:?}");
    }
}

#[test]
fn identity_creates_missing_ssh_host_keys_unless_cloud_init_owns_them() {
    let keygen = |t: &Tree| {
        std::fs::read_to_string(t.root.join("ran"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("ssh-keygen -A "))
            .count()
    };
    let key = |t: &Tree, kind: &str, pub_: bool| {
        t.root.join(format!(
            "etc/ssh/ssh_host_{kind}_key{}",
            if pub_ { ".pub" } else { "" }
        ))
    };
    let all_keys = |t: &Tree| {
        for kind in ["rsa", "ecdsa", "ed25519"] {
            write(&key(t, kind, false), "private");
            write(&key(t, kind, true), "public");
        }
    };
    // No sshd configuration: nothing to do.
    let t = identity_tree("keys-nossh");
    run_helper(&t);
    assert_eq!(keygen(&t), 0);
    // Keys scrubbed at capture, cloud-init installed but disabled.
    let t = identity_tree("keys-missing");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    write(&t.root.join("cloud-init"), "");
    write(&t.root.join("etc/cloud/cloud-init.disabled"), "");
    run_helper(&t);
    assert_eq!(keygen(&t), 1);
    // Every pair complete: nothing to do, nothing removed.
    let t = identity_tree("keys-complete");
    all_keys(&t);
    run_helper(&t);
    assert_eq!(keygen(&t), 0, "every key present");
    assert_eq!(read(&key(&t, "rsa", false)), "private");
    // An incomplete pair (half missing, empty, or a link) is removed, so
    // `ssh-keygen -A` (which skips a type whose private file exists)
    // recreates it; complete pairs stay.
    for (case, break_pair) in [
        ("pub-missing", 0),
        ("private-empty", 1),
        ("private-link", 2),
    ] {
        let t = identity_tree(case);
        all_keys(&t);
        let target = t.root.join("outside-key");
        write(&target, "keep");
        match break_pair {
            0 => std::fs::remove_file(key(&t, "ed25519", true)).unwrap(),
            1 => write(&key(&t, "ed25519", false), ""),
            _ => {
                std::fs::remove_file(key(&t, "ed25519", false)).unwrap();
                symlink(&target, key(&t, "ed25519", false)).unwrap();
            }
        }
        run_helper(&t);
        assert_eq!(keygen(&t), 1, "{case}");
        assert!(
            std::fs::symlink_metadata(key(&t, "ed25519", false)).is_err()
                && std::fs::symlink_metadata(key(&t, "ed25519", true)).is_err(),
            "{case}: the incomplete pair is removed"
        );
        assert_eq!(read(&key(&t, "rsa", false)), "private", "{case}");
        assert_eq!(
            read(&target),
            "keep",
            "{case}: a link target is never touched"
        );
    }
    // Active cloud-init (an existing revision) generates its own keys: an
    // incomplete pair is left to it.
    let t = identity_tree("keys-cloud");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    write(&key(&t, "rsa", false), "");
    write(&t.root.join("cloud-init"), "");
    run_helper(&t);
    assert_eq!(keygen(&t), 0);
    assert!(key(&t, "rsa", false).exists());
}

/// A FIFO (or anything but a regular file) at `/etc/hosts` or
/// `/etc/hostname` never blocks the helper: the record still arrives.
#[test]
fn identity_never_blocks_on_a_planted_fifo() {
    let t = identity_tree("ident-fifo");
    for name in ["hosts", "hostname"] {
        let path = t.root.join("etc").join(name);
        let status = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(status.success());
    }
    let stderr = run_helper(&t);
    assert!(
        parse_root_record(NONCE, &out(&stderr)).is_some(),
        "{stderr}"
    );
    // The FIFO at hosts is left alone; hostname is replaced.
    assert!(
        std::fs::symlink_metadata(t.root.join("etc/hosts"))
            .unwrap()
            .file_type()
            .is_fifo()
    );
    assert_eq!(read(&t.root.join("etc/hostname")), format!("{HOST}\n"));
}

fn ran(t: &Tree) -> Vec<String> {
    std::fs::read_to_string(t.root.join("ran"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// With cloud-init off, an sshd enabled at boot fails before readiness
/// creates the keys (`sshd -t` refuses to start without them): with the
/// keys complete, a unit enabled at boot (its `multi-user.target.wants`
/// link) that is not active is reset and started (without waiting), on
/// every pass, so a recovery rerun finishes an interrupted one. Anything
/// else is left alone.
#[test]
fn identity_restarts_an_enabled_sshd_that_failed_for_want_of_keys() {
    let tools = |t: &Tree| -> Vec<String> {
        ran(t)
            .into_iter()
            .filter(|c| c.starts_with("systemctl") || c.starts_with("ssh-keygen"))
            .map(|c| {
                if c.starts_with("ssh-keygen -A ") {
                    "ssh-keygen".to_owned()
                } else {
                    c
                }
            })
            .collect()
    };
    let keys = |t: &Tree| {
        for kind in ["rsa", "ecdsa", "ed25519"] {
            write(&t.root.join(format!("etc/ssh/ssh_host_{kind}_key")), "k");
            write(
                &t.root.join(format!("etc/ssh/ssh_host_{kind}_key.pub")),
                "k",
            );
        }
    };
    let wants = |t: &Tree, unit: &str| {
        let dir = t.root.join("etc/systemd/system/multi-user.target.wants");
        std::fs::create_dir_all(&dir).unwrap();
        symlink("/usr/lib/systemd/system/ssh.service", dir.join(unit)).unwrap();
    };
    let t = identity_tree("sshd-failed");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    wants(&t, "ssh.service");
    run_helper(&t);
    // The fake keygen writes nothing: keys stay incomplete, no recovery.
    assert_eq!(tools(&t), ["ssh-keygen"]);
    // Complete keys: every pass that still sees the enabled unit inactive
    // (failed, or reset by an interrupted pass) clears and starts it.
    keys(&t);
    for pass in 0..2 {
        std::fs::remove_file(t.root.join("ran")).unwrap();
        run_helper(&t);
        assert_eq!(
            tools(&t),
            [
                "systemctl is-active --quiet ssh.service",
                "systemctl reset-failed ssh.service",
                "systemctl start --no-block ssh.service",
            ],
            "pass {pass}"
        );
    }
    // Active, or not enabled at boot (socket-activated, static, disabled):
    // left alone, never even queried without the link.
    let t = identity_tree("sshd-active");
    keys(&t);
    wants(&t, "ssh.service");
    write(&t.root.join("active-units"), "ssh.service\n");
    run_helper(&t);
    assert_eq!(tools(&t), ["systemctl is-active --quiet ssh.service"]);
    let t = identity_tree("sshd-socket");
    keys(&t);
    run_helper(&t);
    assert!(tools(&t).is_empty(), "{:?}", tools(&t));
    // Fedora's unit name.
    let t = identity_tree("sshd-fedora");
    keys(&t);
    wants(&t, "sshd.service");
    run_helper(&t);
    assert_eq!(
        tools(&t),
        [
            "systemctl is-active --quiet sshd.service",
            "systemctl reset-failed sshd.service",
            "systemctl start --no-block sshd.service",
        ]
    );
    // Active cloud-init owns sshd and its keys: nothing is touched.
    let t = identity_tree("sshd-cloud");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    wants(&t, "ssh.service");
    write(&t.root.join("cloud-init"), "");
    run_helper(&t);
    assert!(tools(&t).is_empty(), "{:?}", tools(&t));
}

/// The identity step runs after the root is grown and its record printed,
/// so it never takes the growth's time; with no identity budget left it
/// runs no tool (the files are still written).
#[test]
fn identity_runs_after_the_root_record_within_its_own_budget() {
    // An ungrown root: growpart runs (logged), then the record.
    let t = tree("ident-order", 100_663_296, 16_570_335, 2_071_291);
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    run_helper(&t);
    let calls = ran(&t);
    let at = |prefix: &str| {
        calls
            .iter()
            .position(|c| c.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix}: {calls:?}"))
    };
    assert!(at("growpart") < at("RECORD") && at("RECORD") < at("ssh-keygen"));
    let t = identity_tree("ident-budget");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    write(&t.root.join("identity-s"), "0");
    let stderr = run_helper(&t);
    assert!(parse_root_record(NONCE, &out(&stderr)).is_some());
    assert_eq!(ran(&t), ["RECORD"]);
    assert_eq!(read(&t.root.join("etc/hostname")), format!("{HOST}\n"));
}

/// The identity step leaves the end of the helper's budget to the
/// readiness steps after it: with a budget of no more than that reserve, it
/// runs no tool (the files are still written, the record is unchanged).
#[test]
fn identity_leaves_the_budget_end_to_later_readiness_steps() {
    let t = identity_tree("ident-reserve");
    std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
    write(&t.root.join("budget"), "20");
    let stderr = run_helper(&t);
    assert!(
        parse_root_record(NONCE, &out(&stderr)).is_some(),
        "{stderr}"
    );
    assert_eq!(ran(&t), ["RECORD"]);
    assert_eq!(read(&t.root.join("etc/hostname")), format!("{HOST}\n"));
}

/// The real `ssh-keygen -A` (written under the temp tree with `-f`): every
/// pair is usable and matching, a complete pair survives a repair of
/// another, and two sandboxes from one image get different keys.
#[test]
fn identity_generates_matching_and_unique_host_keys() {
    if !Path::new("/usr/bin/ssh-keygen").exists() {
        eprintln!("skipped: no /usr/bin/ssh-keygen");
        return;
    }
    let public = |t: &Tree, kind: &str| {
        read(&t.root.join(format!("etc/ssh/ssh_host_{kind}_key.pub")))
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let derived = |t: &Tree, kind: &str| {
        let out = Command::new("/usr/bin/ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(t.root.join(format!("etc/ssh/ssh_host_{kind}_key")))
            .output()
            .unwrap();
        assert!(out.status.success(), "{kind}");
        String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let sandbox = |name: &str| {
        let t = identity_tree(name);
        std::fs::create_dir_all(t.root.join("etc/ssh")).unwrap();
        write(&t.root.join("real-keygen"), "");
        run_helper(&t);
        for kind in ["rsa", "ecdsa", "ed25519"] {
            assert_eq!(public(&t, kind), derived(&t, kind), "{name} {kind}");
        }
        t
    };
    let a = sandbox("keys-real-a");
    let b = sandbox("keys-real-b");
    for kind in ["rsa", "ecdsa", "ed25519"] {
        assert_ne!(public(&a, kind), public(&b, kind), "{kind} reused");
    }
    // Repair: the half-missing ed25519 pair is regenerated and matches; the
    // complete rsa pair is kept as it was.
    let rsa = read(&a.root.join("etc/ssh/ssh_host_rsa_key"));
    let old = public(&a, "ed25519");
    std::fs::remove_file(a.root.join("etc/ssh/ssh_host_ed25519_key.pub")).unwrap();
    run_helper(&a);
    assert_eq!(public(&a, "ed25519"), derived(&a, "ed25519"));
    assert_ne!(public(&a, "ed25519"), old);
    assert_eq!(read(&a.root.join("etc/ssh/ssh_host_rsa_key")), rsa);
}
