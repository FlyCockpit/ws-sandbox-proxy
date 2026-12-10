//! The entry runs as the real `wssp` binary; the client is a stand-in script
//! that records its pid and its parent-death signal, then waits.

use super::*;
use crate::managed_child::ManagedChild;
use crate::sandbox_relay::test_support::install_executable;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Writes `<pid> <pdeathsig> <no_new_privs> <args…>` to `$MARK`, then
/// sleeps until killed.
const CLIENT: &str = r#"#!/usr/bin/env python3
import ctypes, os, sys, time
sig = ctypes.c_int(0)
ctypes.CDLL(None).prctl(2, ctypes.byref(sig), 0, 0, 0)  # PR_GET_PDEATHSIG
nnp = ctypes.CDLL(None).prctl(39, 0, 0, 0, 0)  # PR_GET_NO_NEW_PRIVS
with open(os.environ["MARK"] + ".tmp", "w") as f:
    f.write(f"{os.getpid()} {sig.value} {nnp} {' '.join(sys.argv[1:])}")
os.rename(os.environ["MARK"] + ".tmp", os.environ["MARK"])
time.sleep(600)
"#;

struct Setup {
    dir: tempfile::TempDir,
    client: PathBuf,
    mark: PathBuf,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("client");
    install_executable(&client, CLIENT, 0o755);
    let mark = dir.path().join("mark");
    Setup { dir, client, mark }
}

fn wssp() -> PathBuf {
    crate::host_process::test_wssp_binary().unwrap()
}

/// `(pid, pdeathsig, no_new_privs, args)` once the client wrote its mark.
fn wait_mark(mark: &Path) -> (i32, i32, i32, String) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(mark) {
            let mut parts = text.splitn(4, ' ');
            let pid = parts.next().unwrap().parse().unwrap();
            let sig = parts.next().unwrap().parse().unwrap();
            let nnp = parts.next().unwrap().parse().unwrap();
            return (pid, sig, nnp, parts.next().unwrap_or_default().to_string());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the client never ran");
}

fn pin(pid: i32) -> OwnedFd {
    rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap()
}

/// The pinned process exited (a zombie counts) within `limit`.
fn exits_within(pinned: &OwnedFd, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        let mut fds = [rustix::event::PollFd::new(
            pinned,
            rustix::event::PollFlags::IN,
        )];
        let timeout = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        if rustix::event::poll(&mut fds, Some(&timeout)).is_ok()
            && fds[0].revents().contains(rustix::event::PollFlags::IN)
        {
            return true;
        }
    }
    false
}

fn entry(s: &Setup, parent: u32) -> Command {
    let mut command = Command::new(wssp());
    command
        .arg(ENTRY)
        .arg(parent.to_string())
        .arg(&s.client)
        .arg("--state-dir")
        .arg("/x")
        .arg("daemon")
        .env("MARK", &s.mark)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

#[test]
fn the_client_replaces_the_entry_with_the_death_signal_set() {
    let s = setup();
    let mut child = ManagedChild::spawn(&mut entry(&s, std::process::id())).unwrap();
    let (pid, sig, nnp, args) = wait_mark(&s.mark);
    // Executed in place: the daemon's child IS the client.
    assert_eq!(pid, i32::try_from(child.id()).unwrap());
    assert_eq!(sig, libc_sigkill());
    // No exec can gain privileges, so none clears the death signal.
    assert_eq!(nnp, 1);
    assert_eq!(args, "--state-dir /x daemon");
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn the_entry_exits_when_its_parent_is_not_the_daemon_any_more() {
    // The parent named is not the real one: as if the daemon died before
    // the death signal was set and this process was reparented.
    let s = setup();
    let status = entry(&s, 1).status().unwrap();
    assert_eq!(status.code(), Some(EXIT_SETUP));
    assert!(!s.mark.exists(), "the client must not run");
    // Malformed arguments never run anything either (no panic either).
    for parent in ["0", "-1", &i32::MIN.to_string(), "2147483648", "x"] {
        let status = Command::new(wssp())
            .arg(ENTRY)
            .arg(parent)
            .arg(&s.client)
            .env("MARK", &s.mark)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(EXIT_SETUP), "parent {parent}");
        assert!(!s.mark.exists());
    }
}

/// "Has file capabilities" for exactly the file at `marked`.
fn caps_on(marked: &Path) -> impl Fn(&std::fs::File) -> std::io::Result<bool> + use<> {
    use std::os::unix::fs::MetadataExt;
    let marked = std::fs::metadata(marked).map(|meta| meta.ino()).ok();
    move |file| Ok(Some(file.metadata()?.ino()) == marked)
}

fn no_caps(_: &std::fs::File) -> std::io::Result<bool> {
    Ok(false)
}

#[test]
fn the_exec_plan_runs_only_a_checked_native_elf() {
    let s = setup();
    let os = |text: &str| OsString::from(text);
    // A native ELF runs as itself.
    let elf = Path::new("/bin/sh");
    let plan = ExecPlan::open(elf, &no_caps).unwrap();
    assert_eq!(plan.leading(), [os("/bin/sh")]);
    // A script runs through its interpreter, as the kernel would run it:
    // interpreter, the one optional argument, the script path.
    let script = s.dir.path().join("wrapper");
    install_executable(&script, "#! \t/bin/sh  -e -x \t\nexec true\n", 0o755);
    let plan = ExecPlan::open(&script, &no_caps).unwrap();
    assert_eq!(
        plan.leading(),
        [os("/bin/sh"), os("-e -x"), script.clone().into_os_string()]
    );
    // NUL ends the interpreter path, as in the kernel.
    install_executable(&script, b"#!/bin/sh\0junk\n".as_slice(), 0o755);
    assert_eq!(
        ExecPlan::open(&script, &no_caps).unwrap().leading(),
        [os("/bin/sh"), script.clone().into_os_string()]
    );
    // Refused: a nested script, a relative interpreter, a non-ELF file, a
    // foreign-machine ELF, a file that is not executable, a relative path.
    let nested = s.dir.path().join("nested");
    install_executable(&nested, format!("#!{}\n", script.display()), 0o755);
    let refused = |path: &Path| ExecPlan::open(path, &no_caps).err().unwrap();
    assert!(
        refused(&nested).contains("interpreter"),
        "{}",
        refused(&nested)
    );
    install_executable(&script, "#!sh\n", 0o755);
    assert!(refused(&script).contains("not an absolute path"));
    let junk = s.dir.path().join("junk");
    install_executable(&junk, "MZ not a program", 0o755);
    assert!(refused(&junk).contains("neither"), "{}", refused(&junk));
    let mut foreign = std::fs::read("/proc/self/exe").unwrap()[..64].to_vec();
    foreign[18] ^= 0xff;
    let foreign_path = s.dir.path().join("foreign");
    install_executable(&foreign_path, foreign, 0o755);
    assert!(refused(&foreign_path).contains("another machine"));
    let plain = s.dir.path().join("plain");
    install_executable(&plain, "#!/bin/sh\n", 0o644);
    assert!(refused(&plain).contains("not executable"));
    assert!(refused(Path::new("bin/sh")).contains("not absolute"));
    // An interpreter that is not executable is refused before the spawn.
    let sh_copy = s.dir.path().join("sh-copy");
    install_executable(&sh_copy, std::fs::read("/bin/sh").unwrap(), 0o644);
    install_executable(&script, format!("#!{}\n", sh_copy.display()), 0o755);
    assert!(
        refused(&script).contains("not executable"),
        "{}",
        refused(&script)
    );
}

#[test]
fn shebang_lines_parse_as_the_kernel_parses_them() {
    let parse = |head: &[u8]| shebang(head).map(|line| line.ok());
    let os = |text: &str| OsString::from(text);
    assert_eq!(parse(b"\x7fELF"), None);
    assert_eq!(
        parse(b"#!/usr/bin/env python3\nimport os\n"),
        Some(Some((os("/usr/bin/env"), Some(os("python3")))))
    );
    // The newline search stops at a NUL; the argument is a C string.
    assert_eq!(
        parse(b"#!/bin/sh -x\0junk \n"),
        Some(Some((os("/bin/sh"), Some(os("-x")))))
    );
    // A full 256-byte header without a newline: the last byte is cut off.
    let mut full = b"#!/bin/sh ".to_vec();
    full.resize(256, b'a');
    assert_eq!(
        parse(&full),
        Some(Some((os("/bin/sh"), Some(OsString::from("a".repeat(245))))))
    );
    // ... and an interpreter name that fills it is taken as truncated.
    let mut truncated = b"#!/".to_vec();
    truncated.resize(256, b'x');
    assert_eq!(parse(&truncated), Some(None));
    // Only blanks, or nothing: refused.
    assert_eq!(parse(b"#!   \n"), Some(None));
    assert_eq!(parse(b"#!\n"), Some(None));
    // Nothing but padding: the kernel parses an empty name (and then
    // fails to open it); the plan refuses it as not absolute.
    assert_eq!(parse(b"#!"), Some(Some((os(""), None))));
    // The last buffer byte, no newline (the kernel's searches include it).
    let name = |len: usize| format!("/{}", "x".repeat(len));
    let with_last = |last: u8| {
        let mut head = format!("#!{}", name(252)).into_bytes();
        head.push(last);
        head
    };
    for last in *b" \t" {
        assert_eq!(
            parse(&with_last(last)),
            Some(Some((os(&name(252)), None))),
            "terminator {last:?} at byte 255"
        );
    }
    // A 255-byte file: byte 255 is zero padding, a terminator too.
    assert_eq!(
        parse(format!("#!{}", name(252)).as_bytes()),
        Some(Some((os(&name(252)), None)))
    );
    // A non-terminator there (and none before): truncated.
    assert_eq!(parse(&with_last(b'y')), Some(None));
    // A newline there ends the line.
    assert_eq!(parse(&with_last(b'\n')), Some(Some((os(&name(252)), None))));
    // Terminator at 254, a stray byte at 255: the stray byte is cut off.
    let mut head = format!("#!{}", name(251)).into_bytes();
    head.extend(b" y");
    assert_eq!(parse(&head), Some(Some((os(&name(251)), None))));
    // An argument running into byte 255 loses that byte.
    let mut head = b"#!/bin/sh ".to_vec();
    head.resize(255, b'a');
    head.push(b'b');
    assert_eq!(
        parse(&head),
        Some(Some((os("/bin/sh"), Some(OsString::from("a".repeat(245))))))
    );
    // Leading blanks, a tab separator, trailing blanks, a short file.
    assert_eq!(
        parse(b" #!/bin/sh"),
        None,
        "only a file starting with #! is a script"
    );
    assert_eq!(
        parse(b"#!\t /bin/sh\t-e  \t"),
        // No newline in a short file: the kernel trims nothing (byte 254 is
        // padding), so the blanks stay in the argument.
        Some(Some((os("/bin/sh"), Some(os("-e  \t")))))
    );
    // An embedded NUL inside the argument ends it.
    assert_eq!(
        parse(b"#!/bin/sh a\0b c\n"),
        Some(Some((os("/bin/sh"), Some(os("a")))))
    );
}

#[test]
fn a_secure_exec_hidden_from_the_ids_is_refused() {
    let auxv = |pairs: &[(usize, usize)]| -> Vec<u8> {
        pairs
            .iter()
            .flat_map(|(key, value)| [key.to_ne_bytes(), value.to_ne_bytes()])
            .flatten()
            .collect()
    };
    assert!(not_secure(&auxv(&[(6, 4096), (23, 0), (0, 0)])).is_ok());
    assert!(not_secure(&auxv(&[(6, 4096), (23, 1), (0, 0)])).is_err());
    // Missing (or after the end marker), or truncated: refused.
    assert!(not_secure(&auxv(&[(6, 4096), (0, 0), (23, 0)])).is_err());
    assert!(not_secure(&auxv(&[(6, 4096)])).is_err());
    assert!(not_secure(&[]).is_err());
    // This test process was not started as a secure exec.
    assert!(not_secure(&std::fs::read("/proc/self/auxv").unwrap()).is_ok());
}

#[test]
fn a_process_with_differing_real_and_effective_ids_is_refused() {
    // Every exec of such a process is a secure exec (the death signal is
    // cleared), whatever the file: refused before the file is looked at.
    assert!(same_ids(1000, 1000, 1000, 1000).is_ok());
    assert!(same_ids(1000, 0, 1000, 1000).is_err());
    assert!(same_ids(1000, 1000, 1000, 27).is_err());
}

#[test]
fn a_client_or_interpreter_with_file_capabilities_is_refused() {
    // A secure exec (file capabilities on the executed file) clears the
    // death signal even under no_new_privs; the executed file is the
    // client or, for a script, its interpreter, checked on the open file.
    let s = setup();
    let script = s.dir.path().join("wrapper");
    install_executable(&script, "#!/bin/sh\nexec true\n", 0o755);
    assert!(ExecPlan::open(&script, &caps_on(Path::new("/bin/sh"))).is_err());
    // The script's own attributes are not what the kernel would execute.
    assert!(ExecPlan::open(&script, &caps_on(&script)).is_ok());
    let refused = ExecPlan::open(Path::new("/bin/sh"), &caps_on(Path::new("/bin/sh")))
        .err()
        .unwrap();
    assert!(refused.contains("file capabilities"), "{refused}");
    // Unknown is refused.
    let unreadable =
        |_: &std::fs::File| -> std::io::Result<bool> { Err(std::io::Error::other("denied")) };
    assert!(ExecPlan::open(Path::new("/bin/sh"), &unreadable).is_err());
    // The real lookup: these files carry none.
    assert!(ExecPlan::open(&s.client, &has_file_capabilities).is_ok());
}

#[test]
fn the_entry_refuses_a_real_capability_binary_and_scripts_it_runs() {
    // Unprivileged tests cannot add capabilities; use a system binary that
    // ships with them when the host has one.
    let candidates = [
        "/usr/bin/ping",
        "/bin/ping",
        "/usr/bin/mtr-packet",
        "/usr/bin/newuidmap",
        "/usr/bin/newgidmap",
        "/usr/bin/gst-ptp-helper",
        "/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper",
        "/usr/bin/arping",
        "/usr/sbin/arping",
    ];
    let Some(capable) = candidates.iter().map(Path::new).find(|path| {
        std::fs::File::open(path)
            .and_then(|file| has_file_capabilities(&file))
            .unwrap_or(false)
    }) else {
        eprintln!("NOT RUN: no binary with file capabilities on this host");
        return;
    };
    eprintln!("capability binary: {}", capable.display());
    let s = setup();
    let status = Command::new(wssp())
        .arg(ENTRY)
        .arg(std::process::id().to_string())
        .arg(capable)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(EXIT_REFUSED), "{}", capable.display());
    install_executable(&s.client, format!("#!{}\n", capable.display()), 0o755);
    let status = entry(&s, std::process::id()).status().unwrap();
    assert_eq!(status.code(), Some(EXIT_REFUSED));
    assert!(!s.mark.exists());
}

#[test]
fn a_relative_client_path_is_refused() {
    let s = setup();
    let status = Command::new(wssp())
        .arg(ENTRY)
        .arg(std::process::id().to_string())
        .arg("client")
        .current_dir(s.dir.path())
        .env("MARK", &s.mark)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(EXIT_REFUSED));
    assert!(!s.mark.exists());
}

#[test]
fn a_client_dies_when_its_daemon_is_sigkilled() {
    // The stand-in daemon forks the entry with its own pid, as the daemon
    // does, and is then SIGKILLed: no graceful stop, no sweep.
    let s = setup();
    let mut daemon = ManagedChild::spawn(
        Command::new("/bin/sh")
            .arg("-c")
            .arg(r#""$0" "$1" "$$" "$2" daemon & wait"#)
            .arg(wssp())
            .arg(ENTRY)
            .arg(&s.client)
            .env("MARK", &s.mark)
            .stdin(Stdio::null()),
    )
    .unwrap();
    let (pid, sig, _, _) = wait_mark(&s.mark);
    assert_eq!(sig, libc_sigkill());
    let client = pin(pid);
    assert!(!exits_within(&client, Duration::from_millis(200)));
    daemon.kill().unwrap();
    daemon.wait().unwrap();
    assert!(
        exits_within(&client, Duration::from_secs(10)),
        "the client outlived its daemon"
    );
}

#[test]
fn a_client_dies_with_the_thread_that_started_it() {
    // Why the manager forks only on its long-lived thread: the death signal
    // follows the forking THREAD, not the process.
    let s = setup();
    let mut command = entry(&s, std::process::id());
    let mark = s.mark.clone();
    // The thread ends only once the client runs (the death signal is set
    // before the client starts; ending earlier would hand the fork to a
    // sibling thread before the entry tied itself to it).
    let (mut child, (pid, _, _, _)) = std::thread::spawn(move || {
        let child = ManagedChild::spawn(&mut command).unwrap();
        (child, wait_mark(&mark))
    })
    .join()
    .unwrap();
    assert_eq!(pid, i32::try_from(child.id()).unwrap());
    let client = pin(pid);
    assert!(
        exits_within(&client, Duration::from_secs(10)),
        "the client outlived the thread that forked it"
    );
    child.wait().unwrap();
}

fn libc_sigkill() -> i32 {
    rustix::process::Signal::KILL.as_raw()
}
