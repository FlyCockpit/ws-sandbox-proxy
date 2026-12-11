//! `__wssp-tunnel-client <daemon pid> <client> <client args…>`: how the node
//! daemon starts a preview-tunnel client so that the client dies with the
//! daemon by construction, also when the daemon is SIGKILLed.
//!
//! The daemon spawns this entry (`/proc/self/exe`) instead of the client.
//! In this process, before anything else:
//! 1. `PR_SET_PDEATHSIG = SIGKILL`: the kernel kills this process when the
//!    daemon THREAD that forked it ends (the daemon spawns clients only on
//!    its `wssp-tunnels` thread, which lives as long as the daemon);
//! 2. the parent must still be the daemon (`getppid`): if the daemon died
//!    between its fork and step 1 we were already reparented and step 1
//!    would never fire, so we exit instead;
//! 3. `PR_SET_NO_NEW_PRIVS`: the exec changes no uid or gid (set-user-ID
//!    and set-group-ID bits are ignored), so no credential change clears
//!    the death signal. The kernel also makes an exec "secure" (and clears
//!    the signal) when the real and effective user or group ids differ, so
//!    such a process is refused ([`ExecPlan::open`]);
//! 4. the exec is planned by [`ExecPlan::open`] so that the kernel loads
//!    exactly one known file: a native ELF, checked here (no file
//!    capabilities: an exec of such a file is a "secure exec", which clears
//!    the death signal even under no_new_privs), executed with a plain
//!    `execve` (no PATH search, no libc fallback to `/bin/sh`). A `#!`
//!    client is run the way the kernel would, but by us: its interpreter
//!    must itself be such an ELF, one level only. The check and the exec
//!    both name the file by path (an exec through the descriptor would
//!    rename the process to its descriptor number and break multicall
//!    binaries), so only someone who can already replace the configured
//!    client (the node's user, or root) could swap it in between;
//! 5. same pid, same process group, the environment and stdio the daemon set.
//!
//! The client must stay one process and must not exec a program with file
//! capabilities itself: a forked child does not inherit the death signal,
//! and a later secure exec clears it (the `tunnel` client does neither).
//! A script client runs as `interpreter [arg] script …`, so until it execs
//! something else its process name and `AT_EXECFN` are the interpreter's.
//! Not covered: a root-registered `binfmt_misc` handler that claims native
//! ELF files, and LSM domain transitions on exec (SELinux).
//!
//! No unsafe and no `pre_exec`: every step runs in this freshly executed
//! single-threaded process. SIGPIPE stays ignored across the exec, as the
//! Rust runtime set it here (the Rust client ignores it anyway).

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The internal entry's first argument.
pub const ENTRY: &str = "__wssp-tunnel-client";

/// The entry's own failures (the client never ran). The daemon plans the
/// same [`ExecPlan`] before it spawns and refuses what that rules out at
/// once; anything else (a change in between, an exec the kernel still
/// rejects) is treated like any client crash.
/// Usage or setup failed (bad arguments, no death signal, wrong parent).
pub const EXIT_SETUP: i32 = 125;
/// The client would not keep the death signal (see [`ExecPlan::open`]).
pub const EXIT_REFUSED: i32 = 126;
/// The exec itself failed.
pub const EXIT_EXEC: i32 = 127;

/// Run the entry (`args` excludes the binary and the entry name). Returns
/// only on failure; on success the process is the client.
pub fn run(args: impl IntoIterator<Item = OsString>) -> i32 {
    let mut args = args.into_iter();
    let (Some(parent), Some(client)) = (args.next(), args.next()) else {
        fail(format!(
            "wssp: {ENTRY} needs the daemon pid and the client path"
        ));
        return EXIT_SETUP;
    };
    let Some(parent) = parent
        .to_str()
        .and_then(|pid| pid.parse::<i32>().ok())
        .filter(|pid| *pid > 0)
        .and_then(rustix::process::Pid::from_raw)
    else {
        fail(format!("wssp: {ENTRY}: the daemon pid is not a process id"));
        return EXIT_SETUP;
    };
    let client = PathBuf::from(client);
    if let Err(error) =
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
    {
        fail(format!(
            "wssp: cannot tie the tunnel client to the daemon: {error}"
        ));
        return EXIT_SETUP;
    }
    // Checked after the death signal is set: from here on the daemon's exit
    // kills us, and before it we see whether it already happened (a
    // reparented process's parent is an older process, never the daemon's
    // number).
    if rustix::process::getppid() != Some(parent) {
        fail("wssp: the daemon that started this tunnel client is gone");
        return EXIT_SETUP;
    }
    if let Err(error) = nix::sys::prctl::set_no_new_privs() {
        fail(format!(
            "wssp: cannot keep the tunnel client from gaining privileges: {error}"
        ));
        return EXIT_SETUP;
    }
    let plan = match ExecPlan::open(&client, &has_file_capabilities) {
        Ok(plan) => plan,
        Err(reason) => {
            fail(format!(
                "wssp: refusing the tunnel client `{}`: {reason}",
                client.display()
            ));
            return EXIT_REFUSED;
        }
    };
    let error = plan.exec(args);
    fail(format!(
        "wssp: cannot run the tunnel client `{}`: {error}",
        client.display()
    ));
    EXIT_EXEC
}

/// A setup failure on stderr (before the client runs; the daemon logs it).
/// Through [`crate::output::diagnostic`]: the client path and its `#!`
/// interpreter are printed terminal-safe.
fn fail(message: impl std::fmt::Display) {
    let _ = crate::output::diagnostic(message);
}

/// The one native ELF the kernel will execute for a client and the
/// arguments that come before the client's own.
pub struct ExecPlan {
    program: PathBuf,
    leading: Vec<OsString>,
}

impl ExecPlan {
    /// Plan the exec of `client` (an absolute path), from this process: a
    /// native ELF without file capabilities (`has_caps`), or a `#!` script
    /// whose interpreter is one (then executed as `interpreter [arg]
    /// client`, as the kernel would). Anything else, or anything unknown,
    /// is refused; so is a process whose exec would be secure anyway.
    pub fn open(
        client: &Path,
        has_caps: &dyn Fn(&File) -> std::io::Result<bool>,
    ) -> Result<Self, String> {
        same_ids(
            rustix::process::getuid().as_raw(),
            rustix::process::geteuid().as_raw(),
            rustix::process::getgid().as_raw(),
            rustix::process::getegid().as_raw(),
        )?;
        // The ids above are this namespace's view: two unmapped ids both
        // read as the overflow id. The kernel's own verdict on this
        // process's last exec covers that: whatever made it secure makes
        // the client's exec secure too.
        initial_exec_security().clone()?;
        if !client.is_absolute() {
            return Err("the path is not absolute".to_string());
        }
        let (file, head) = open_head(client)?;
        // As the kernel requires of any file it executes (also a script).
        rustix::fs::access(client, rustix::fs::Access::EXEC_OK)
            .map_err(|error| format!("it is not executable: {error}"))?;
        if let Some(line) = shebang(&head) {
            let (interpreter, argument) = line?;
            let interpreter_path = Path::new(&interpreter);
            if !interpreter_path.is_absolute() {
                return Err(format!(
                    "its `#!` interpreter `{}` is not an absolute path",
                    interpreter_path.display()
                ));
            }
            let (file, head) = open_head(interpreter_path)?;
            rustix::fs::access(interpreter_path, rustix::fs::Access::EXEC_OK).map_err(|error| {
                format!(
                    "its `#!` interpreter `{}` is not executable: {error}",
                    interpreter_path.display()
                )
            })?;
            native_elf(&head).map_err(|reason| {
                format!(
                    "its `#!` interpreter `{}` {reason}",
                    interpreter_path.display()
                )
            })?;
            no_caps(&file, interpreter_path, has_caps)?;
            let mut leading = vec![interpreter.clone()];
            leading.extend(argument);
            leading.push(client.as_os_str().to_owned());
            return Ok(Self {
                program: interpreter_path.to_path_buf(),
                leading,
            });
        }
        native_elf(&head).map_err(|reason| format!("it {reason}"))?;
        no_caps(&file, client, has_caps)?;
        Ok(Self {
            program: client.to_path_buf(),
            leading: vec![client.as_os_str().to_owned()],
        })
    }

    /// The arguments before the client's own (for tests and diagnostics).
    pub fn leading(&self) -> &[OsString] {
        &self.leading
    }

    /// Execute the plan with `args` after the leading arguments and this
    /// process's environment. Returns only on failure.
    pub fn exec(self, args: impl IntoIterator<Item = OsString>) -> std::io::Error {
        let to_c = |value: OsString| CString::new(value.into_vec()).ok();
        let Some(program) = to_c(self.program.into_os_string()) else {
            return std::io::Error::other("the program path contains a NUL byte");
        };
        let Some(argv) = self
            .leading
            .into_iter()
            .chain(args)
            .map(to_c)
            .collect::<Option<Vec<_>>>()
        else {
            return std::io::Error::other("an argument contains a NUL byte");
        };
        let Some(env) = std::env::vars_os()
            .map(|(key, value)| {
                let mut pair = key;
                pair.push("=");
                pair.push(value);
                to_c(pair)
            })
            .collect::<Option<Vec<_>>>()
        else {
            return std::io::Error::other("an environment variable contains a NUL byte");
        };
        match nix::unistd::execve(&program, &argv, &env) {
            Ok(never) => match never {},
            Err(errno) => errno.into(),
        }
    }
}

/// The `security.capability` attribute exists on the open file.
pub fn has_file_capabilities(file: &File) -> std::io::Result<bool> {
    match rustix::fs::fgetxattr_query(file, "security.capability") {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn no_caps(
    file: &File,
    path: &Path,
    has_caps: &dyn Fn(&File) -> std::io::Result<bool>,
) -> Result<(), String> {
    match has_caps(file) {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "`{}` has file capabilities, so it would not stop with the daemon; remove them (`setcap -r`)",
            path.display()
        )),
        Err(error) => Err(format!(
            "cannot read the file capabilities of `{}`: {error}",
            path.display()
        )),
    }
}

/// The kernel reads this much of a file to pick its loader (`BINPRM_BUF_SIZE`).
const HEAD: u64 = 256;

/// A regular file, opened (close-on-exec, only to be checked), and its
/// first bytes.
fn open_head(path: &Path) -> Result<(File, Vec<u8>), String> {
    let mut file =
        File::open(path).map_err(|error| format!("cannot open `{}`: {error}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|error| format!("cannot inspect `{}`: {error}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("`{}` is not a regular file", path.display()));
    }
    let mut head = Vec::new();
    (&mut file)
        .take(HEAD)
        .read_to_end(&mut head)
        .map_err(|error| format!("cannot read `{}`: {error}", path.display()))?;
    Ok((file, head))
}

/// The kernel makes every exec "secure" (`AT_SECURE`, which clears the
/// death signal) for a process whose real and effective user or group ids
/// differ, file or no file.
pub fn same_ids(ruid: u32, euid: u32, rgid: u32, egid: u32) -> Result<(), String> {
    if ruid == euid && rgid == egid {
        Ok(())
    } else {
        Err(format!(
            "this process runs with differing real and effective ids (uid {ruid}/{euid}, gid {rgid}/{egid}), so the client would not stop with the daemon; start the daemon as its user directly"
        ))
    }
}

/// Save this exec's security verdict before daemon hardening restricts access to auxv.
pub(crate) fn remember_exec_security() {
    let _ = initial_exec_security();
}

fn initial_exec_security() -> &'static Result<(), String> {
    static EXEC_SECURITY: OnceLock<Result<(), String>> = OnceLock::new();
    EXEC_SECURITY.get_or_init(|| {
        let auxv = std::fs::read("/proc/self/auxv")
            .map_err(|error| format!("cannot read this process's auxiliary vector: {error}"))?;
        not_secure(&auxv)
    })
}

/// `AT_SECURE` (23) in an auxiliary vector (native-endian `usize` pairs,
/// ended by `AT_NULL`) is present and 0. Missing or unreadable is refused.
pub fn not_secure(auxv: &[u8]) -> Result<(), String> {
    const AT_NULL: usize = 0;
    const AT_SECURE: usize = 23;
    let word = std::mem::size_of::<usize>();
    let mut words = auxv.chunks_exact(word).map(|chunk| {
        chunk
            .try_into()
            .map(usize::from_ne_bytes)
            .unwrap_or(AT_NULL)
    });
    while let (Some(key), Some(value)) = (words.next(), words.next()) {
        match key {
            AT_NULL => break,
            AT_SECURE if value == 0 => return Ok(()),
            AT_SECURE => {
                return Err(
                    "this process was started as a secure exec (differing real and effective ids, possibly hidden by a user namespace), so the client would not stop with the daemon; start the daemon as its user directly"
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    Err("this process's auxiliary vector has no AT_SECURE entry".to_string())
}

/// A `#!` line exactly as Linux `load_script` (fs/binfmt_script.c) parses
/// it from the first 256 bytes (zero-padded): `None` when the file does not
/// start with `#!`, an error where the kernel refuses it.
fn shebang(head: &[u8]) -> Option<Result<(OsString, Option<OsString>), String>> {
    if !head.starts_with(b"#!") {
        return None;
    }
    let mut buf = [0u8; HEAD as usize];
    let len = head.len().min(buf.len());
    buf[..len].copy_from_slice(&head[..len]);
    Some(parse_shebang(buf).ok_or_else(|| "its `#!` line is malformed".to_string()))
}

/// A line-by-line port of `load_script`; the kernel's helpers search from
/// `first` to `last` INCLUSIVE.
fn parse_shebang(mut buf: [u8; HEAD as usize]) -> Option<(OsString, Option<OsString>)> {
    let spacetab = |b: u8| b == b' ' || b == b'\t';
    let next_non_spacetab =
        |buf: &[u8], first: usize, last: usize| (first..=last).find(|i| !spacetab(buf[*i]));
    let next_terminator = |buf: &[u8], first: usize, last: usize| {
        (first..=last).find(|i| spacetab(buf[*i]) || buf[*i] == 0)
    };
    let buf_end = buf.len() - 1;
    // `strnchr(buf, sizeof(buf), '\n')`: stops at the first NUL.
    let newline = buf
        .iter()
        .position(|b| *b == b'\n' || *b == 0)
        .filter(|at| buf[*at] == b'\n');
    let mut i_end = match newline {
        Some(newline) => newline,
        None => {
            // Entirely blanks, or no later blank/tab/NUL: the interpreter
            // path must be truncated.
            let first = next_non_spacetab(&buf, 2, buf_end)?;
            next_terminator(&buf, first, buf_end)?;
            buf_end
        }
    };
    // Trim trailing blanks (buf[1] is `!`, so this stops by index 2).
    while spacetab(buf[i_end - 1]) {
        i_end -= 1;
    }
    let i_name = next_non_spacetab(&buf, 2, i_end)?;
    if i_name == i_end {
        return None;
    }
    let i_sep = next_terminator(&buf, i_name, i_end);
    let i_arg = i_sep
        .filter(|sep| buf[*sep] != 0)
        .and_then(|sep| next_non_spacetab(&buf, sep, i_end));
    buf[i_end] = 0;
    if let Some(sep) = i_sep {
        buf[sep] = 0;
    }
    // Both are C strings from here on.
    let c_string = |from: usize| {
        let rest = &buf[from..];
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        OsStr::from_bytes(&rest[..end]).to_owned()
    };
    Some((c_string(i_name), i_arg.map(c_string)))
}

/// `head` starts an ELF executable for this machine: the class, byte order,
/// version and machine of this very binary (so no foreign-architecture
/// loader is involved).
fn native_elf(head: &[u8]) -> Result<(), String> {
    let mut own = Vec::new();
    File::open("/proc/self/exe")
        .and_then(|file| file.take(HEAD).read_to_end(&mut own))
        .map_err(|error| format!("cannot be compared: this program's header: {error}"))?;
    let identity = |head: &[u8]| -> Option<([u8; 3], [u8; 2])> {
        if head.get(..4)? != b"\x7fELF" {
            return None;
        }
        Some((
            [*head.get(4)?, *head.get(5)?, *head.get(6)?],
            [*head.get(18)?, *head.get(19)?],
        ))
    };
    let Some(ours) = identity(&own) else {
        return Err("cannot be compared: this program is not an ELF file".to_string());
    };
    match identity(head) {
        Some(theirs) if theirs == ours => {
            // e_type (offset 16, this machine's byte order): an executable
            // or a position-independent one.
            let kind = u16::from_ne_bytes([head[16], head[17]]);
            if kind == 2 || kind == 3 {
                Ok(())
            } else {
                Err("is not an ELF executable".to_string())
            }
        }
        Some(_) => Err("is an ELF file for another machine".to_string()),
        None => Err("is neither a native ELF executable nor a `#!` script".to_string()),
    }
}

#[cfg(test)]
#[path = "tunnel_client_exec_tests.rs"]
mod tests;
