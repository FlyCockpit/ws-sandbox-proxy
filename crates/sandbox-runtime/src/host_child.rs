//! Environment policies for host children. Construct scrubbed builders before
//! adding arguments, fixed locale, stdio or process-group settings.
use std::ffi::OsStr;
use std::process::Command;

/// Only the Incus client may inherit host client configuration.
#[derive(Clone, Copy)]
pub enum Environment {
    Incus,
    PathOnly,
}

const INCUS_CLIENT_ENV: &[&str] = &["PATH", "HOME", "INCUS_DIR", "INCUS_SOCKET", "INCUS_CONF"];
const PATH_ENV: &[&str] = &["PATH"];
#[cfg(target_os = "linux")]
pub(crate) const PTY_TERM: &str = "xterm-256color";

fn inherited(policy: Environment) -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    let keys = match policy {
        Environment::Incus => INCUS_CLIENT_ENV,
        Environment::PathOnly => PATH_ENV,
    };
    keys.iter()
        .filter_map(|&key| std::env::var_os(key).map(|value| (key, value)))
}

/// A host child with an explicit inheritance policy. Callers may add fixed
/// constants (for example LC_ALL=C), never inherited workload or credentials.
pub fn command(program: impl AsRef<OsStr>, policy: Environment) -> Command {
    let mut command = Command::new(program);
    command.env_clear().envs(inherited(policy));
    command
}

/// PTY equivalent of the Incus policy, with a fixed terminal type.
#[cfg(target_os = "linux")]
pub(crate) fn incus_pty_command(program: impl AsRef<OsStr>) -> portable_pty::CommandBuilder {
    let mut builder = portable_pty::CommandBuilder::new(program);
    builder.env_clear();
    for (key, value) in inherited(Environment::Incus) {
        builder.env(key, value);
    }
    builder.env("TERM", PTY_TERM);
    builder
}

/// Local host shell identity comes only from NSS for the effective UID.
#[cfg(target_os = "linux")]
pub(crate) fn terminal_command() -> Result<portable_pty::CommandBuilder, crate::RuntimeError> {
    let user = nix::unistd::User::from_uid(nix::unistd::geteuid()).map_err(|_| {
        crate::RuntimeError::new(
            sandbox_protocol::SandboxErrorCode::Internal,
            "host identity lookup failed",
        )
    })?;
    let (name, home) = user
        .map(|u| (u.name, u.dir))
        .unwrap_or_else(|| (String::new(), "/".into()));
    terminal_command_for(&name, &home, terminal_shell(trusted_shell))
}

/// The host terminal's shell. `/bin/sh` (dash on Debian and Ubuntu) has no
/// bracketed paste, which multi-line queued host commands need to be typed
/// safely, so bash is preferred when the host has a trusted one. Both start
/// without startup files the daemon user can write: an agent with host
/// commands runs as that user, and must not be able to plant code (a `sudo`
/// alias, a key macro) in the shell where a person types. zsh is never
/// chosen: it always reads the global zshenv, which may source user files.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TerminalShell {
    /// The canonical path of a trusted bash, run `--noprofile --norc -i`
    /// with `INPUTRC=/dev/null` (no `~/.inputrc`).
    Bash(std::path::PathBuf),
    /// `/bin/sh -i`; `ENV` is unset, so it reads no startup file.
    Sh,
}

#[cfg(target_os = "linux")]
const BASH_PATHS: &[&str] = &["/usr/bin/bash", "/bin/bash"];

#[cfg(target_os = "linux")]
impl TerminalShell {
    pub(crate) fn argv(&self) -> Vec<std::ffi::OsString> {
        match self {
            Self::Bash(path) => vec![
                path.into(),
                "--noprofile".into(),
                "--norc".into(),
                "-i".into(),
            ],
            Self::Sh => vec!["/bin/sh".into(), "-i".into()],
        }
    }
}

/// bash from a fixed system path, as the canonical path `trusted` returns
/// for it, else `/bin/sh`. Neither passwd nor the environment picks it.
#[cfg(target_os = "linux")]
pub(crate) fn terminal_shell(
    trusted: impl Fn(&std::path::Path) -> Option<std::path::PathBuf>,
) -> TerminalShell {
    BASH_PATHS
        .iter()
        .find_map(|path| trusted(std::path::Path::new(path)))
        .map_or(TerminalShell::Sh, TerminalShell::Bash)
}

/// The canonical path of `path` (no symlink left to re-resolve at exec) when
/// it is an executable regular file and it and every directory above it are
/// owned by root and writable by nobody else, so the daemon user cannot swap
/// what runs between this check and the exec.
#[cfg(target_os = "linux")]
pub(crate) fn trusted_shell(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let canonical = std::fs::canonicalize(path).ok()?;
    let inode = |p: &std::path::Path| {
        std::fs::symlink_metadata(p)
            .ok()
            .map(|meta| (meta.is_file(), meta.uid(), meta.mode()))
    };
    trusted_chain(&canonical, inode).then_some(canonical)
}

/// `trusted_shell`'s rule over `(is regular file, uid, mode)` of each path.
#[cfg(target_os = "linux")]
fn trusted_chain(
    canonical: &std::path::Path,
    inode: impl Fn(&std::path::Path) -> Option<(bool, u32, u32)>,
) -> bool {
    let root_only =
        |p: &std::path::Path| inode(p).is_some_and(|(_, uid, mode)| uid == 0 && mode & 0o022 == 0);
    inode(canonical).is_some_and(|(file, _, mode)| file && mode & 0o111 != 0)
        && canonical.ancestors().all(root_only)
}

#[cfg(target_os = "linux")]
fn terminal_command_for(
    name: &str,
    home: &std::path::Path,
    shell: TerminalShell,
) -> Result<portable_pty::CommandBuilder, crate::RuntimeError> {
    let forbidden = |v: &str| {
        ["wssp_host_", "wssp_device_", "wssp_sdk_", "wssp_agent_"]
            .iter()
            .any(|p| v.contains(p))
    };
    let home = if home.is_absolute() && home.is_dir() {
        home
    } else {
        std::path::Path::new("/")
    };
    if forbidden(name) || forbidden(&home.to_string_lossy()) {
        return Err(crate::RuntimeError::new(
            sandbox_protocol::SandboxErrorCode::AccessDenied,
            "host identity refused",
        ));
    }
    let mut command = portable_pty::CommandBuilder::from_argv(shell.argv());
    command.env_clear();
    // SHELL stays /bin/sh whatever runs: a program that starts `$SHELL`
    // (an editor's shell escape) gets no startup files either.
    for (key, value) in [
        ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ("TERM", PTY_TERM),
        ("SHELL", "/bin/sh"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("HISTFILE", "/dev/null"),
        ("INPUTRC", "/dev/null"),
        ("WSSP_HOST_TERMINAL", "1"),
        ("USER", name),
        ("LOGNAME", name),
    ] {
        command.env(key, value);
    }
    command.env("HOME", home);
    command.cwd(home);
    Ok(command)
}

#[cfg(all(test, target_os = "linux"))]
mod terminal_tests {
    use super::*;
    #[test]
    fn host_terminal_uses_nss_home_fixed_environment_and_no_inherited_sentinels() {
        // Inspect builders, without changing process environment or opening a shell.
        let home = std::path::Path::new("/tmp");
        let command = terminal_command_for("daemon-user", home, TerminalShell::Sh).unwrap();
        assert_eq!(command.get_argv(), &["/bin/sh", "-i"]);
        let env: std::collections::BTreeMap<_, _> = command
            .iter_full_env_as_str()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(env.get("HOME").map(String::as_str), Some("/tmp"));
        assert_eq!(env.get("USER").map(String::as_str), Some("daemon-user"));
        assert_eq!(env.get("HISTFILE").map(String::as_str), Some("/dev/null"));
        assert_eq!(env.get("WSSP_HOST_TERMINAL").map(String::as_str), Some("1"));
        assert_eq!(env.get("INPUTRC").map(String::as_str), Some("/dev/null"));
        assert_eq!(env.get("SHELL").map(String::as_str), Some("/bin/sh"));
        assert_eq!(env.len(), 11);
        for key in [
            "SSH_AUTH_SOCK",
            "WSSP_HOST_TOKEN",
            "INCUS_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "LD_PRELOAD",
            "HTTP_PROXY",
        ] {
            assert!(!env.contains_key(key));
        }
        let command = terminal_command_for(
            "daemon",
            std::path::Path::new("relative"),
            TerminalShell::Sh,
        )
        .unwrap();
        assert_eq!(
            command
                .iter_full_env_as_str()
                .find(|(k, _)| *k == "HOME")
                .unwrap()
                .1,
            "/"
        );
        assert!(terminal_command_for("wssp_sdk_refused", home, TerminalShell::Sh).is_err());
        let command = terminal_command().unwrap();
        let user = nix::unistd::User::from_uid(nix::unistd::geteuid()).unwrap();
        if let Some(user) = user {
            assert_eq!(
                command
                    .iter_full_env_as_str()
                    .find(|(k, _)| *k == "USER")
                    .unwrap()
                    .1,
                user.name
            );
        }
    }

    #[test]
    fn host_terminal_shell_is_a_trusted_system_bash_else_sh() {
        use std::path::{Path, PathBuf};
        let canonical = |p: &Path| Some(PathBuf::from("/real").join(p.file_name().unwrap()));
        assert_eq!(
            terminal_shell(canonical),
            TerminalShell::Bash("/real/bash".into())
        );
        let only = |allowed: &'static str| {
            move |p: &Path| (p == Path::new(allowed)).then(|| p.to_path_buf())
        };
        assert_eq!(
            terminal_shell(only("/bin/bash")),
            TerminalShell::Bash("/bin/bash".into())
        );
        assert_eq!(terminal_shell(|_: &Path| None), TerminalShell::Sh);
    }

    #[test]
    fn host_terminal_shells_start_without_user_startup_files_and_the_same_environment() {
        let home = std::path::Path::new("/tmp");
        let env_of = |shell| {
            terminal_command_for("daemon-user", home, shell)
                .unwrap()
                .iter_full_env_as_str()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let bash = TerminalShell::Bash("/usr/bin/bash".into());
        let command = terminal_command_for("daemon-user", home, bash.clone()).unwrap();
        assert_eq!(
            command.get_argv(),
            &["/usr/bin/bash", "--noprofile", "--norc", "-i"]
        );
        let sh = env_of(TerminalShell::Sh);
        assert_eq!(env_of(bash), sh);
        for key in ["ENV", "BASH_ENV", "PROMPT_COMMAND", "SHELLOPTS", "BASHOPTS"] {
            assert!(!sh.contains_key(key));
        }
    }

    #[test]
    fn only_root_owned_executables_under_root_owned_directories_are_trusted_shells() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("wssp-shell-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Group-writable: never a trusted ancestor, whoever runs the tests.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
        let shell = dir.join("bash");
        std::fs::write(&shell, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Not root-owned, and under a group-writable directory.
        assert!(trusted_shell(&shell).is_none());
        assert!(trusted_shell(&dir).is_none());
        assert!(trusted_shell(&dir.join("missing")).is_none());
        // A symlink in a writable directory resolves to its root-owned
        // target, and the target is what runs, never the link.
        let link = dir.join("sh-link");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        let target = trusted_shell(&link).unwrap();
        assert_eq!(target, std::fs::canonicalize("/bin/sh").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        // On these hosts bash exists: the host terminal is bash.
        let chosen = terminal_command().unwrap();
        let argv = chosen.get_argv();
        assert!(argv.iter().any(|arg| arg == "--norc"), "{argv:?}");
        assert!(trusted_shell(std::path::Path::new(&argv[0])).is_some());
    }

    #[test]
    fn a_trusted_shell_needs_every_ancestor_root_owned_and_writable_by_root_only() {
        use std::path::Path;
        let bash = Path::new("/usr/bin/bash");
        let with = |dir_uid: u32, dir_mode: u32, file_mode: u32| {
            move |p: &Path| {
                Some(if p == bash {
                    (true, 0, file_mode)
                } else if p == Path::new("/usr/bin") {
                    (false, dir_uid, dir_mode)
                } else {
                    (false, 0, 0o755)
                })
            }
        };
        assert!(trusted_chain(bash, with(0, 0o755, 0o755)));
        // The file itself is fine, but a directory above it is not.
        assert!(!trusted_chain(bash, with(1000, 0o755, 0o755)));
        assert!(!trusted_chain(bash, with(0, 0o775, 0o755)));
        assert!(!trusted_chain(bash, with(0, 0o1777, 0o755)));
        // The file: group/other-writable, or not executable.
        assert!(!trusted_chain(bash, with(0, 0o755, 0o775)));
        assert!(!trusted_chain(bash, with(0, 0o755, 0o644)));
        // An unreadable ancestor, or not a regular file.
        assert!(!trusted_chain(bash, |p: &Path| (p != Path::new("/"))
            .then_some((true, 0, 0o755))));
        assert!(!trusted_chain(bash, |_: &Path| Some((false, 0, 0o755))));
    }

    /// A real shell on a PTY, with startup files planted in HOME as an agent
    /// running as the daemon user could, and an output reader.
    struct LiveShell {
        writer: Box<dyn std::io::Write + Send>,
        output: std::sync::mpsc::Receiver<Vec<u8>>,
        seen: Vec<u8>,
        _child: Box<dyn portable_pty::Child + Send + Sync>,
    }

    impl LiveShell {
        /// `typeahead` is queued on the terminal before the shell starts.
        fn spawn(shell: TerminalShell, home: &std::path::Path, typeahead: &[u8]) -> Self {
            let command = terminal_command_for("daemon-user", home, shell).unwrap();
            let pair = portable_pty::native_pty_system()
                .openpty(portable_pty::PtySize {
                    rows: 24,
                    cols: 200,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .unwrap();
            let mut writer = pair.master.take_writer().unwrap();
            writer.write_all(typeahead).unwrap();
            writer.flush().unwrap();
            let child = pair.slave.spawn_command(command).unwrap();
            drop(pair.slave);
            let mut reader = pair.master.try_clone_reader().unwrap();
            let (tx, output) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _master = pair.master;
                let mut buf = [0u8; 4096];
                while let Ok(n) = std::io::Read::read(&mut reader, &mut buf) {
                    if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
            Self {
                writer,
                output,
                seen: Vec::new(),
                _child: child,
            }
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.seen).into_owned()
        }

        fn send(&mut self, bytes: &[u8]) {
            self.writer.write_all(bytes).unwrap();
            self.writer.flush().unwrap();
        }

        /// Collects output for `wait`; true once `needle` was seen.
        fn wait_for(&mut self, needle: &str, wait: std::time::Duration) -> bool {
            let deadline = std::time::Instant::now() + wait;
            while !self.text().contains(needle) {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return false;
                }
                if let Ok(bytes) = self
                    .output
                    .recv_timeout(left.min(std::time::Duration::from_millis(50)))
                {
                    self.seen.extend(bytes);
                }
            }
            true
        }
    }

    /// The queued-command wrapper shape (packages/api host-queued-wrapper):
    /// every line break inside the final single-quoted word. Octal escapes,
    /// so the echoed input never matches the `RAN` markers.
    const SINGLE: &[u8] = b"env -u SUDO_ASKPASS -u BASH_ENV -u ENV /bin/sh -c '/bin/sh -c \"$1\"' wssp-queued 'printf \"\\122AN0\\n\"'";
    const MULTI: &[u8] = b"env -u SUDO_ASKPASS -u BASH_ENV -u ENV /bin/sh -c '/bin/sh -c \"$1\"' wssp-queued 'printf \"\\122AN1\\n\"\rfor i in 2; do\r\tprintf \"\\122AN%s\\n\" \"$i\"\rdone'";
    const QUIET: std::time::Duration = std::time::Duration::from_millis(700);
    const LONG: std::time::Duration = std::time::Duration::from_secs(10);

    /// The real shells: bash turns bracketed paste on and runs none of the
    /// startup files planted in HOME; nothing the web client types runs
    /// before Enter (a single line typed ahead of the prompt, or at it
    /// without bracketed paste; a multi-line wrapper as one bracketed paste),
    /// and Enter runs it.
    #[test]
    fn host_terminal_shells_ignore_planted_startup_files_and_run_typed_wrappers_only_on_enter() {
        let home = std::env::temp_dir().join(format!("wssp-shell-home-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let plant = "printf '\\120LANTED\\n'\n";
        for file in [
            ".bashrc",
            ".bash_profile",
            ".bash_login",
            ".profile",
            ".shrc",
            ".zshenv",
        ] {
            std::fs::write(home.join(file), plant).unwrap();
        }
        // Would turn bracketed paste off, and bind Enter-free keys to a run.
        std::fs::write(
            home.join(".inputrc"),
            "set enable-bracketed-paste off\n\"e\": \"\\C-e; printf PLANTED\\C-m\"\n",
        )
        .unwrap();
        let _serial = crate::incus::pty_shim_tests::lock();
        let bash = terminal_shell(trusted_shell);
        assert!(
            matches!(bash, TerminalShell::Bash(_)),
            "no trusted bash on this host"
        );
        for shell in [bash, TerminalShell::Sh] {
            let is_bash = shell != TerminalShell::Sh;
            // 1. A single line typed before the shell even started.
            let mut live = LiveShell::spawn(shell.clone(), &home, SINGLE);
            if is_bash {
                assert!(
                    live.wait_for("\x1b[?2004h", LONG),
                    "{shell:?}: {:?}",
                    live.text()
                );
            }
            assert!(
                !live.wait_for("RAN0", QUIET),
                "{shell:?} ran before Enter: {:?}",
                live.text()
            );
            live.send(b"\r");
            assert!(live.wait_for("RAN0", LONG), "{shell:?}: {:?}", live.text());
            assert!(
                !live.text().contains("PLANTED"),
                "{shell:?}: {:?}",
                live.text()
            );
            live.send(b"exit\r");
            // 2. At the prompt without bracketed paste (sh), as one bracketed
            //    paste with line breaks (bash).
            let mut live = LiveShell::spawn(shell.clone(), &home, b"");
            if is_bash {
                assert!(
                    live.wait_for("\x1b[?2004h", LONG),
                    "{shell:?}: {:?}",
                    live.text()
                );
                live.send(&[b"\x1b[200~", MULTI, b"\x1b[201~"].concat());
                assert!(
                    !live.wait_for("RAN", QUIET),
                    "{shell:?} ran before Enter: {:?}",
                    live.text()
                );
                live.send(b"\r");
                assert!(live.wait_for("RAN2", LONG), "{shell:?}: {:?}", live.text());
                assert!(live.text().contains("RAN1"), "{shell:?}: {:?}", live.text());
            } else {
                let prompt = if nix::unistd::geteuid().is_root() {
                    "# "
                } else {
                    "$ "
                };
                assert!(live.wait_for(prompt, LONG), "{shell:?}: {:?}", live.text());
                assert!(!live.text().contains("\x1b[?2004h"));
                live.send(SINGLE);
                assert!(
                    !live.wait_for("RAN0", QUIET),
                    "{shell:?} ran before Enter: {:?}",
                    live.text()
                );
                live.send(b"\r");
                assert!(live.wait_for("RAN0", LONG), "{shell:?}: {:?}", live.text());
            }
            assert!(
                !live.text().contains("PLANTED"),
                "{shell:?}: {:?}",
                live.text()
            );
            live.send(b"exit\r");
        }
        std::fs::remove_dir_all(&home).unwrap();
    }
}

/// Commands requested by an owner credential use only a minimal, scrubbed host environment.
pub fn agent_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = command(program, Environment::PathOnly);
    command
        .env_clear()
        .envs(agent_environment(std::env::vars_os()));
    command.env("TERM", "dumb").env("WSSP_HOST_COMMAND", "1");
    command
}
fn agent_environment(
    values: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    values
        .into_iter()
        .filter(|(key, value)| {
            let key = key.to_string_lossy();
            // Every `WSSP_` name is dropped, including the user login's CI
            // credential (`WSSP_API_KEY`, `WSSP_SERVER`): an agent's host
            // command never inherits the daemon user's login.
            !key.starts_with("WSSP_")
                && (matches!(
                    key.as_ref(),
                    "PATH" | "HOME" | "USER" | "LOGNAME" | "LANG" | "TZ"
                ) || key.starts_with("LC_"))
                && !["wssp_sdk_", "wssp_host_", "wssp_device_", "wssp_agent_"]
                    .iter()
                    .any(|p| value.to_string_lossy().contains(p))
        })
        .collect()
}
#[cfg(test)]
mod agent_tests {
    use super::*;
    #[test]
    fn host_environment_is_an_allowlist_and_drops_token_values() {
        let input = [
            ("PATH", "/bin"),
            ("HOME", "/tmp"),
            ("LANG", "wssp_agent_fake"),
            ("LC_ALL", "C"),
            ("TZ", "wssp_sdk_fake"),
            ("WSSP_HOST_TOKEN", "refused"),
            ("WSSP_API_KEY", "refused"),
            ("WSSP_SERVER", "https://wssp.example.test"),
            ("SHELL", "/bin/sh"),
            ("LD_PRELOAD", "refused"),
            ("INCUS_DIR", "refused"),
        ];
        let env = agent_environment(input.map(|(k, v)| (k.into(), v.into())));
        assert_eq!(env.len(), 3);
        assert!(
            !env.iter()
                .any(|(k, _)| k == "WSSP_API_KEY" || k == "WSSP_SERVER")
        );
        let child = agent_command("/bin/true");
        assert_eq!(
            child
                .get_envs()
                .find(|(k, _)| *k == "WSSP_HOST_COMMAND")
                .unwrap()
                .1,
            Some(OsStr::new("1"))
        );
    }
}
