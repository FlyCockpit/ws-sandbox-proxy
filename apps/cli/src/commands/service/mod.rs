//! `wssp host service install|status|uninstall`: the host daemon as a
//! systemd **user** service (Linux). See docs/guide/hosts.md#run-as-a-service.
//!
//! The unit text lives in [`unit`] (the checked-in example is a generated
//! copy). Install writes it with the resolved path of the running binary,
//! the way the guard installer writes its unit (temp + fsync + rename +
//! fsync(dir)), checks lingering, reloads the user manager and enables and
//! (re)starts the service. Drop-ins under `wssp-host.service.d/` are never
//! touched. Every `systemctl`/`loginctl` call goes through [`System`], so the
//! tests drive the whole flow with a fake.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};

pub(crate) mod ops;
#[cfg(test)]
mod tests;
pub mod unit;

pub use ops::{InstallOutcome, Linger, StatusReport};

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: ServiceCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum ServiceCommand {
    /// Install or update the `wssp-host` systemd user service for the running binary, enable lingering and start it.
    Install(InstallArgs),
    /// Check the service: unit, binary and version, active/enabled, lingering and the last exit; exits 1 when unhealthy.
    Status(StatusArgs),
    /// Stop and disable the service, then remove the unit it installed (drop-ins are kept).
    Uninstall(UninstallArgs),
}

#[derive(Debug, clap::Args)]
pub struct InstallArgs {
    /// Restart the running daemon at once (running commands are stopped), also when nothing changed, instead of the graceful reload.
    #[arg(long)]
    pub restart: bool,
}

#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    /// Print the status as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct UninstallArgs {
    /// Remove the unit even if the service could not be confirmed stopped and disabled.
    #[arg(long)]
    pub force: bool,
}

/// One finished child process.
#[derive(Debug, Clone, Default)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn stderr_line(&self) -> String {
        let line = self
            .stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("");
        line.chars().take(200).collect()
    }
}

/// Everything install/status/uninstall ask of the machine besides the unit
/// file itself.
pub trait System {
    /// `systemctl --user <args>`.
    fn systemctl(&mut self, args: &[&str]) -> Result<Output>;
    /// `loginctl <args>`.
    fn loginctl(&mut self, args: &[&str]) -> Result<Output>;
    /// `<binary> --version`.
    fn version_of(&mut self, binary: &Path) -> Result<Output>;
    /// Pause between state polls.
    fn sleep(&mut self, duration: Duration);
    /// Monotonic time since an arbitrary origin.
    fn now(&mut self) -> Duration;
}

const CHILD_TIMEOUT: Duration = Duration::from_secs(90);

/// The real machine: scrubbed children (system PATH, `LC_ALL=C`) that keep
/// only what reaching the user manager needs.
struct Machine {
    uid: u32,
    origin: std::time::Instant,
}

impl Machine {
    /// Read per call: enabling lingering creates `/run/user/<uid>` after
    /// this process started.
    fn env(&self) -> Vec<(&'static str, OsString)> {
        let mut env = Vec::new();
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|dir| Path::new(dir).is_absolute())
            .or_else(|| {
                let dir = PathBuf::from(format!("/run/user/{}", self.uid));
                dir.is_dir().then(|| dir.into_os_string())
            });
        if let Some(dir) = runtime {
            env.push(("XDG_RUNTIME_DIR", dir));
        }
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            env.push(("DBUS_SESSION_BUS_ADDRESS", bus));
        }
        // Timestamps in `systemctl show` print in this zone; ops parses UTC.
        env.push(("TZ", OsString::from("UTC")));
        env
    }

    fn run(&self, program: &str, args: &[&str], timeout: Duration) -> Result<Output> {
        let out = crate::commands::guard::tools::run_with_env(program, args, &self.env(), timeout)?;
        Ok(Output {
            success: out.success,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

impl System for Machine {
    fn systemctl(&mut self, args: &[&str]) -> Result<Output> {
        let mut full = vec!["--user"];
        full.extend_from_slice(args);
        self.run("systemctl", &full, CHILD_TIMEOUT)
    }

    fn loginctl(&mut self, args: &[&str]) -> Result<Output> {
        self.run("loginctl", args, CHILD_TIMEOUT)
    }

    fn version_of(&mut self, binary: &Path) -> Result<Output> {
        let program = binary.to_str().context("binary path is not UTF-8")?;
        self.run(program, &["--version"], Duration::from_secs(10))
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn now(&mut self) -> Duration {
        self.origin.elapsed()
    }
}

/// Who runs the service and where its unit lives.
#[derive(Debug, Clone)]
pub struct Account {
    pub uid: u32,
    /// Name for printed commands and the private-group proof ([`account_name`]).
    pub name: String,
    /// Home directory, `%h` in the unit ([`account_home`]).
    pub home: Option<PathBuf>,
    /// `$XDG_CONFIG_HOME/systemd/user` (or `~/.config/systemd/user`).
    pub unit_dir: PathBuf,
}

impl Account {
    pub fn unit_path(&self) -> PathBuf {
        self.unit_dir.join(unit::UNIT_NAME)
    }

    pub fn lock_path(&self) -> PathBuf {
        self.unit_dir.join(format!(".{}.lock", unit::UNIT_NAME))
    }

    pub fn drop_in_dir(&self) -> PathBuf {
        self.unit_dir.join(format!("{}.d", unit::UNIT_NAME))
    }

    fn current() -> Result<Self> {
        let uid = rustix::process::geteuid().as_raw();
        if uid == 0 {
            bail!(
                "`wssp host service` manages a user service: run it as the user that runs the \
                 daemon, not as root"
            );
        }
        let name = account_name(uid);
        let unit_dir = dirs::config_dir()
            .context("could not determine the user config directory")?
            .join("systemd/user");
        Ok(Self {
            uid,
            name,
            home: account_home(uid),
            unit_dir,
        })
    }
}

/// This uid's user name: the NSS name (`getpwuid`), else `$USER`/`$LOGNAME`
/// (which can be stale: `su`, service and remote-exec environments), else
/// the uid. A name counts only when it resolves back to this uid
/// (`getpwnam`), so a local/directory name clash cannot lend another
/// account's name to the private-group proof.
fn account_name(uid: u32) -> String {
    account_name_with(
        uid,
        &|uid| {
            nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                .ok()
                .flatten()
                .map(|user| user.name)
        },
        &|name| sandbox_runtime::guard::lookup_user_uid(name).ok().flatten(),
        &|key| std::env::var(key).ok(),
    )
}

fn account_name_with(
    uid: u32,
    by_uid: &dyn Fn(u32) -> Option<String>,
    by_name: &dyn Fn(&str) -> Option<u32>,
    env: &dyn Fn(&str) -> Option<String>,
) -> String {
    by_uid(uid)
        .into_iter()
        .chain(["USER", "LOGNAME"].iter().filter_map(|key| env(key)))
        .find(|name| by_name(name) == Some(uid))
        .unwrap_or_else(|| uid.to_string())
}

/// This uid's home: the NSS one under the same round trip as
/// [`account_name`], else `$HOME`.
fn account_home(uid: u32) -> Option<PathBuf> {
    account_home_with(
        uid,
        &|uid| {
            nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
                .ok()
                .flatten()
                .map(|user| (user.name, user.dir))
        },
        &|name| sandbox_runtime::guard::lookup_user_uid(name).ok().flatten(),
        std::env::var_os("HOME").map(PathBuf::from),
    )
}

fn account_home_with(
    uid: u32,
    by_uid: &dyn Fn(u32) -> Option<(String, PathBuf)>,
    by_name: &dyn Fn(&str) -> Option<u32>,
    env_home: Option<PathBuf>,
) -> Option<PathBuf> {
    by_uid(uid)
        .filter(|(name, _)| by_name(name) == Some(uid))
        .map(|(_, home)| home)
        .into_iter()
        .chain(env_home)
        .find(|home| home.is_absolute())
}

/// The running binary, resolved and checked for use as `ExecStart`.
pub fn resolve_binary(
    path: &Path,
    uid: u32,
    private_gid: Option<u32>,
) -> Result<(PathBuf, String)> {
    let resolved = path
        .canonicalize()
        .with_context(|| format!("cannot resolve the running binary `{}`", path.display()))?;
    let text = unit::check_unit_path(&resolved)?;
    ops::check_executable(&resolved)?;
    ops::check_not_replaceable(&resolved, uid, private_gid)?;
    Ok((resolved, text))
}

/// This user's primary group when it is the user-private group: gid equal
/// to the uid, named after the user, with no other listed member (the
/// convention `useradd` follows). Another account deliberately given the
/// same primary gid is not detectable through NSS and is not covered.
fn private_group(account: &Account) -> Option<u32> {
    let gid = rustix::process::getegid().as_raw();
    if gid != account.uid {
        return None;
    }
    let group = nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid))
        .ok()
        .flatten()?;
    (group.name == account.name && group.mem.iter().all(|member| *member == account.name))
        .then_some(gid)
}

/// The graceful reload's wait for the old daemon: `quiesce_max` from the
/// config file (default 10 minutes) plus a minute for the server's answer
/// and the shutdown. Read directly, without the credential store.
fn drain_budget() -> Duration {
    let quiesce = crate::paths::config_file()
        .ok()
        .and_then(|file| crate::config::Config::read(&file).ok())
        .unwrap_or_default()
        .quiesce_max();
    quiesce + Duration::from_secs(60)
}

/// `WSSP_CONFIG_DIR`/`WSSP_DATA_DIR` set for this install, kept in the unit.
fn directory_env() -> Result<Vec<(&'static str, String)>> {
    let mut env = Vec::new();
    for key in [crate::paths::CONFIG_DIR_ENV, crate::paths::DATA_DIR_ENV] {
        if let Some(value) = std::env::var_os(key) {
            let value = unit::plain_path(Path::new(&value))
                .with_context(|| format!("`{key}` cannot go into the unit"))?;
            env.push((key, value));
        }
    }
    Ok(env)
}

/// One changing `wssp host service` command at a time per unit: an
/// exclusive lock next to the unit it manages (independent of the wssp
/// config and credential store), held until the process exits.
fn lock(account: &Account) -> Result<std::fs::File> {
    let dir = &account.unit_dir;
    std::fs::create_dir_all(dir).with_context(|| format!("creating `{}`", dir.display()))?;
    let path = account.lock_path();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(|| format!("opening `{}`", path.display()))?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(rustix::io::Errno::WOULDBLOCK) => {
            bail!("another `wssp host service` command is running; wait for it and re-run")
        }
        Err(err) => Err(err).with_context(|| format!("locking `{}`", path.display())),
    }
}

pub fn run(args: &Args) -> Result<()> {
    let account = Account::current()?;
    let mut machine = Machine {
        uid: account.uid,
        origin: std::time::Instant::now(),
    };
    match &args.command {
        ServiceCommand::Install(args) => {
            let exe = std::env::current_exe().context("cannot locate the running binary")?;
            let (binary, _) = resolve_binary(&exe, account.uid, private_group(&account))?;
            let env = directory_env()?;
            let _lock = lock(&account)?;
            if !crate::host_role::HostRole::detect().is_enrolled() {
                crate::output::warning(
                    "this machine is not an enrolled host yet: the service will retry every 2 s \
                     until you run `wssp host enroll`",
                )?;
            }
            ops::run_install(
                &mut machine,
                &account,
                &binary,
                &env,
                args.restart,
                drain_budget(),
            )
        }
        ServiceCommand::Status(args) => {
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.canonicalize().ok());
            ops::run_status(&mut machine, &account, exe.as_deref(), args.json)
        }
        ServiceCommand::Uninstall(args) => {
            let lock = account
                .unit_dir
                .is_dir()
                .then(|| lock(&account))
                .transpose()?;
            ops::run_uninstall(&mut machine, &account, args.force)?;
            // Nothing of the installer stays behind.
            if lock.is_some() && !account.unit_path().exists() {
                let _ = std::fs::remove_file(account.lock_path());
            }
            Ok(())
        }
    }
}
