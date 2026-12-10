//! Binary entry point.
//!
//! Responsibilities, in order:
//!   1. Dispatch the internal entries (`__wssp-host-child`, `__wssp-tunnel-client`,
//!      `__wssp-guard`).
//!   2. Parse arguments (clap), shaping `wssp host` help by the local host role.
//!   3. Initialize logging.
//!   4. Dispatch to the chosen subcommand.
//!   5. Map any error to a process exit code and a clean stderr message.
//!
//! Keep this file small. Real work belongs in `src/commands/`.

// Everything printed goes through `wssp::output` (terminal-safe text).
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

#[cfg(target_os = "linux")]
use anyhow::Context;
use clap::{CommandFactory, FromArgMatches};

use wssp::cli::{Cli, Command};
#[cfg(target_os = "linux")]
use wssp::commands::host::NOT_ENROLLED_HOST_MESSAGE;
use wssp::commands::host::{ABOUT_NOT_ENROLLED, NOT_ENROLLED_AFTER_HELP};
#[cfg(target_os = "linux")]
use wssp::exit::CodedError;
use wssp::exit::ExitCode;
use wssp::host_role::HostRole;
#[cfg(target_os = "linux")]
use wssp::logging::LogFormat;
use wssp::{commands, exit, logging, output};

fn main() {
    output::install_panic_hook();
    #[cfg(target_os = "linux")]
    {
        let entry = std::env::args_os().nth(1);
        if entry.as_deref() == Some(std::ffi::OsStr::new(wssp::host_process::ENTRY)) {
            std::process::exit(wssp::host_process::run());
        }
        // A preview-tunnel client tied to the daemon: no clap, no logging.
        if entry.as_deref() == Some(std::ffi::OsStr::new(wssp::tunnel_client_exec::ENTRY)) {
            std::process::exit(wssp::tunnel_client_exec::run(std::env::args_os().skip(2)));
        }
        // The root guard service: no clap, no host role, no auth store.
        if entry.as_deref() == Some(std::ffi::OsStr::new(commands::guard::ENTRY)) {
            logging::init(LogFormat::Text, 0, false);
            finish(commands::guard::run_service());
        }
    }
    let raw_args: Vec<_> = std::env::args_os().skip(1).collect();
    let role = if remote_host_in(&raw_args) {
        HostRole::NotEnrolled
    } else {
        HostRole::detect()
    };
    let cli = match parse(role, std::env::args_os()) {
        Ok(cli) => cli,
        Err(error) => {
            let code = error.exit_code();
            let args: Vec<_> = std::env::args_os().skip(1).collect();
            if error.use_stderr() && user_json_in(&args) {
                // A user command asked for JSON: one JSON error line only.
                // Raw data: the JSON encoder escapes what a terminal must not see.
                let message = json_usage_message(&error);
                let _ = output::json_error(ExitCode::Usage.name(), None, &message, None);
            } else if error.use_stderr() {
                // clap lays out its own multi-line error (usage, tips).
                let _ = output::document_err(format_args!("{}\n", human_usage_error(&error)));
            } else {
                // Help and version: the program's own text.
                let _ = output::text(error);
            }
            std::process::exit(code);
        }
    };
    // User commands (login, sandbox, …) talk to agents and scripts: their
    // stderr carries only errors (one JSON line with `--json`) unless `-v`
    // asks for logs. Host commands keep their info-level operator logs.
    let user_command = match &cli.command {
        Command::Host(args) => args.is_user_command(),
        Command::Completions(_) => false,
        _ => true,
    };
    logging::init(
        cli.log_format,
        cli.verbose,
        cli.quiet || (user_command && cli.verbose == 0),
    );
    finish(wssp::tls::install_crypto_provider().and_then(|()| run(&cli, role)));
}

fn finish(result: anyhow::Result<()>) -> ! {
    if let Err(err) = &result
        && let Some(status) = exit::process_exit_of(err)
    {
        let _ = output::flush_stdout();
        std::process::exit(status);
    }
    let code = match result {
        Ok(()) => ExitCode::Success,
        Err(err) if exit::is_quiet_success(&err) => ExitCode::Success,
        Err(err) => commands::report_failure(&err),
    };

    let _ = output::flush_stdout();
    std::process::exit(code as i32);
}

/// A clap usage error as clap lays it out, for the stderr document writer,
/// rebuilt from its typed context with every value that came from argv (a
/// refused value, an unknown argument, a tip that quotes one, a validator's
/// reason) escaped as one field before clap places it: only clap's own
/// separators start lines. The usage line is the program's own text (its
/// program name is pinned in [`parse`], never argv's).
fn human_usage_error(error: &clap::Error) -> String {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    // Help shown for a missing subcommand (and help or version) is clap's
    // document of the program's own command tree, with the program name
    // pinned in `parse`: it holds no argv value, and its text is not in the
    // context a rebuild copies.
    if matches!(
        error.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            | ErrorKind::DisplayVersion
    ) {
        return error.render().to_string();
    }
    let field = |text: &str| output::terminal_safe(text, output::Keep::Nothing);
    let mut rebuilt = clap::Error::new(error.kind()).with_cmd(&wssp::cli::Cli::command());
    for (kind, value) in error.context() {
        let value = match value {
            ContextValue::String(text) => ContextValue::String(field(text)),
            ContextValue::Strings(texts) => {
                ContextValue::Strings(texts.iter().map(|text| field(text)).collect())
            }
            ContextValue::StyledStr(text) if kind != ContextKind::Usage => {
                ContextValue::StyledStr(field(&text.to_string()).into())
            }
            ContextValue::StyledStrs(texts) => ContextValue::StyledStrs(
                texts
                    .iter()
                    .map(|text| field(&text.to_string()).into())
                    .collect(),
            ),
            other => other.clone(),
        };
        rebuilt.insert(kind, value);
    }
    let mut rendered = rebuilt.render().to_string();
    // A validator's reason is the error's source, which a rebuilt error has
    // not: it follows the first line, as clap shows it.
    if error.kind() == ErrorKind::ValueValidation
        && let Some(reason) = std::error::Error::source(error)
    {
        let end = rendered.find('\n').unwrap_or(rendered.len());
        rendered.insert_str(end, &format!(": {}", field(&reason.to_string())));
    }
    rendered
}

/// The one-line message of a usage error for `--json`, always from the
/// original error: clap echoes argv tokens (a refused value, an unknown
/// argument, a subcommand) inside its message, and none may crowd out the
/// argument, the reason, the valid values, a tip or the usage.
/// - A value a validator refused: clap's argument, the escaped and cut value
///   ([`output::bounded_token`]) and the validator's own reason.
/// - Anything else: the same error rebuilt from its own typed context with
///   every echoed string bounded the same way, then flattened to one line.
fn json_usage_message(error: &clap::Error) -> String {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if error.kind() == ErrorKind::ValueValidation
        && let (Some(ContextValue::String(arg)), Some(ContextValue::String(value))) = (
            error.get(ContextKind::InvalidArg),
            error.get(ContextKind::InvalidValue),
        )
    {
        let mut message = format!(
            "invalid value '{}' for '{}'",
            output::bounded_token(value),
            output::bounded_token(arg)
        );
        if let Some(reason) = std::error::Error::source(error) {
            message.push_str(": ");
            message.push_str(&output::bounded_token_line(&reason.to_string()));
        }
        return message;
    }
    let mut bounded = clap::Error::new(error.kind());
    for (kind, value) in error.context() {
        let value = match value {
            ContextValue::String(text) => ContextValue::String(output::bounded_token(text)),
            ContextValue::Strings(texts) => ContextValue::Strings(
                texts
                    .iter()
                    .map(|text| output::bounded_token(text))
                    .collect(),
            ),
            other => other.clone(),
        };
        bounded.insert(kind, value);
    }
    output::usage_error_message(&bounded.render().to_string())
}

/// Parse argv. On a Linux machine that is not an enrolled host, `wssp host` help
/// lists remote reads and `enroll` unless `--all` accompanies `--help`/`-h`. Completions
/// and the generated reference use the unmodified `Cli::command()`.
fn parse<I, T>(role: HostRole, argv: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    // The program name in usage and help is the product's, never argv[0]'s
    // (a file name a terminal would show as it is).
    let mut command = Cli::command().bin_name("wssp");
    // Only Linux has local host subcommands to hide.
    if cfg!(target_os = "linux") && !role.is_enrolled() && !help_all_requested() {
        command = command.mut_subcommand("host", |host| {
            let names: Vec<String> = host
                .get_subcommands()
                .map(|sub| sub.get_name().to_owned())
                .filter(|name| !["enroll", "list", "get"].contains(&name.as_str()))
                .collect();
            let mut host = host
                .about(ABOUT_NOT_ENROLLED)
                .after_help(NOT_ENROLLED_AFTER_HELP);
            for name in names {
                host = host.mut_subcommand(name, |sub| sub.hide(true));
            }
            host
        });
    }
    let matches = command.try_get_matches_from(argv)?;
    Cli::from_arg_matches(&matches)
}

fn help_all_requested() -> bool {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    help_all_in(&args)
}

/// `--all` counts only as the `host` command's own flag: after `host` and
/// before any host subcommand, so `wssp host images … --all --help` cannot
/// un-hide the host command list.
fn help_all_in(args: &[std::ffi::OsString]) -> bool {
    let Some(host) = args.iter().position(|arg| arg == "host") else {
        return false;
    };
    let mut all = false;
    let mut help = false;
    let mut rest = args[host + 1..].iter();
    while let Some(arg) = rest.next() {
        if arg == "--" || !arg.to_string_lossy().starts_with('-') {
            break;
        }
        // The only value-taking global flag: skip its separate value.
        if arg == "--log-format" {
            rest.next();
        }
        all |= arg == "--all";
        help |= arg == "--help" || arg == "-h";
    }
    all && (help || args.iter().any(|arg| arg == "--help" || arg == "-h"))
}

/// Identify remote host reads before role detection, skipping global flags.
fn remote_host_in(args: &[std::ffi::OsString]) -> bool {
    let mut rest = args.iter();
    let mut host = false;
    while let Some(arg) = rest.next() {
        if arg == "--log-format" {
            rest.next();
            continue;
        }
        if arg == "--" {
            return false;
        }
        if arg.to_string_lossy().starts_with('-') {
            continue;
        }
        if !host {
            if arg != "host" {
                return false;
            }
            host = true;
        } else {
            return arg == "list" || arg == "get";
        }
    }
    false
}

/// Whether argv names a user command (`login`, `logout`, `whoami`,
/// `sandbox`, `template`, `pool`, `host list/get`, `ssh-config`) as its subcommand and carries `--json` before any
/// `--` (after it the words are the guest argv of `sandbox exec`).
fn user_json_in(args: &[std::ffi::OsString]) -> bool {
    let mut rest = args.iter();
    let command = loop {
        match rest.next() {
            None => return false,
            Some(arg) if arg == "--" => return false,
            // The only value-taking global flag: skip its separate value.
            Some(arg) if arg == "--log-format" => {
                rest.next();
            }
            Some(arg) if arg.to_string_lossy().starts_with('-') => {}
            Some(arg) => break arg,
        }
    };
    if ![
        "login",
        "logout",
        "whoami",
        "sandbox",
        "template",
        "pool",
        "credentials",
        "credential",
        "ssh-config",
    ]
    .iter()
    .any(|name| command == name)
        && !remote_host_in(args)
    {
        return false;
    }
    args.iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json")
}

/// Dispatch to the selected subcommand. Returning `Result` here keeps `main`
/// free of branching and lets every command use `?`.
fn run(cli: &Cli, role: HostRole) -> anyhow::Result<()> {
    match &cli.command {
        // User commands: the user login only, never `config.toml` or the host
        // auth store.
        Command::Login(args) => commands::login::run(args, role),
        Command::Logout(args) => commands::user_logout::run(args),
        Command::Whoami(args) => commands::whoami::run(args),
        Command::Sandbox(args) => commands::sandbox::run(args, cli.quiet),
        Command::Template(args) => commands::template::run(args),
        Command::Pool(args) => commands::pool::run(args),
        Command::Credentials(args) => commands::credentials::run(args),
        #[cfg(feature = "ssh")]
        Command::Ssh(args) => commands::sandbox::ssh::ssh(args),
        #[cfg(feature = "ssh")]
        Command::SshConfig(args) => commands::sandbox::ssh::ssh_config(args),
        Command::Completions(args) => commands::completions::run(args, Cli::command()),
        Command::Host(args) => run_host(args, role),
    }
}

#[cfg(target_os = "linux")]
fn run_host(args: &commands::host::Args, role: HostRole) -> anyhow::Result<()> {
    if args.is_user_command() {
        return commands::host::run(args);
    }
    // Fail fast, before any network call or auth store.
    if !role.is_enrolled() && !args.command.allowed_without_enrollment() {
        return Err(anyhow::Error::msg(NOT_ENROLLED_HOST_MESSAGE))
            .context(CodedError::new(ExitCode::NotEnrolledHost));
    }
    if args.command.uses_auth_store() {
        drop(wssp::state::AuthStore::open(None)?);
    }
    commands::host::run(args)
}

/// Remote reads work everywhere; other host commands refuse outside Linux.
#[cfg(not(target_os = "linux"))]
fn run_host(args: &commands::host::Args, _role: HostRole) -> anyhow::Result<()> {
    commands::host::run(args)
}

#[cfg(test)]
mod tests {
    use super::{help_all_in, user_json_in};
    use clap::CommandFactory;

    /// Every command path (`["sandbox", "create"]`, …), leaves and groups.
    fn command_paths(command: &clap::Command, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        for sub in command.get_subcommands() {
            if sub.get_name() == "help" {
                continue;
            }
            path.push(sub.get_name().to_owned());
            out.push(path.clone());
            command_paths(sub, path, out);
            path.pop();
        }
    }

    /// Run with none of its arguments, every command that requires one
    /// (an argument, a required group, `required_unless_present`) names
    /// each missing argument and its usage in the one-line JSON message.
    #[test]
    fn every_missing_argument_error_lists_what_is_missing() {
        let mut paths = Vec::new();
        command_paths(&wssp::cli::Cli::command(), &mut Vec::new(), &mut paths);
        let mut checked = Vec::new();
        for path in paths {
            let argv = std::iter::once("wssp".to_owned()).chain(path.iter().cloned());
            let Err(error) = wssp::cli::Cli::command().try_get_matches_from(argv) else {
                continue;
            };
            if error.kind() != clap::error::ErrorKind::MissingRequiredArgument {
                continue;
            }
            checked.push(path.join(" "));
            let message = wssp::output::usage_error_message(&error.render().to_string());
            let (head, rest) = message
                .split_once("not provided:")
                .unwrap_or_else(|| panic!("{path:?}: {message}"));
            assert_eq!(head, "the following required arguments were ", "{path:?}");
            let (missing, usage) = rest
                .split_once("; usage: wssp ")
                .unwrap_or_else(|| panic!("{path:?} lacks its usage: {message}"));
            let missing = missing.trim();
            assert!(
                !missing.is_empty()
                    && missing
                        .split(", ")
                        .all(|arg| arg.contains('<') || arg.starts_with("--")),
                "{path:?} lists no missing argument: {message}"
            );
            assert!(usage.starts_with(&path.join(" ")), "{path:?}: {message}");
        }
        for required in ["sandbox create", "sandbox capture", "sandbox ports set"] {
            assert!(
                checked.iter().any(|path| path == required),
                "{required}: {checked:?}"
            );
        }
    }

    /// A typed token never crowds out the argument, the reason or the usage,
    /// whatever its length, quotes or lines, in every error kind that echoes
    /// one (validators, possible values, unknown arguments).
    #[test]
    fn an_echoed_token_never_crowds_out_the_explanation() {
        let long = "9".repeat(3000);
        let cut = format!("{}…", "9".repeat(64));
        let quoted = format!("x'{long}");
        // `x`, the escaped quote (two characters) and 61 digits.
        let quoted_cut = format!("x\\'{}…", "9".repeat(61));
        let message = |argv: &[&str]| {
            let args: Vec<std::ffi::OsString> = argv.iter().map(Into::into).collect();
            let error = super::parse(
                wssp::host_role::HostRole::NotEnrolled,
                std::iter::once(std::ffi::OsString::from("wssp")).chain(args.iter().cloned()),
            )
            .unwrap_err();
            super::json_usage_message(&error)
        };
        fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
            let mut argv = vec!["sandbox", "create", "--template", "t", "--pool", "p"];
            argv.extend_from_slice(extra);
            argv
        }
        assert_eq!(
            message(&with(&["--timeout", &long])),
            format!("invalid value '{cut}' for '--timeout <DUR>': needs a unit: ms, s, m, h or d")
        );
        assert_eq!(
            message(&with(&["--timeout", "1\n2'x"])),
            "invalid value '1\\n2\\'x' for '--timeout <DUR>': needs a unit: ms, s, m, h or d"
        );
        assert_eq!(
            message(&with(&["--metadata", &long])),
            format!("invalid value '{cut}' for '--metadata <K=V>': expected `KEY=VALUE`")
        );
        assert_eq!(
            message(&["sandbox", "forward", "s", &long]),
            format!(
                "invalid value '{cut}' for '<PORTS>...': the guest port must be a number from 1 to 65535"
            )
        );
        let size = format!("1{}", "x".repeat(3000));
        assert_eq!(
            message(&["sandbox", "push", "s", "--max-size", &size]),
            format!(
                "invalid value '1{}…' for '--max-size <SIZE>': unsupported unit (use B, K/KiB, M/MiB, or G/GiB)",
                "x".repeat(63)
            )
        );
        let access = message(&["login", "--json", "--access", &quoted]);
        assert!(
            access.starts_with(&format!(
                "invalid value '{quoted_cut}' for '--access <ACCESS>'"
            )),
            "{access}"
        );
        assert!(
            access.contains("[possible values: read, write]"),
            "{access}"
        );
        let unknown = message(&with(&[&format!("--{long}")]));
        assert!(
            unknown.starts_with(&format!(
                "unexpected argument '--{}…' found",
                "9".repeat(62)
            )),
            "{unknown}"
        );
        assert!(unknown.contains("usage: wssp sandbox create"), "{unknown}");
        // A long valid value before the failing one changes nothing: the
        // message is always about the argument that failed.
        let pools = "p".repeat(65);
        assert_eq!(
            message(&["login", "--json", "--pools", &pools, "--expires", "2"]),
            "invalid value '2' for '--expires <DAYS>': expiry must be 1, 7, 30, or 90 days"
        );
        let late = message(&["login", "--json", "--pools", &pools, "--access", &quoted]);
        assert!(
            late.starts_with(&format!(
                "invalid value '{quoted_cut}' for '--access <ACCESS>'"
            )),
            "{late}"
        );
        for line in [&access, &unknown, &late] {
            assert!(line.len() < 1024 && !line.contains('\n'), "{line}");
        }
    }

    #[test]
    fn a_create_without_a_placement_names_both_choices() {
        let error = wssp::cli::Cli::command()
            .try_get_matches_from(["wssp", "sandbox", "create", "--template", "tpl", "--json"])
            .unwrap_err();
        let message = wssp::output::usage_error_message(&error.render().to_string());
        assert!(message.contains("not provided: --pool <ID>"), "{message}");
        assert!(message.contains("usage: wssp sandbox create"), "{message}");
    }

    #[test]
    fn json_usage_errors_only_for_user_commands_with_json() {
        let json = |args: &[&str]| {
            let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
            user_json_in(&args)
        };
        assert!(json(&["sandbox", "list", "--json", "--limit", "0"]));
        assert!(json(&["-v", "--log-format", "json", "whoami", "--json"]));
        assert!(json(&["login", "--json", "--bogus"]));
        assert!(!json(&["sandbox", "list", "--limit", "0"]));
        assert!(!json(&["host", "images", "--json"]));
        assert!(json(&["host", "list", "--json", "--limit", "0"]));
        assert!(json(&[
            "host",
            "--log-format",
            "json",
            "get",
            "h",
            "--json"
        ]));
        assert!(json(&["pool", "get", "p", "--json"]));
        assert!(!json(&["--json", "help", "sandbox"]));
        assert!(!json(&["sandbox", "exec", "s", "--", "echo", "--json"]));
        assert!(!json(&["--log-format", "sandbox", "host", "--json"]));
    }

    #[test]
    fn remote_host_reads_skip_role_detection_only_for_their_own_commands() {
        let remote = |args: &[&str]| {
            let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
            super::remote_host_in(&args)
        };
        assert!(remote(&["host", "list"]));
        assert!(remote(&["-v", "host", "--log-format", "json", "get", "h"]));
        assert!(!remote(&["host", "run", "list"]));
        assert!(!remote(&["sandbox", "exec", "s", "--", "host", "list"]));
        assert!(!remote(&["host", "--", "get"]));
        assert!(!remote(&["--log-format", "host", "list"]));
    }

    fn requested(args: &[&str]) -> bool {
        let args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        help_all_in(&args)
    }

    #[test]
    fn all_counts_only_as_the_host_flag() {
        assert!(requested(&["host", "--help", "--all"]));
        assert!(requested(&["host", "--all", "--help"]));
        assert!(requested(&["-v", "host", "--all", "-h"]));
        assert!(!requested(&["host", "--help"]));
        assert!(!requested(&["host", "images", "prune", "--all", "--help"]));
        assert!(!requested(&["host", "images", "--all", "--help"]));
        assert!(!requested(&["--all", "--help"]));
        assert!(requested(&[
            "host",
            "--log-format",
            "json",
            "--help",
            "--all"
        ]));
        assert!(requested(&["host", "--log-format=json", "--all", "--help"]));
        assert!(!requested(&[
            "host",
            "--log-format",
            "json",
            "run",
            "--all",
            "--help"
        ]));
    }
}
