//! Black-box CLI tests that hold on every platform the CLI is released for
//! (Linux, macOS and Windows), plus the `wssp host` refusal where hosts are not
//! supported. The Linux host commands are tested in `cli.rs`.

use assert_cmd::Command;
use predicates::prelude::*;

/// Build a `Command` for the binary with isolated, empty config and data dirs.
fn cli(config_dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("wssp").expect("binary builds");
    cmd.env("WSSP_CONFIG_DIR", config_dir);
    cmd.env("WSSP_DATA_DIR", config_dir.join("data"));
    cmd.env_remove("WSSP_LOG");
    cmd.env_remove("RUST_LOG");
    cmd
}

#[test]
fn completions_generates_shell_script() {
    let tmp = tempfile::tempdir().unwrap();
    cli(tmp.path())
        .args(["completions", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("_wssp"));
}

#[test]
fn completions_for_each_shell_use_product_names() {
    let tmp = tempfile::tempdir().unwrap();
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let stdout = cli(tmp.path())
            .args(["completions", shell])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8(stdout).expect("completions are utf-8");
        assert!(
            text.contains("wssp"),
            "{shell} completions must name the `wssp` binary"
        );
    }
}

#[test]
fn unknown_command_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    // clap exits 2 for usage errors.
    cli(tmp.path())
        .arg("definitely-not-a-command")
        .assert()
        .code(2);
}

#[test]
fn version_prints_package_version() {
    let tmp = tempfile::tempdir().unwrap();
    cli(tmp.path())
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_lists_commands() {
    let tmp = tempfile::tempdir().unwrap();
    cli(tmp.path())
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage: wssp"))
        .stdout(predicate::str::contains("Commands:"))
        .stdout(predicate::str::contains("host"))
        .stdout(predicate::str::contains("completions"));
}

/// Every `wssp host …` command refuses with one message and exit 2 before it
/// touches a file, and `wssp host --help` says hosts are Linux-only.
#[cfg(not(target_os = "linux"))]
#[test]
fn host_refuses_on_this_platform() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["host"][..],
        &["host", "enroll", "--slug", "desk"],
        &["host", "run"],
        &["host", "config", "show"],
        &["-v", "host", "guard", "status", "--json"],
    ] {
        let output = cli(tmp.path())
            .args(args)
            .assert()
            .code(2)
            .get_output()
            .clone();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(
            stderr
                .lines()
                .filter(|line| line.starts_with("error: "))
                .count(),
            1,
            "{args:?}: {stderr}"
        );
        assert!(
            stderr.contains("`wssp host` is Linux-only in this version (Mac nodes are planned)"),
            "{args:?}: {stderr}"
        );
    }
    assert!(
        std::fs::read_dir(tmp.path()).unwrap().next().is_none(),
        "the refusal creates no state"
    );
    cli(tmp.path())
        .args(["host", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Linux only in this version (Mac nodes are planned)",
        ))
        .stdout(predicate::str::contains("Mac nodes are planned"));
    cli(tmp.path())
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Linux only in this version"));
}
