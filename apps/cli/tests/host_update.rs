//! Host update integration checks.
#![cfg(target_os = "linux")]
use assert_cmd::Command;
use predicates::prelude::*;
fn cli(dir: &std::path::Path) -> Command {
    let mut c = Command::cargo_bin("wssp").unwrap();
    c.env("WSSP_CONFIG_DIR", dir)
        .env("WSSP_DATA_DIR", dir.join("data"))
        .env("WSSP_INCUS_BINARY", dir.join("absent-incus"))
        .env_remove("WSSP_RUNTIME")
        .env_remove("WSSP_HOST_COMMAND")
        .env_remove("WSSP_HOST_TERMINAL");
    c
}
#[test]
fn update_status_empty_state_is_structured_and_local() {
    let d = tempfile::tempdir().unwrap();
    let out = cli(d.path())
        .args(["host", "update", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(v["active"].is_null());
    assert!(v["pendingAction"].is_null());
    assert_eq!(v["updateOnly"], false);
    assert_eq!(v["nestedVirt"], false);
    assert_eq!(v["nestedVirtForOthers"], false);
    assert_eq!(v["nestedVirtReason"], "node_policy");
    assert_eq!(v["incus"]["version"], serde_json::Value::Null);
    assert_eq!(v["incus"]["tested"], serde_json::Value::Null);
    assert!(v["incus"]["testedSeries"].is_array());
    cli(d.path())
        .args(["host", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("no host update recorded"));
}

#[test]
fn host_status_reports_the_local_incus_version_and_tested_flag() {
    use std::os::unix::fs::PermissionsExt;

    let d = tempfile::tempdir().unwrap();
    let shim = d.path().join("incus");
    let tested = &sandbox_protocol::incus_tested_series()[0];
    for (version, is_tested) in [(tested.as_str(), true), ("999.0", false)] {
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\n[ \"$1\" = query ] && [ \"$3\" = /1.0 ] || exit 1\nprintf '%s\\n' '{{\"type\":\"sync\",\"status_code\":200,\"error_code\":0,\"metadata\":{{\"environment\":{{\"server_version\":\"{version}\"}}}}}}'\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o700)).unwrap();
        let json = cli(d.path())
            .env("WSSP_INCUS_BINARY", &shim)
            .args(["host", "status", "--json"])
            .assert()
            .success();
        let v: serde_json::Value = serde_json::from_slice(&json.get_output().stdout).unwrap();
        assert_eq!(v["incus"]["version"], version);
        assert_eq!(v["incus"]["tested"], is_tested);
        let warning = predicate::str::contains(format!("warning: incus {version}"));
        if is_tested {
            json.stderr(warning.not());
        } else {
            json.stderr(warning);
        }
        cli(d.path())
            .env("WSSP_INCUS_BINARY", &shim)
            .args(["host", "status"])
            .assert()
            .success()
            .stdout(predicate::str::contains(format!(
                "# incus_version = {version}"
            )));
    }
}

#[test]
fn check_incus_requires_explicit_approval_of_an_untested_target() {
    let d = tempfile::tempdir().unwrap();
    let tested = format!("{}.1", sandbox_protocol::incus_tested_series()[0]);
    cli(d.path())
        .args(["host", "update", "check-incus", &tested])
        .assert()
        .success();
    cli(d.path())
        .args(["host", "update", "check-incus", "999.0"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass --allow-untested-incus"));
    cli(d.path())
        .args([
            "host",
            "update",
            "check-incus",
            "999.0",
            "--allow-untested-incus",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("warning: incus 999.0"));
    cli(d.path())
        .args([
            "host",
            "update",
            "check-incus",
            "latest",
            "--allow-untested-incus",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "expected an upstream incus release version",
        ));
}
#[test]
fn remote_off_is_free_but_raising_requires_local_ttys() {
    let d = tempfile::tempdir().unwrap();
    cli(d.path())
        .args(["host", "config", "set-remote-updates", "off", "--json"])
        .assert()
        .success();
    let config = std::fs::read_to_string(d.path().join("config.toml")).unwrap();
    assert!(config.contains("remote_updates = \"off\""));
    cli(d.path())
        .args(["host", "config", "set-remote-updates", "allowed"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("local stdin and stderr TTYs"));
    assert_eq!(
        std::fs::read_to_string(d.path().join("config.toml")).unwrap(),
        config
    );
}
#[test]
fn host_command_and_terminal_cannot_raise_or_change_artifact_trust() {
    let d = tempfile::tempdir().unwrap();
    for marker in ["WSSP_HOST_COMMAND", "WSSP_HOST_TERMINAL"] {
        for args in [
            vec!["host", "config", "set-remote-updates", "allowed"],
            vec![
                "host",
                "config",
                "set-update-release-base",
                "https://example.com/releases",
            ],
            vec!["host", "config", "set-update-release-base", "default"],
        ] {
            cli(d.path()).env(marker, "1").args(args).assert().failure();
        }
        cli(d.path())
            .env(marker, "1")
            .args(["host", "config", "set-remote-updates", "off"])
            .assert()
            .success();
    }
}
#[test]
fn artifact_origin_rejects_insecure_remote_and_noninteractive_trust_changes() {
    let d = tempfile::tempdir().unwrap();
    cli(d.path())
        .args([
            "host",
            "config",
            "set-update-release-base",
            "http://example.com/releases",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("HTTPS"));
    for url in [
        "https://example.com/releases",
        "http://127.0.0.1:1234/releases",
        "default",
    ] {
        cli(d.path())
            .args(["host", "config", "set-update-release-base", url])
            .assert()
            .failure()
            .stderr(predicate::str::contains("TTYs"));
    }
    assert!(!d.path().join("config.toml").exists());
}

#[test]
fn update_status_retains_structured_manual_guard_fallback() {
    let d = tempfile::tempdir().unwrap();
    let store = wssp::sandbox_relay::update::state::Store::new(&d.path().join("data")).unwrap();
    let binary = d.path().join("path with spaces/wssp-2.0.0");
    store
        .change(|state| {
            state.manual_guard_action = Some(sandbox_protocol::PendingAction {
                kind: sandbox_protocol::PendingActionKind::GuardInstall,
                binary: binary.to_str().unwrap().into(),
                daemon_user: "Host.User".into(),
                sha256: "a".repeat(64),
                version: "2.0.0".into(),
            });
            Ok(())
        })
        .unwrap();
    let result = cli(d.path())
        .args(["host", "update", "status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let state: serde_json::Value = serde_json::from_slice(&result).unwrap();
    assert_eq!(
        state["manualGuardAction"]["binary"],
        binary.to_str().unwrap()
    );
    assert_eq!(state["manualGuardAction"]["sha256"], "a".repeat(64));
    assert_eq!(state["manualGuardAction"]["daemonUser"], "Host.User");
    cli(d.path())
        .args(["host", "update", "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains(binary.to_str().unwrap()))
        .stdout(predicate::str::contains("Host.User"))
        .stdout(predicate::str::contains("a".repeat(64)));
}

#[test]
fn nested_virt_raises_need_local_ttys_and_disabling_never_prompts() {
    let d = tempfile::tempdir().unwrap();
    for setting in ["set-allow-nested-virt", "set-allow-nested-virt-for-others"] {
        cli(d.path())
            .args(["host", "config", setting, "on", "--json"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("local stdin and stderr TTYs"));
        for marker in ["WSSP_HOST_COMMAND", "WSSP_HOST_TERMINAL"] {
            cli(d.path())
                .env(marker, "1")
                .args(["host", "config", setting, "on"])
                .assert()
                .failure();
        }
        cli(d.path())
            .args(["host", "config", setting, "off", "--json"])
            .assert()
            .success();
    }
}
