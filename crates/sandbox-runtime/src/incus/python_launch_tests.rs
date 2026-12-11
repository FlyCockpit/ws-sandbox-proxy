use super::*;
use std::process::Command;

const NONCE: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn missing_python3_is_nonce_bound_and_never_runs_the_helper() {
    for record in [Record::Line, Record::Channel] {
        let channel = matches!(record, Record::Channel);
        let argv = wrap_python3_launch(
            NONCE,
            record,
            ["-c".into(), "raise Exception('must not run')".into()],
        )
        .unwrap();
        let out = Command::new(&argv[0])
            .args(&argv[1..])
            .env("PATH", "/no-python-here")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(127));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            if channel {
                format!("\x1eWSSP_CHAN {NONCE} REFUSED python3\x1f").into_bytes()
            } else {
                format!("WSSP_PYTHON3_MISSING {NONCE}\n").into_bytes()
            }
        );
        if channel {
            let mut filter = crate::channel::FrameFilter::new(NONCE, "secret");
            let (data, frames) = filter.feed(&out.stderr);
            assert!(data.is_empty());
            assert_eq!(
                frames,
                vec![crate::channel::GuestFrame::Refused(
                    crate::channel::ChannelRefusal::Python3
                )]
            );
        } else {
            let proof = PythonLaunchRefused::parse(NONCE, &out.stdout, &out.stderr, 127).unwrap();
            let error =
                crate::EffectError::from(crate::effect::PostIssueError::PythonLaunchRefused(proof));
            assert!(matches!(error, crate::EffectError::NotIssued(_)));
            assert_eq!(
                error.failure().unwrap().effect,
                sandbox_protocol::results::FailureEffect::None
            );
            assert_eq!(
                error.readiness_check(),
                Some(sandbox_protocol::ReadinessCheck::Python3Missing)
            );
            assert!(error.message.starts_with("guest_python3_missing:"));
        }
    }
}

#[test]
fn missing_python3_proof_rejects_output_wrong_nonce_extra_records_and_status() {
    let record = format!("WSSP_PYTHON3_MISSING {NONCE}\n");
    for (stdout, stderr, status) in [
        (b"effect".as_slice(), record.clone(), 127),
        (b"".as_slice(), format!("{record}extra\n"), 127),
        (
            b"".as_slice(),
            format!("WSSP_PID {NONCE} 42\n{record}"),
            127,
        ),
        (
            b"".as_slice(),
            "WSSP_PYTHON3_MISSING wrong\n".to_string(),
            127,
        ),
        (b"".as_slice(), record.clone(), 0),
        (b"".as_slice(), record, -1),
    ] {
        assert!(PythonLaunchRefused::parse(NONCE, stdout, stderr.as_bytes(), status).is_none());
    }
    for nonce in ["short", "0123456789abcde;", "0123456789abcde\n"] {
        assert!(wrap_python3_launch(nonce, Record::Line, []).is_err());
    }
}

#[test]
fn available_python3_preserves_argv_and_exit_status() {
    let dir = std::env::temp_dir().join(format!(
        "wssp-python-launch-{}",
        super::super::client::random_nonce().unwrap()
    ));
    std::fs::create_dir(&dir).unwrap();
    let python = dir.join("python3");
    // Installed by `cp` (no in-process write descriptor: ETXTBSY).
    crate::incus::shim_tests::install_executable(
        &python,
        "#!/bin/sh\nprintf '%s\\n' \"$@\"; exit 23\n",
        0o700,
    );
    let argv = wrap_python3_launch(
        NONCE,
        Record::Line,
        ["-I".into(), "two words".into(), "$(false)".into()],
    )
    .unwrap();
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .env("PATH", &dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(23));
    assert_eq!(out.stdout, b"-I\ntwo words\n$(false)\n");
    assert!(out.stderr.is_empty());
    std::fs::remove_file(python).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn channel_interpreter_reuse_checks_guest_access_and_keeps_guarded_fallback() {
    let script = r#"
import os, sys
namespace = {}
exec(sys.argv[1].rsplit('\nmain()', 1)[0], namespace)
select = namespace['wrapper_interpreter']
tail = ['/bin/sh', '-c', 'guarded-launcher', 'wssp-python3', 'nonce', '-I', '-S', '-c', 'helper', 'wrap']
sys.executable = '/root/private-python3'
os.access = lambda path, mode: False
assert select(tail) == tail
os.access = lambda path, mode: path == sys.executable and mode == os.R_OK | os.X_OK
assert select(tail) == [sys.executable, *tail[5:]]
assert tail[0] == '/bin/sh'
"#;
    let output = Command::new("python3")
        .args(["-I", "-S", "-c", script, include_str!("channel-helper.py")])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn channel_inner_sets_the_guest_environment_before_execing_the_wrapper() {
    let script = r#"
import io, os, pwd, sys, types
namespace = {}
exec(sys.argv[1].rsplit('\nmain()', 1)[0], namespace)
scope = 'wssp-chan-conn.channel.scope'
namespace['open'] = lambda path, mode: io.BytesIO(b'0::/wssp.slice/' + scope.encode() + b'\n')
os.lstat = lambda path: (_ for _ in ()).throw(FileNotFoundError())
os.isatty = lambda fd: False
pwd.getpwuid = lambda uid: types.SimpleNamespace(
    pw_name='guest', pw_gid=2345, pw_dir='/srv/guest', pw_shell='/bin/bash')
uid = 0
def setuid(value):
    global uid
    uid = value
os.initgroups = lambda name, gid: None
os.setgid = lambda gid: None
os.setuid = setuid
os.getuid = os.geteuid = lambda: uid
def isdir(path):
    assert uid == 1234 and path == '/run/user/1234'
    return True
os.path.isdir = isdir
def execute(program, argv):
    assert program == '/bin/true' and argv == ['/bin/true']
    assert [os.environ[key] for key in ('USER', 'LOGNAME', 'HOME', 'SHELL', 'XDG_RUNTIME_DIR')] == [
        'guest', 'guest', '/srv/guest', '/bin/bash', '/run/user/1234']
    sys.exit(0)
os.execv = execute
namespace['inner']([scope, sys.argv[2], '1234', '2345', '--', '/bin/true'])
"#;
    let output = Command::new("python3")
        .args([
            "-I",
            "-S",
            "-c",
            script,
            super::super::channel::CHANNEL_HELPER,
            NONCE,
        ])
        .envs([
            ("USER", "root"),
            ("LOGNAME", "root"),
            ("HOME", "/root"),
            ("SHELL", "/bin/sh"),
            ("XDG_RUNTIME_DIR", "/run/user/0"),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn channel_uses_sh_when_the_passwd_shell_is_empty() {
    let script = r#"
import sys
namespace = {}
exec(sys.argv[1].rsplit('\nmain()', 1)[0], namespace)
namespace['wrap_exec'](sys.argv[2], False, [])
"#;
    let output = Command::new("python3")
        .args([
            "-I",
            "-S",
            "-c",
            script,
            super::super::channel::CHANNEL_HELPER,
            NONCE,
        ])
        .env("SHELL", "")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.ends_with(b" EXIT code 0\x1f"), "{output:?}");
}

#[test]
fn all_incus_python_argv_sites_have_an_explicit_evidence_contract() {
    // Exact counts prevent another argv literal from inheriting a file-wide
    // exception. Tests run local interpreters and are outside the guest surface.
    let exceptions: [(&str, usize, &str); 10] = [
        (
            "command_scope.rs",
            1,
            "retire/kill requires host proof; missing helper stays unproven",
        ),
        (
            "channel.rs",
            1,
            "kill_scopes requires host proof, never a launch refusal",
        ),
        (
            "files.rs",
            1,
            "recover_put cannot prove the earlier write did not happen",
        ),
        (
            "credentials.rs",
            1,
            "credential install has its own 126/127 handling",
        ),
        (
            "guest_sudo.rs",
            1,
            "root readiness helper follows the tooling readiness probe",
        ),
        (
            "root_grow.rs",
            1,
            "root readiness helper follows the tooling readiness probe",
        ),
        (
            "ssh_ready.rs",
            1,
            "root readiness helper follows the tooling readiness probe",
        ),
        (
            "client/virtualization.rs",
            1,
            "nested-virt readiness helper",
        ),
        (
            "client/images.rs",
            2,
            "capture freeze and image scrub helpers",
        ),
        (
            "client/capture_shrink.rs",
            1,
            "host-side capture tool, never guest PATH",
        ),
    ];
    // Local interpreter invocations inside inline cfg(test) modules. Count
    // the complete source, including code after test modules, so a suffix
    // cannot silently hide a new production invocation.
    let inline_tests = [
        ("exec.rs", 4),
        ("files.rs", 6),
        ("env_frame.rs", 3),
        ("cli_contract.rs", 2),
        ("client/virtualization.rs", 1),
        ("client/capture_shrink.rs", 2),
    ];
    fn sources(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(root, &path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .ends_with("_tests.rs")
            {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((
                    path.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    text,
                ));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/incus");
    let mut files = Vec::new();
    sources(&root, &root, &mut files);
    for (path, source) in &files {
        let count =
            source.matches("\"python3\"").count() + source.matches("\"/usr/bin/python3\"").count();
        let expected = exceptions
            .iter()
            .find(|(name, _, _)| *name == path.as_str())
            .map_or(0, |(_, count, _)| *count)
            + inline_tests
                .iter()
                .find(|(name, _)| *name == path.as_str())
                .map_or(0, |(_, count)| *count);
        assert_eq!(count, expected, "unreviewed Python argv in {path}");
    }
    for (name, _, reason) in exceptions {
        assert!(!reason.is_empty());
        assert!(
            files.iter().any(|(path, _)| path.as_str() == name),
            "stale exception {name}"
        );
    }
    for (name, _) in inline_tests {
        assert!(
            files.iter().any(|(path, _)| path.as_str() == name),
            "stale test exception {name}"
        );
    }
    for source in [
        include_str!("exec.rs"),
        include_str!("files.rs"),
        include_str!("channel.rs"),
    ] {
        assert!(source.contains("super::python_launch::wrap_python3_launch("));
    }
    assert!(
        !include_str!("exec.rs")
            .split("#[cfg(test)]\nmod ")
            .next()
            .unwrap()
            .contains("'python3'")
    );
    assert!(include_str!("channel-helper.py").contains("return [sys.executable, *tail[5:]]"));
}
