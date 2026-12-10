//! Pre-exec interpreter refusal, never an exit-code-only no-effect claim.
use crate::RuntimeError;
use sandbox_protocol::SandboxErrorCode;

#[derive(Clone, Copy)]
pub(super) enum Record {
    Line,
    Channel,
}

pub(super) fn wrap_python3_launch(
    nonce: &str,
    record: Record,
    args: impl IntoIterator<Item = String>,
) -> Result<Vec<String>, RuntimeError> {
    if !(16..=128).contains(&nonce.len()) || !nonce.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(RuntimeError::new(
            SandboxErrorCode::ProtocolError,
            "invalid helper nonce",
        ));
    }
    let refusal = match record {
        Record::Line => "printf 'WSSP_PYTHON3_MISSING %s\\n' \"$nonce\" >&2",
        // No newline: PTY ONLCR must not alter the channel frame. PTY stderr
        // shares stdout; piped channels parse stderr.
        Record::Channel => "printf '\\036WSSP_CHAN %s REFUSED python3\\037' \"$nonce\" >&2",
    };
    // This is the only user-surface PATH lookup. Workload env arrives later
    // on stdin. The nonce is positional data, never interpolated shell code.
    let script = format!(
        "nonce=$1; shift; command -v python3 >/dev/null 2>&1 || {{ {refusal}; exit 127; }}; exec python3 \"$@\""
    );
    let mut argv = vec![
        "/bin/sh".into(),
        "-c".into(),
        script,
        "wssp-python3".into(),
        nonce.into(),
    ];
    argv.extend(args);
    Ok(argv)
}

pub(super) fn missing(nonce: &str, stdout_empty: bool, stderr: &[u8], exit_code: i32) -> bool {
    exit_code == 127
        && stdout_empty
        && stderr == format!("WSSP_PYTHON3_MISSING {nonce}\n").as_bytes()
}

/// Only this exact pre-exec proof may cross the post-spawn type boundary.
#[derive(Debug)]
pub(crate) struct PythonLaunchRefused(RuntimeError);
impl PythonLaunchRefused {
    pub(super) fn parse(nonce: &str, stdout: &[u8], stderr: &[u8], exit_code: i32) -> Option<Self> {
        missing(nonce, stdout.is_empty(), stderr, exit_code).then(|| {
            Self(
                RuntimeError::guest_python3_missing()
                    .command(sandbox_protocol::results::FailureEffect::None),
            )
        })
    }
    pub(crate) fn into_error(self) -> RuntimeError {
        self.0
    }
}

#[cfg(test)]
#[path = "python_launch_tests.rs"]
mod tests;
