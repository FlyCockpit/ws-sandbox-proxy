//! SSH identity readiness: argv, the strict record, the decision, and the
//! real helper run against a temp `/etc` tree (the real `ssh-keygen` writes
//! and parses keys there; `systemctl` is a fake unit table).
use super::*;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const NONCE: &str = "0123456789abcdef0123456789abcdef";
const KINDS: [&str; 3] = ["rsa", "ecdsa", "ed25519"];

fn out(stderr: &str) -> IncusCommandOutput {
    IncusCommandOutput {
        stdout: String::new(),
        stderr: stderr.into(),
        exit_code: 0,
    }
}

#[test]
fn argv_is_host_derived() {
    let argv = ssh_ready_argv(NONCE, Duration::from_secs(90));
    assert_eq!(argv[..5], ["python3", "-I", "-S", "-B", "-c"]);
    assert_eq!(argv[5], SSH_READY_HELPER);
    // The helper's budget leaves the daemon's wait a margin for the record.
    assert_eq!(argv[6..], ["check", NONCE, "85"]);
    assert_eq!(ssh_ready_argv(NONCE, Duration::from_secs(2))[8], "1");
    assert!(SSH_READY_HELPER.contains("wssp ssh-ready-helper"));
}

#[test]
fn records_are_strict_and_nonce_bound() {
    for (token, state) in [
        ("skip", SshState::Skip),
        ("none", SshState::NoSshd),
        ("ok", SshState::Ok),
        ("keys", SshState::Keys),
        ("sshd", SshState::Sshd),
        ("late", SshState::Late),
        ("error", SshState::Error),
    ] {
        assert_eq!(
            parse_ssh_record(NONCE, &out(&format!("WSSP_SSH {NONCE} {token}\n"))),
            Some(state)
        );
    }
    let other = "fedcba9876543210fedcba9876543210";
    for bad in [
        format!("WSSP_SSH {other} ok\n"),
        format!("WSSP_SSH {NONCE} ok"),
        format!("WSSP_SSH {NONCE} ok\n\n"),
        format!("WSSP_SSH {NONCE} ok\nWSSP_SSH {NONCE} ok\n"),
        format!("WSSP_SSH {NONCE} OK\n"),
        format!("WSSP_SSH {NONCE} ok extra\n"),
        format!("noise\nWSSP_SSH {NONCE} ok\n"),
        format!("WSSP_ROOT {NONCE} ok\n"),
    ] {
        assert_eq!(parse_ssh_record(NONCE, &out(&bad)), None, "{bad:?}");
    }
    let mut failed = out(&format!("WSSP_SSH {NONCE} ok\n"));
    failed.exit_code = 1;
    assert_eq!(parse_ssh_record(NONCE, &failed), None);
    let mut noisy = out(&format!("WSSP_SSH {NONCE} ok\n"));
    noisy.stdout = "x".into();
    assert_eq!(parse_ssh_record(NONCE, &noisy), None);
}

#[test]
fn failures_are_typed_ssh_identity_incomplete_with_a_constant_label() {
    for state in [SshState::Skip, SshState::NoSshd, SshState::Ok] {
        assert_eq!(decide_ssh(Some(state)), Ok(()));
    }
    for (record, label) in [
        (Some(SshState::Keys), "host_keys"),
        (Some(SshState::Sshd), "sshd_inactive"),
        (Some(SshState::Late), "no_observation"),
        (Some(SshState::Error), "check_failed"),
        (None, "no_record"),
    ] {
        let check = decide_ssh(record).unwrap_err();
        assert_eq!(check.as_str(), label);
        let err = incomplete(check);
        assert_eq!(err.code, SandboxErrorCode::GuestUnavailable);
        assert_eq!(
            err.readiness_reason(),
            Some(ReadinessFailureReason::SshIdentityIncomplete)
        );
        assert!(err.message.contains(label), "{err}");
        assert_eq!(err.readiness_check(), Some(check));
        assert_eq!(err.diagnostic(), Some(label));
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

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn have_keygen() -> bool {
    let found = Path::new("/usr/bin/ssh-keygen").exists();
    if !found {
        eprintln!("skipped: no /usr/bin/ssh-keygen");
    }
    found
}

/// A guest `/etc` with the cloud-init-off marker, an `/etc/ssh` and an
/// installed sshd.
fn tree(name: &str) -> Tree {
    let root = std::env::temp_dir().join(format!(
        "wssp-ssh-ready-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    write(&root.join("etc/cloud/cloud-init.disabled"), "");
    std::fs::create_dir_all(root.join("etc/ssh")).unwrap();
    write(&root.join("usr/sbin/sshd"), "");
    std::fs::create_dir_all(root.join("run")).unwrap();
    Tree { root }
}

/// [`tree`] whose host keys the helper already created (no reload owed,
/// nothing logged).
fn keyed_tree(name: &str) -> Tree {
    let t = tree(name);
    assert_eq!(run_helper(&t), "ok");
    assert!(!t.root.join("run/wssp-ssh-reloads").exists());
    assert!(!t.root.join("etc/ssh/.wssp-keygen").exists());
    std::fs::remove_file(t.root.join("ran")).unwrap();
    t
}

/// Boot-enable `unit` in `target` (the durable link systemd's enable makes).
fn wants(t: &Tree, target: &str, unit: &str) {
    let dir = t.root.join(format!("etc/systemd/system/{target}"));
    std::fs::create_dir_all(&dir).unwrap();
    symlink(format!("/usr/lib/systemd/system/{unit}"), dir.join(unit)).unwrap();
}

fn unit(t: &Tree, unit: &str, state: &str) {
    write(&t.root.join(format!("units/{unit}")), state);
}

/// The test harness (Python): the helper source from stdin, its seams moved
/// into the tree (`/etc`, `/run`). `ssh-keygen` really runs (`-A -f <tree>`
/// writes `<tree>/etc/ssh` only) unless `<tree>/keygen-down` exists (it then
/// never answers: the budget ends), `<tree>/keygen-missing` (not installed:
/// unavailable) or `<tree>/flaky-<tool>` (its next call is unavailable, as
/// a per-tool timeout or a failed spawn is; the file is consumed).
/// `systemctl` is a fake unit table: `<tree>/units/<unit>` holds its state
/// (missing: inactive); `start` makes a unit `activating` for one query and
/// then `active`, or `failed` when `<tree>/stuck-<unit>` exists;
/// `reload-or-restart` (blocking) leaves an active unit active and exits 0,
/// or exits 1 while `<tree>/reload-fails` exists; `reset-failed` turns
/// `failed` into `inactive`. Every tool is logged to `<tree>/ran`.
/// `<tree>/reload-fails-down` also leaves the unit failed after a failed
/// reload; `<tree>/systemctl-missing` makes every systemctl call unavailable;
/// `<tree>/touch-after-keygen` (a file name) touches that /etc/ssh file right
/// after a `ssh-keygen -A` (another writer during generation);
/// `<tree>/restart` overrides RESTART_S (default 0.2).
/// `<tree>/is-active-unanswered-after` (a count) makes `is-active`
/// unavailable after that many calls.
/// `<tree>/is-active-hangs-after` (a count) makes `is-active` never answer
/// after that many calls (the budget ends). `<tree>/unavailable-<file>`
/// makes reading that /etc/ssh file fail (an I/O error).
/// `<tree>/budget` overrides the budget argument (default 10),
/// `<tree>/settle` the pair settle time (default 0). The monotonic clock
/// persists in `<tree>/clock`; only helper/fake sleeps consume its budget.
const HARNESS: &str = r#"
import atexit, os, sys
src = sys.stdin.read()
g = {'__name__': 'wssp_test'}
exec(compile(src, 'ssh-ready-helper', 'exec'), g)
root = @ROOT@
# One clock for helper deadlines, attempt history and every fake wait, as in
# capture::VIRTUAL_CLOCK_PY. A tree is used serially and models one guest boot:
# preserve its monotonic time across runs, including eval and error exits.
class VirtualClock:
    now = float(open(root + '/clock').read()) if os.path.exists(root + '/clock') else 0.0
    # File mtimes come from the real filesystem, in wall-clock epoch seconds.
    time = staticmethod(g['time'].time)
    @staticmethod
    def monotonic():
        return VirtualClock.now
    @staticmethod
    def sleep(seconds):
        assert seconds >= 0
        VirtualClock.now += seconds
time = g['time'] = VirtualClock
def save_clock():
    with open(root + '/clock', 'w') as saved:
        saved.write(repr(time.monotonic()))
atexit.register(save_clock)
# Keep the helper's deadline admission checks, but decouple real ssh-keygen's
# subprocess timeout from simulated seconds. Do not patch the subprocess/time
# modules themselves: Python's process supervision must keep its real clock.
real_subprocess = g['subprocess']
class Subprocess:
    def __getattr__(self, name):
        return getattr(real_subprocess, name)
    def run(self, *args, **kwargs):
        assert kwargs['timeout'] > 0
        kwargs['timeout'] = 120.0
        return real_subprocess.run(*args, **kwargs)
g['subprocess'] = Subprocess()
g['ETC'] = root + '/etc'
g['SSH_DIR'] = root + '/etc/ssh'
g['RUN_DIR'] = root + '/run'
g['SSHD_BINARIES'] = (root + '/usr/sbin/sshd',)
g['POLL_S'] = 0.05
g['RESTART_S'] = 0.2
g['SETTLE_S'] = float(open(root + '/settle').read()) if os.path.exists(root + '/settle') else 0.0
if os.path.exists(root + '/restart'):
    g['RESTART_S'] = float(open(root + '/restart').read())
real_run = g['run']
real_observe = g['observe_file']
def observe(dfd, name, private=False):
    if os.path.exists(root + '/unavailable-' + name):
        return 'unavailable', None
    return real_observe(dfd, name, private)
g['observe_file'] = observe
def state_file(unit):
    return root + '/units/' + unit
def get(unit):
    try:
        return open(state_file(unit)).read().strip()
    except FileNotFoundError:
        return 'inactive'
def put(unit, state):
    os.makedirs(root + '/units', exist_ok=True)
    open(state_file(unit), 'w').write(state)
def fake(argv, timeout, capture=False):
    with open(root + '/ran', 'a') as log:
        log.write(' '.join(a if a else "''" for a in argv) + '\n')
    flaky = root + '/flaky-' + argv[0]
    if os.path.exists(flaky):
        os.unlink(flaky)
        return g['UNAVAILABLE']
    if argv[0] == 'ssh-keygen':
        if os.path.exists(root + '/keygen-down'):
            time.sleep(max(0.0, g['remaining']() - g['RESERVE_S']))
            raise g['Late']()
        if os.path.exists(root + '/keygen-missing'):
            return g['UNAVAILABLE']
        result = real_run(argv, timeout, capture)
        touch = root + '/touch-after-keygen'
        if argv[1] == '-A' and os.path.exists(touch):
            os.utime(root + '/etc/ssh/' + open(touch).read().strip())
        return result
    assert argv[0] == 'systemctl', argv
    if os.path.exists(root + '/systemctl-missing'):
        return g['UNAVAILABLE']
    unit = argv[-1]
    if argv[1] == 'is-active':
        unanswered = root + '/is-active-unanswered-after'
        if os.path.exists(unanswered):
            left = int(open(unanswered).read())
            if left <= 0:
                return g['UNAVAILABLE']
            open(unanswered, 'w').write(str(left - 1))
        hangs = root + '/is-active-hangs-after'
        if os.path.exists(hangs):
            left = int(open(hangs).read())
            if left <= 0:
                time.sleep(max(0.0, g['remaining']() - g['RESERVE_S']))
                raise g['Late']()
            open(hangs, 'w').write(str(left - 1))
        state = get(unit)
        if state == 'activating':
            put(unit, 'active')
        return (0 if state == 'active' else 3, state.encode() + b'\n')
    if argv[1] == 'reset-failed':
        if get(unit) == 'failed':
            put(unit, 'inactive')
        return (0, b'')
    if argv[1:3] == ['start', '--no-block']:
        put(unit, 'failed' if os.path.exists(root + '/stuck-' + unit) else 'activating')
        return (0, b'')
    if argv[1] == 'reload-or-restart':
        if os.path.exists(root + '/reload-fails'):
            if os.path.exists(root + '/reload-fails-down'):
                put(unit, 'failed')
            return (1, b'')
        return (0, b'')
    raise AssertionError(argv)
g['run'] = fake
budget = open(root + '/budget').read().strip() if os.path.exists(root + '/budget') else '10'
sys.argv = ['helper', 'check', @NONCE@, budget]
code = 0
try:
    g['main']()
except SystemExit as e:
    code = e.code
open(root + '/exit', 'w').write(str(code))
"#;

/// `python3 -I -S -B -c <harness>` with the helper source on stdin.
fn python(harness: &str) -> std::process::Output {
    let mut child = Command::new("python3")
        .args(["-I", "-S", "-B", "-c", harness])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(SSH_READY_HELPER.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Run the real helper; returns its state token (asserting exit 0, empty
/// stdout and exactly one record).
fn run_helper(t: &Tree) -> String {
    let before = virtual_now(t);
    let root = t.root.to_str().unwrap();
    let harness = HARNESS
        .replace("@ROOT@", &format!("{root:?}"))
        .replace("@NONCE@", &format!("{NONCE:?}"));
    let output = python(&harness);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "harness: {stderr}");
    assert!(virtual_now(t) >= before, "clock must never go backwards");
    assert!(output.stdout.is_empty(), "no stdout");
    let code = std::fs::read_to_string(t.root.join("exit"))
        .unwrap_or_else(|_| panic!("harness: {stderr}"));
    assert_eq!(code, "0", "{stderr}");
    let state = parse_ssh_record(NONCE, &out(&stderr)).unwrap_or_else(|| panic!("{stderr}"));
    match state {
        SshState::Skip => "skip",
        SshState::NoSshd => "none",
        SshState::Ok => "ok",
        SshState::Keys => "keys",
        SshState::Sshd => "sshd",
        SshState::Late => "late",
        SshState::Error => "error",
    }
    .to_owned()
}

fn virtual_now(t: &Tree) -> f64 {
    match std::fs::read_to_string(t.root.join("clock")) {
        Ok(now) => now.parse().unwrap(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0.0,
        Err(e) => panic!("reading virtual clock: {e}"),
    }
}

fn ran(t: &Tree) -> Vec<String> {
    std::fs::read_to_string(t.root.join("ran"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn systemctl(t: &Tree) -> Vec<String> {
    ran(t)
        .into_iter()
        .filter(|c| c.starts_with("systemctl"))
        .collect()
}

fn keygen_runs(t: &Tree) -> usize {
    ran(t)
        .iter()
        .filter(|c| c.starts_with("ssh-keygen -A"))
        .count()
}

fn first_two(text: &str) -> String {
    text.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn public(t: &Tree, kind: &str) -> String {
    first_two(&read(
        &t.root.join(format!("etc/ssh/ssh_host_{kind}_key.pub")),
    ))
}

fn derived(t: &Tree, kind: &str) -> String {
    let out = Command::new("/usr/bin/ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(t.root.join(format!("etc/ssh/ssh_host_{kind}_key")))
        .output()
        .unwrap();
    assert!(out.status.success(), "{kind}");
    first_two(&String::from_utf8(out.stdout).unwrap())
}

fn assert_usable_keys(t: &Tree) {
    for kind in KINDS {
        assert_eq!(public(t, kind), derived(t, kind), "{kind}");
    }
}

/// An image with cloud-init in charge (no marker: enabled cloud-init, an
/// upstream image, a revision from before the marker) is not checked and
/// nothing is touched, whatever its SSH state.
#[test]
fn an_image_without_the_cloud_init_off_marker_is_skipped_untouched() {
    let t = tree("skip");
    std::fs::remove_file(t.root.join("etc/cloud/cloud-init.disabled")).unwrap();
    wants(&t, "multi-user.target.wants", "ssh.service");
    write(&t.root.join("etc/ssh/ssh_host_rsa_key"), "");
    assert_eq!(run_helper(&t), "skip");
    assert!(ran(&t).is_empty(), "{:?}", ran(&t));
    assert_eq!(read(&t.root.join("etc/ssh/ssh_host_rsa_key")), "");
}

/// With the marker but no sshd installed or enabled there is nothing to
/// require.
#[test]
fn an_image_without_sshd_needs_nothing() {
    let t = tree("none");
    std::fs::remove_file(t.root.join("usr/sbin/sshd")).unwrap();
    assert_eq!(run_helper(&t), "none");
    assert!(ran(&t).is_empty(), "{:?}", ran(&t));
}

/// Missing keys (the scrub removed them and the identity step's capped
/// keygen never ran or did not finish) are created in the guest, usable,
/// and differ between two sandboxes of one image.
#[test]
fn missing_host_keys_are_created_usable_and_unique() {
    if !have_keygen() {
        return;
    }
    let a = tree("missing-a");
    assert_eq!(run_helper(&a), "ok");
    assert_usable_keys(&a);
    assert_eq!(keygen_runs(&a), 1);
    let b = tree("missing-b");
    assert_eq!(run_helper(&b), "ok");
    for kind in KINDS {
        assert_ne!(public(&a, kind), public(&b, kind), "{kind} reused");
    }
    // A second pass over complete keys generates nothing and changes nothing.
    let before: Vec<String> = KINDS.iter().map(|kind| public(&a, kind)).collect();
    std::fs::remove_file(a.root.join("ran")).unwrap();
    assert_eq!(run_helper(&a), "ok");
    assert_eq!(keygen_runs(&a), 0);
    let after: Vec<String> = KINDS.iter().map(|kind| public(&a, kind)).collect();
    assert_eq!(before, after);
}

/// Partial, empty, linked, corrupt and mismatched pairs are each replaced by
/// a fresh usable pair; the complete pairs beside them are kept byte for
/// byte.
#[test]
fn partial_corrupt_and_mismatched_pairs_are_replaced_and_good_ones_kept() {
    if !have_keygen() {
        return;
    }
    let other = tree("donor");
    assert_eq!(run_helper(&other), "ok");
    type Damage = fn(&Path, &Path);
    let cases: [(&str, Damage); 7] = [
        ("pub-missing", |dir, _| {
            std::fs::remove_file(dir.join("ssh_host_ed25519_key.pub")).unwrap()
        }),
        ("key-missing", |dir, _| {
            std::fs::remove_file(dir.join("ssh_host_ed25519_key")).unwrap()
        }),
        ("key-empty", |dir, _| {
            std::fs::write(dir.join("ssh_host_ed25519_key"), "").unwrap()
        }),
        ("key-corrupt", |dir, _| {
            std::fs::write(dir.join("ssh_host_ed25519_key"), "not a key\n").unwrap()
        }),
        ("pub-corrupt", |dir, _| {
            std::fs::write(dir.join("ssh_host_ed25519_key.pub"), "ssh-ed25519 !!!!\n").unwrap()
        }),
        ("pub-wrong-type", |dir, donor| {
            std::fs::copy(
                donor.join("ssh_host_rsa_key.pub"),
                dir.join("ssh_host_ed25519_key.pub"),
            )
            .unwrap();
        }),
        ("mismatched", |dir, donor| {
            std::fs::copy(
                donor.join("ssh_host_ed25519_key.pub"),
                dir.join("ssh_host_ed25519_key.pub"),
            )
            .unwrap();
        }),
    ];
    let donor = other.root.join("etc/ssh");
    for (name, damage) in cases {
        let t = tree(name);
        assert_eq!(run_helper(&t), "ok", "{name}");
        let rsa = read(&t.root.join("etc/ssh/ssh_host_rsa_key"));
        let ecdsa_pub = read(&t.root.join("etc/ssh/ssh_host_ecdsa_key.pub"));
        damage(&t.root.join("etc/ssh"), &donor);
        std::fs::remove_file(t.root.join("ran")).unwrap();
        assert_eq!(run_helper(&t), "ok", "{name}");
        assert_eq!(keygen_runs(&t), 1, "{name}");
        assert_usable_keys(&t);
        assert_ne!(
            public(&t, "ed25519"),
            first_two(&read(&donor.join("ssh_host_ed25519_key.pub"))),
            "{name}"
        );
        assert_eq!(
            read(&t.root.join("etc/ssh/ssh_host_rsa_key")),
            rsa,
            "{name}"
        );
        assert_eq!(
            read(&t.root.join("etc/ssh/ssh_host_ecdsa_key.pub")),
            ecdsa_pub,
            "{name}"
        );
    }
    // A link in place of a key is removed, never followed: its target stays.
    let t = tree("key-link");
    assert_eq!(run_helper(&t), "ok");
    let target = t.root.join("outside");
    write(&target, "keep");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key")).unwrap();
    symlink(&target, t.root.join("etc/ssh/ssh_host_rsa_key")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(read(&target), "keep");
    assert!(
        !std::fs::symlink_metadata(t.root.join("etc/ssh/ssh_host_rsa_key"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_usable_keys(&t);
}

/// A keygen that never finishes within the budget: missing keys are `keys`
/// (a defect was seen); valid keys whose parse never answered are `late`
/// (nothing was observed: the daemon classifies it by the limit that ended
/// the exec) and are never removed for that; a pair seen bad before a later
/// pair's parse hung is still `keys`, also when the other half of that pair
/// could not be read. A keygen that is not installed never deletes a pair:
/// not one it cannot check, and not one it could not recreate (originals
/// are replaced only by validated new pairs).
#[test]
fn keys_that_cannot_be_completed_in_budget_report_keys_and_are_kept() {
    if !have_keygen() {
        return;
    }
    let keys_of = |t: &Tree| -> Vec<String> {
        KINDS
            .iter()
            .map(|kind| read(&t.root.join(format!("etc/ssh/ssh_host_{kind}_key"))))
            .collect()
    };
    let t = keyed_tree("keygen-down");
    let before = keys_of(&t);
    write(&t.root.join("keygen-down"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "late");
    assert_eq!(before, keys_of(&t), "an unparsed pair is never removed");
    // No parser at all: still nothing observed (`late`), nothing removed.
    std::fs::remove_file(t.root.join("keygen-down")).unwrap();
    write(&t.root.join("keygen-missing"), "");
    assert_eq!(run_helper(&t), "late");
    assert_eq!(before, keys_of(&t), "an unchecked pair is never removed");
    // rsa seen bad first, then ecdsa's parse hangs to the budget's end.
    std::fs::remove_file(t.root.join("keygen-missing")).unwrap();
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    write(&t.root.join("keygen-down"), "");
    assert_eq!(run_helper(&t), "keys");
    // A missing private half beside an unreadable public half is a defect
    // too, though that pair is not repaired while it cannot be read.
    std::fs::remove_file(t.root.join("keygen-down")).unwrap();
    let t = keyed_tree("half-unreadable");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key")).unwrap();
    write(&t.root.join("unavailable-ssh_host_rsa_key.pub"), "");
    write(&t.root.join("keygen-down"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert!(t.root.join("etc/ssh/ssh_host_rsa_key.pub").exists());
    // Every public half corrupt and no keygen: every private key stays.
    let t = keyed_tree("no-keygen-all-bad");
    let privates = keys_of(&t);
    for kind in KINDS {
        std::fs::write(
            t.root.join(format!("etc/ssh/ssh_host_{kind}_key.pub")),
            "ssh-rsa !!\n",
        )
        .unwrap();
    }
    write(&t.root.join("keygen-missing"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert_eq!(keys_of(&t), privates, "no private key removed");
    assert!(!t.root.join("etc/ssh/.wssp-keygen").exists());
    assert!(
        !t.root.join("run/wssp-ssh-reloads").exists(),
        "nothing replaced, nothing owed"
    );
    // A corrupt pair beside pairs that cannot be checked (no keygen) stays.
    let t = keyed_tree("no-keygen-corrupt");
    std::fs::write(t.root.join("etc/ssh/ssh_host_rsa_key.pub"), "ssh-rsa !!\n").unwrap();
    write(&t.root.join("keygen-missing"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert_eq!(
        read(&t.root.join("etc/ssh/ssh_host_rsa_key.pub")),
        "ssh-rsa !!\n"
    );
    // Missing keys and a keygen that hangs: `keys` at the budget's end.
    let t = tree("keygen-hangs");
    write(&t.root.join("keygen-down"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    // An /etc/ssh that is a link is never followed, and keygen never runs
    // (it would write through the link).
    let t = tree("ssh-dir-link");
    std::fs::remove_dir(t.root.join("etc/ssh")).unwrap();
    std::fs::create_dir_all(t.root.join("elsewhere")).unwrap();
    symlink(t.root.join("elsewhere"), t.root.join("etc/ssh")).unwrap();
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert_eq!(keygen_runs(&t), 0);
    assert_eq!(
        std::fs::read_dir(t.root.join("elsewhere")).unwrap().count(),
        0
    );
}

/// One tool that does not answer (its own timeout, a failed spawn, a
/// signal) is retried within the budget, never taken as a verdict: valid
/// keys stay byte for byte and the check still ends `ok`.
#[test]
fn an_unavailable_tool_is_retried_and_never_deletes_keys() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("flaky");
    let before = read(&t.root.join("etc/ssh/ssh_host_rsa_key"));
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "active");
    write(&t.root.join("flaky-ssh-keygen"), "");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(keygen_runs(&t), 0);
    assert_eq!(read(&t.root.join("etc/ssh/ssh_host_rsa_key")), before);
    // An unanswered `is-active` is pending, never a reason to restart.
    std::fs::remove_file(t.root.join("ran")).unwrap();
    write(&t.root.join("flaky-systemctl"), "");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(
        systemctl(&t),
        [
            "systemctl is-active ssh.service",
            "systemctl is-active ssh.service"
        ]
    );
}

/// A private key sshd would refuse (readable by others) is replaced, one
/// sshd accepts (0640 to the `ssh_keys` group) is kept; a pair still being
/// written (changed within the settle time) is left to its writer, and no
/// other pair is repaired while it settles.
#[test]
fn private_key_modes_follow_sshd_and_a_fresh_pair_is_awaited() {
    use std::os::unix::fs::PermissionsExt as _;
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("perms");
    let key = t.root.join("etc/ssh/ssh_host_ecdsa_key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let old = public(&t, "ecdsa");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(keygen_runs(&t), 1);
    assert_ne!(public(&t, "ecdsa"), old);
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o077,
        0
    );
    // sshd's rule (distributions whose sshd and ssh-keygen accept 0640 to the
    // `ssh_keys` group): accepted for that group only, never for others.
    let t = tree("ssh-keys-group");
    write(&t.root.join("etc/group"), "root:x:0:\nssh_keys:x:997:\n");
    for (mode, gid, ok) in [
        (0o600, 0, true),
        (0o400, 0, true),
        (0o640, 997, true),
        (0o640, 0, false),
        (0o660, 997, false),
        (0o644, 997, false),
        (0o604, 0, false),
    ] {
        let expr = format!(
            "private_mode_ok(type('st', (), {{'st_mode': 0o100000 | {mode}, 'st_gid': {gid}}}))"
        );
        assert_eq!(
            eval_helper(&t, &expr),
            if ok { "True" } else { "False" },
            "{mode:o} {gid}"
        );
    }
    // A half-written pair younger than the settle time is not removed, and
    // the bad pair beside it waits too: with a 60 s settle and a 2 s budget
    // it is still `keys`, untouched.
    let t = keyed_tree("settle");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    std::fs::write(t.root.join("etc/ssh/ssh_host_rsa_key"), "partial").unwrap();
    std::fs::write(t.root.join("etc/ssh/ssh_host_ed25519_key.pub"), "x").unwrap();
    filetime_back(&t.root.join("etc/ssh/ssh_host_ed25519_key.pub"));
    filetime_back(&t.root.join("etc/ssh/ssh_host_ed25519_key"));
    write(&t.root.join("settle"), "60");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert_eq!(keygen_runs(&t), 0);
    assert_eq!(read(&t.root.join("etc/ssh/ssh_host_rsa_key")), "partial");
    assert_eq!(read(&t.root.join("etc/ssh/ssh_host_ed25519_key.pub")), "x");
}

/// Evaluate `expr` in the helper's namespace (seams moved into the tree, as
/// in [`run_helper`]); returns its `repr`.
fn eval_helper(t: &Tree, expr: &str) -> String {
    let harness = HARNESS
        .replace("@ROOT@", &format!("{:?}", t.root.to_str().unwrap()))
        .replace("@NONCE@", &format!("{NONCE:?}"))
        .replace(
            "g['run'] = fake\n",
            &format!("g['run'] = fake\nopen(root + '/eval', 'w').write(repr(eval({expr:?}, g)))\nsys.exit(0)\n"),
        );
    let output = python(&harness);
    std::fs::read_to_string(t.root.join("eval"))
        .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&output.stderr)))
}

#[test]
fn harness_clock_is_shared_persistent_and_tree_local() {
    let t = tree("clock");
    assert_eq!(
        eval_helper(&t, "time is run.__globals__['time']"),
        "True",
        "helper and fakes must use the same clock"
    );
    assert_eq!(
        eval_helper(&t, "(time.monotonic(), time.sleep(0.75), time.monotonic())"),
        "(0.0, None, 0.75)"
    );
    assert_eq!(virtual_now(&t), 0.75, "eval exit saves the clock too");
    assert_eq!(
        eval_helper(&t, "(time.monotonic(), time.sleep(0.25), time.monotonic())"),
        "(0.75, None, 1.0)"
    );
    assert_eq!(virtual_now(&t), 1.0);
    let other = tree("other-clock");
    assert_eq!(eval_helper(&other, "time.monotonic()"), "0.0");
    assert_eq!(virtual_now(&t), 1.0, "trees must not share time");
}

/// Set a file's mtime to the epoch (`touch -d @0`), so it is settled.
fn filetime_back(path: &Path) {
    let status = Command::new("touch")
        .args(["-h", "-d", "@0"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// A boot-enabled sshd that failed for want of keys (or whose start the
/// identity step queued but never awaited) is reset, started and awaited:
/// READY only once it is active. An active one is only queried. A masked
/// unit, or any unit while `sshd_not_to_be_run` exists, is not required.
#[test]
fn an_enabled_inactive_sshd_is_recovered_within_the_budget() {
    if !have_keygen() {
        return;
    }
    for name in ["ssh.service", "sshd.service"] {
        let t = keyed_tree(&format!("recover-{name}"));
        wants(&t, "multi-user.target.wants", name);
        unit(&t, name, "failed");
        assert_eq!(run_helper(&t), "ok", "{name}");
        assert_eq!(
            systemctl(&t),
            [
                format!("systemctl is-active {name}"),
                format!("systemctl reset-failed {name}"),
                format!("systemctl start --no-block {name}"),
                format!("systemctl is-active {name}"),
                format!("systemctl is-active {name}"),
            ],
            "{name}"
        );
    }
    // Still activating (the identity step's start), or reloading: awaited,
    // never restarted, and never ready while it lasts.
    let t = keyed_tree("activating");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "activating");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(
        systemctl(&t),
        [
            "systemctl is-active ssh.service",
            "systemctl is-active ssh.service"
        ]
    );
    for state in ["reloading", "refreshing", "deactivating"] {
        let t = keyed_tree(state);
        wants(&t, "multi-user.target.wants", "ssh.service");
        unit(&t, "ssh.service", state);
        write(&t.root.join("budget"), "2");
        assert_eq!(run_helper(&t), "sshd", "{state}");
        assert!(
            systemctl(&t)
                .iter()
                .all(|c| c.starts_with("systemctl is-active")),
            "{state}: {:?}",
            systemctl(&t)
        );
    }
    // Active over keys it already had: only queried.
    let t = keyed_tree("active");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "active");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(systemctl(&t), ["systemctl is-active ssh.service"]);
    // Not enabled at boot (static, disabled): never queried.
    let t = keyed_tree("not-enabled");
    unit(&t, "ssh.service", "failed");
    assert_eq!(run_helper(&t), "ok");
    assert!(systemctl(&t).is_empty(), "{:?}", systemctl(&t));
    // Masked with its boot link left behind, or sshd turned off on purpose.
    let t = keyed_tree("masked");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    symlink("/dev/null", t.root.join("etc/systemd/system/ssh.service")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert!(systemctl(&t).is_empty(), "{:?}", systemctl(&t));
    let t = keyed_tree("not-to-be-run");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("etc/ssh/sshd_not_to_be_run"), "");
    assert_eq!(run_helper(&t), "ok");
    assert!(systemctl(&t).is_empty(), "{:?}", systemctl(&t));
}

/// Replacing a pair owes a reload to every sshd service running then
/// (required or not, e.g. one behind a socket): the owed reload is noted in
/// /run before any key changes, survives a pass (and a helper run) that
/// could not finish it, and is cleared only once each running service
/// reloaded. A service that is down owes nothing.
#[test]
fn a_running_sshd_reloads_after_its_keys_are_replaced() {
    if !have_keygen() {
        return;
    }
    let owed = |t: &Tree| t.root.join("run/wssp-ssh-reloads").exists();
    let t = keyed_tree("reload");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_ed25519_key.pub")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(
        systemctl(&t),
        [
            "systemctl is-active ssh.service",
            "systemctl reload-or-restart ssh.service",
            "systemctl is-active ssh.service",
            "systemctl is-active sshd.service",
            "systemctl is-active ssh.service",
        ]
    );
    assert!(!owed(&t));
    assert_usable_keys(&t);
    // The reload fails: `sshd` at the budget's end, still owed; the next run
    // (a recovery rerun in the same boot) reloads although no key changes.
    let t = keyed_tree("reload-fails");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key")).unwrap();
    write(&t.root.join("reload-fails"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "sshd");
    assert!(owed(&t));
    std::fs::remove_file(t.root.join("reload-fails")).unwrap();
    std::fs::remove_file(t.root.join("ran")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(keygen_runs(&t), 0);
    assert!(
        systemctl(&t).contains(&"systemctl reload-or-restart ssh.service".to_owned()),
        "{:?}",
        systemctl(&t)
    );
    assert!(!owed(&t));
    // A service running behind a required socket reloads too; the socket
    // itself never does.
    let t = keyed_tree("reload-behind-socket");
    wants(&t, "sockets.target.wants", "ssh.socket");
    unit(&t, "ssh.socket", "active");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_ecdsa_key.pub")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    let calls = systemctl(&t);
    assert!(
        calls.contains(&"systemctl reload-or-restart ssh.service".to_owned()),
        "{calls:?}"
    );
    assert!(
        calls
            .iter()
            .all(|c| !c.contains("reload-or-restart ssh.socket")),
        "{calls:?}"
    );
    // Nothing running: nothing reloaded, nothing owed.
    let t = keyed_tree("reload-none-running");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_ecdsa_key.pub")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert!(
        systemctl(&t).iter().all(|c| !c.contains("reload")),
        "{:?}",
        systemctl(&t)
    );
    assert!(!owed(&t));
}

/// An sshd that never comes up fails READY: `sshd` when the budget ends,
/// with its starts spaced (systemd's start limit) rather than in a loop.
#[test]
fn an_enabled_sshd_that_never_starts_reports_sshd_at_the_budget_end() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("stuck");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("stuck-ssh.service"), "");
    write(&t.root.join("budget"), "2");
    let started = virtual_now(&t);
    assert_eq!(run_helper(&t), "sshd");
    // Budget 2 s, minus the 0.5 s reserve; starts at most every 0.2 s.
    let elapsed = virtual_now(&t) - started;
    assert!((1.4..1.6).contains(&elapsed), "virtual elapsed: {elapsed}");
    let starts = systemctl(&t)
        .iter()
        .filter(|c| c.starts_with("systemctl start"))
        .count();
    assert!((2..=10).contains(&starts), "{starts}");
}

/// Socket activation: a boot-enabled `ssh.socket` must be active (and is
/// recovered like a service); no service is then required to run, also
/// not one linked at boot under either name (the classic Debian socket
/// conflicts with its service, and `sshd.service` aliases `ssh.service`).
#[test]
fn a_socket_activated_sshd_requires_only_its_socket() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("socket");
    wants(&t, "sockets.target.wants", "ssh.socket");
    unit(&t, "ssh.socket", "active");
    unit(&t, "ssh.service", "inactive");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(systemctl(&t), ["systemctl is-active ssh.socket"]);
    let t = keyed_tree("socket-failed");
    wants(&t, "sockets.target.wants", "ssh.socket");
    unit(&t, "ssh.socket", "failed");
    assert_eq!(run_helper(&t), "ok");
    assert!(
        systemctl(&t).contains(&"systemctl start --no-block ssh.socket".to_owned()),
        "{:?}",
        systemctl(&t)
    );
    assert!(systemctl(&t).iter().all(|c| !c.contains(".service")));
    for service in ["ssh.service", "sshd.service"] {
        let t = keyed_tree(&format!("socket-and-{service}"));
        wants(&t, "sockets.target.wants", "ssh.socket");
        wants(&t, "multi-user.target.wants", service);
        unit(&t, "ssh.socket", "active");
        unit(&t, service, "failed");
        assert_eq!(run_helper(&t), "ok", "{service}");
        assert_eq!(
            systemctl(&t),
            ["systemctl is-active ssh.socket"],
            "{service}"
        );
    }
}

/// Keys first: an sshd is never started while a pair is incomplete.
#[test]
fn sshd_is_never_started_without_complete_keys() {
    if !have_keygen() {
        return;
    }
    let t = tree("no-keys-no-start");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("keygen-down"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert!(systemctl(&t).is_empty(), "{:?}", systemctl(&t));
}

/// A defect stays the verdict until it is seen resolved: a required unit
/// seen down keeps `sshd` when a later pass's query never answers, even
/// though the keys were verified in between.
#[test]
fn an_observed_unit_defect_survives_a_later_budget_cut() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("unit-defect-kept");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("stuck-ssh.service"), "");
    write(&t.root.join("is-active-hangs-after"), "1");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "sshd");
    // The inverse: nothing ever answered about the unit, keys fine: `late`.
    let t = keyed_tree("unit-never-observed");
    wants(&t, "multi-user.target.wants", "ssh.service");
    write(&t.root.join("is-active-hangs-after"), "0");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "late");
}

/// Reload debt is per service: one that completed its reload is never
/// reloaded again while another is still pending, and the debt file keeps
/// only what is still owed. `sshd.service` installed as an alias of
/// `ssh.service` is one service. A second repair owes every service again.
#[test]
fn reload_debt_is_per_service_and_completed_once() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("reload-per-service");
    unit(&t, "ssh.service", "active");
    unit(&t, "sshd.service", "reloading");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "sshd");
    let reloads = |t: &Tree, unit: &str| {
        systemctl(t)
            .iter()
            .filter(|c| **c == format!("systemctl reload-or-restart {unit}"))
            .count()
    };
    assert_eq!(reloads(&t, "ssh.service"), 1);
    assert_eq!(
        reloads(&t, "sshd.service"),
        0,
        "never reloaded while pending"
    );
    assert_eq!(read(&t.root.join("run/wssp-ssh-reloads")), "sshd.service\n");
    // It settles; the next run reloads only it.
    unit(&t, "sshd.service", "active");
    std::fs::remove_file(t.root.join("ran")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(reloads(&t, "ssh.service"), 0);
    assert_eq!(reloads(&t, "sshd.service"), 1);
    assert!(!t.root.join("run/wssp-ssh-reloads").exists());
    // A second repair owes both again.
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_ecdsa_key.pub")).unwrap();
    std::fs::remove_file(t.root.join("ran")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(reloads(&t, "ssh.service"), 1);
    assert_eq!(reloads(&t, "sshd.service"), 1);
    // The alias is the same service: queried and reloaded once.
    let t = keyed_tree("reload-alias");
    std::fs::create_dir_all(t.root.join("etc/systemd/system")).unwrap();
    symlink(
        "/usr/lib/systemd/system/ssh.service",
        t.root.join("etc/systemd/system/sshd.service"),
    )
    .unwrap();
    unit(&t, "ssh.service", "active");
    unit(&t, "sshd.service", "reloading");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(reloads(&t, "ssh.service"), 1);
    assert!(
        systemctl(&t).iter().all(|c| !c.contains("sshd.service")),
        "{:?}",
        systemctl(&t)
    );
}

/// No answer is no evidence: with verified keys, no reload owed and a
/// systemctl that never answers, the budget's end is `late` (the daemon then
/// classifies it by its limit), while a unit seen down before systemctl
/// stopped answering stays `sshd`.
#[test]
fn an_unanswered_unit_query_is_never_a_defect() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("systemctl-missing");
    wants(&t, "multi-user.target.wants", "ssh.service");
    write(&t.root.join("systemctl-missing"), "");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "late");
    let t = keyed_tree("down-then-unanswered");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("stuck-ssh.service"), "");
    write(&t.root.join("budget"), "2");
    // The first query sees it down; every later one goes unanswered.
    write(&t.root.join("is-active-unanswered-after"), "1");
    assert_eq!(run_helper(&t), "sshd");
}

/// One admission rule for a repair, applied again over every original
/// right before the first rename: a sibling that started changing while the
/// new keys were generated means no original is replaced in that pass.
#[test]
fn a_sibling_changing_during_generation_blocks_every_rename() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("sibling-during-generation");
    let rsa = read(&t.root.join("etc/ssh/ssh_host_rsa_key"));
    for kind in ["rsa", "ecdsa"] {
        let public = t.root.join(format!("etc/ssh/ssh_host_{kind}_key.pub"));
        std::fs::write(&public, "ssh-rsa !!\n").unwrap();
        filetime_back(&public);
        filetime_back(&t.root.join(format!("etc/ssh/ssh_host_{kind}_key")));
    }
    write(&t.root.join("settle"), "60");
    write(&t.root.join("touch-after-keygen"), "ssh_host_ecdsa_key.pub");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "keys");
    assert_eq!(
        read(&t.root.join("etc/ssh/ssh_host_rsa_key")),
        rsa,
        "rsa kept"
    );
    assert!(
        !t.root.join("run/wssp-ssh-reloads").exists(),
        "nothing owed"
    );
    assert!(!t.root.join("etc/ssh/.wssp-keygen").exists());
}

/// Starts and reloads of one unit share one attempt history in /run, so
/// they stay RESTART_S apart across helper runs and across the two actions.
#[test]
fn attempts_stay_spaced_across_helper_runs_and_actions() {
    if !have_keygen() {
        return;
    }
    let t = keyed_tree("attempts-across-runs");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    write(&t.root.join("reload-fails"), "");
    write(&t.root.join("restart"), "30");
    write(&t.root.join("budget"), "1");
    assert_eq!(run_helper(&t), "sshd");
    let first_end = virtual_now(&t);
    assert_eq!(run_helper(&t), "sshd");
    assert!(
        virtual_now(&t) > first_end,
        "next budget advances from the last"
    );
    let reloads = systemctl(&t)
        .iter()
        .filter(|c| c.starts_with("systemctl reload-or-restart"))
        .count();
    assert_eq!(reloads, 1, "{:?}", systemctl(&t));
    // The persisted clock must also allow another attempt once its interval
    // passes; a reset clock could suppress attempts indefinitely.
    assert_eq!(eval_helper(&t, "time.sleep(30)"), "None");
    assert_eq!(run_helper(&t), "sshd");
    let reloads = systemctl(&t)
        .iter()
        .filter(|c| c.starts_with("systemctl reload-or-restart"))
        .count();
    assert_eq!(reloads, 2, "{:?}", systemctl(&t));
    // A failed reload that leaves the unit down: no start right after it.
    let t = keyed_tree("attempts-across-actions");
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    write(&t.root.join("reload-fails"), "");
    write(&t.root.join("reload-fails-down"), "");
    write(&t.root.join("restart"), "30");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "sshd");
    let calls = systemctl(&t);
    assert!(
        calls.contains(&"systemctl reload-or-restart ssh.service".to_owned()),
        "{calls:?}"
    );
    assert!(
        calls.iter().all(|c| !c.contains("start --no-block")),
        "{calls:?}"
    );
}

/// The alias `sshd.service` → `ssh.service` is one unit everywhere: one
/// required unit, one reload debt entry and one attempt history, so a start
/// under one spelling never follows a reload under the other at once.
#[test]
fn an_aliased_sshd_service_is_one_unit_everywhere() {
    if !have_keygen() {
        return;
    }
    let alias = |t: &Tree| {
        std::fs::create_dir_all(t.root.join("etc/systemd/system")).unwrap();
        symlink(
            "/usr/lib/systemd/system/ssh.service",
            t.root.join("etc/systemd/system/sshd.service"),
        )
        .unwrap();
    };
    // Both spellings linked at boot: required once, queried once.
    let t = keyed_tree("alias-required-once");
    alias(&t);
    wants(&t, "multi-user.target.wants", "ssh.service");
    wants(&t, "multi-user.target.wants", "sshd.service");
    unit(&t, "ssh.service", "active");
    assert_eq!(run_helper(&t), "ok");
    assert_eq!(systemctl(&t), ["systemctl is-active ssh.service"]);
    // Boot link under the alias; a failed reload leaves it down: no start
    // within RESTART_S under the other spelling.
    let t = keyed_tree("alias-attempts");
    alias(&t);
    wants(&t, "multi-user.target.wants", "sshd.service");
    unit(&t, "ssh.service", "active");
    std::fs::remove_file(t.root.join("etc/ssh/ssh_host_rsa_key.pub")).unwrap();
    write(&t.root.join("reload-fails"), "");
    write(&t.root.join("reload-fails-down"), "");
    write(&t.root.join("restart"), "30");
    write(&t.root.join("budget"), "2");
    assert_eq!(run_helper(&t), "sshd");
    let calls = systemctl(&t);
    assert!(
        calls.contains(&"systemctl reload-or-restart ssh.service".to_owned()),
        "{calls:?}"
    );
    assert!(
        calls.iter().all(|c| !c.contains("start --no-block")),
        "{calls:?}"
    );
    assert!(
        calls.iter().all(|c| !c.contains("sshd.service")),
        "{calls:?}"
    );
    // An attempt recorded under the old spelling holds the canonical one.
    let t = keyed_tree("alias-old-record");
    alias(&t);
    wants(&t, "multi-user.target.wants", "ssh.service");
    unit(&t, "ssh.service", "failed");
    write(&t.root.join("restart"), "30");
    write(&t.root.join("budget"), "1");
    let now = eval_helper(&t, "time.monotonic()");
    write(
        &t.root.join("run/wssp-ssh-attempts"),
        &format!("sshd.service {now}\n"),
    );
    assert_eq!(run_helper(&t), "sshd");
    assert!(
        systemctl(&t).iter().all(|c| !c.contains("start")),
        "{:?}",
        systemctl(&t)
    );
}
