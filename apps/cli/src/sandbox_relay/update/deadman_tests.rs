use super::{deadman::*, install::*, state::Phase, test_support::Rig};
use std::{path::PathBuf, sync::atomic::Ordering};

#[test]
fn deadline_restores_previous_bytes_and_never_confirms_after_rollback() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    assert!(
        !rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert_ne!(r.live(), original);
    r.clock.0.store(1180, Ordering::SeqCst);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert_eq!(r.live(), original);
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::RolledBack
    );
    assert!(!confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).unwrap());
    assert_eq!(r.restart.calls.load(Ordering::SeqCst), 1);
    assert!(r.timer.spec.lock().unwrap().is_none());
    // Booting the restored build does not recursively restart it.
    assert!(
        !on_start(
            &r.agent.store,
            &r.agent.gate.live,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart
        )
        .unwrap()
    );
    assert_eq!(r.restart.calls.load(Ordering::SeqCst), 1);
}
#[test]
fn third_unconfirmed_start_rolls_back_and_each_start_gets_a_full_window() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    for start in 1..=3 {
        r.clock.0.store(1000 + start * 20, Ordering::SeqCst);
        let rolled = on_start(
            &r.agent.store,
            &r.agent.gate.live,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
        )
        .unwrap();
        assert_eq!(rolled, start == 3);
        let state = r.agent.store.read().unwrap().active.unwrap();
        assert_eq!(u64::from(state.unconfirmed_starts), start);
        assert_eq!(state.deadline, 1180 + start.min(2) * 20);
    }
    assert_eq!(r.live(), original);
}
#[test]
fn confirmation_rehashes_installed_binary_and_is_transactional() {
    let r = Rig::new();
    r.run();
    let installed = r.live();
    // Replace instead of modifying a hard-linked recovery inode.
    let changed = r.dir.path().join("changed");
    std::fs::write(&changed, "wrong bytes").unwrap();
    std::fs::rename(changed, &r.agent.gate.live).unwrap();
    assert!(confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).is_err());
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::Swapped
    );
    assert!(r.timer.spec.lock().unwrap().is_some());
    std::fs::write(&r.agent.gate.live, installed).unwrap();
    assert!(confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).unwrap());
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::Confirmed
    );
    assert!(r.timer.spec.lock().unwrap().is_none());
}
#[test]
fn rollback_retries_after_crash_between_restore_and_state_commit() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    let layout = Layout::beside(&r.agent.gate.live, &r.offer.update_id).unwrap();
    r.agent
        .store
        .change(|s| s.active.as_mut().unwrap().transition(Phase::RollingBack))
        .unwrap();
    restore(
        &layout,
        &r.agent.store.read().unwrap().active.unwrap().from_sha256,
    )
    .unwrap();
    r.clock.0.store(1180, Ordering::SeqCst);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert_eq!(r.live(), original);
}
#[test]
fn failed_restart_keeps_persistent_job_and_recovery_for_retry() {
    let r = Rig::new();
    r.run();
    r.clock.0.store(1180, Ordering::SeqCst);
    r.restart.fail.store(true, Ordering::SeqCst);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .is_err()
    );
    assert_eq!(r.restart.calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        *r.restart.waits.lock().unwrap(),
        [
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(3)
        ]
    );
    assert!(
        r.agent
            .store
            .read()
            .unwrap()
            .active
            .unwrap()
            .restart_pending
    );
    let spec = r.timer.spec.lock().unwrap().clone().unwrap();
    assert!(spec.program.exists());
    r.restart.fail.store(false, Ordering::SeqCst);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert!(!spec.program.exists());
}
#[test]
fn systemd_units_are_persistent_absolute_and_injection_safe() {
    let mut s = Spec {
        update_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        program: PathBuf::from("/home/u/$HOME/.wssp-recovery-a"),
        state_dir: PathBuf::from("/home/u/${HOME}/a b%/\"q\""),
        deadline: 1_793_188_890,
    };
    let (service, timer) = systemd_units(&s).unwrap();
    assert!(
        service.contains("ExecStart=\"/home/u/$HOME/.wssp-recovery-a\" host update rollback"),
        "{service}"
    );
    assert!(
        service.contains("--state-dir \"/home/u/$${HOME}/a b%%/\\\"q\\\"\""),
        "{service}"
    );
    assert!(service.contains("Restart=on-failure\nRestartSec=60\n"));
    assert!(
        timer.contains("OnCalendar=2026-10-28 12:01:30 UTC\n"),
        "{timer}"
    );
    assert!(timer.contains("Persistent=true\nAccuracySec=1s\n"));
    s.state_dir = "relative".into();
    assert!(systemd_units(&s).is_err());
    s.state_dir = "/home/u/state\nExecStart=/bin/false".into();
    assert!(systemd_units(&s).is_err());
    s.state_dir = "/home/u/state".into();
    s.program = "/home/u/a\"b".into();
    assert!(systemd_units(&s).is_err());
    use std::os::unix::ffi::OsStringExt;
    s.program = PathBuf::from(std::ffi::OsString::from_vec(b"/home/\xff".to_vec()));
    assert!(systemd_units(&s).is_err());
}
#[test]
fn state_permissions_atomicity_and_transition_graph() {
    use std::os::unix::fs::PermissionsExt;
    let r = Rig::new();
    r.run();
    assert_eq!(
        std::fs::metadata(&r.agent.store.root)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for p in ["state.json", "lock"] {
        assert_eq!(
            std::fs::metadata(r.agent.store.root.join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let before = std::fs::read(r.agent.store.root.join("state.json")).unwrap();
    assert!(
        r.agent
            .store
            .change(|s| { s.active.as_mut().unwrap().transition(Phase::Armed) })
            .is_err()
    );
    assert_eq!(
        std::fs::read(r.agent.store.root.join("state.json")).unwrap(),
        before
    );
}
