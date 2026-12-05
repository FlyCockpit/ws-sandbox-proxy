use super::{gate, install::*, test_support::Rig};
use sandbox_protocol::UpdateReason;
use std::sync::atomic::Ordering;

#[test]
fn pinned_local_origin_supplies_both_urls() {
    let r = Rig::new();
    std::fs::write(
        &r.agent.gate.config,
        "update_release_base = \"https://releases.example/pinned\"\n",
    )
    .unwrap();
    r.run();
    assert_eq!(
        *r.fetch.urls.lock().unwrap(),
        vec![
            "https://releases.example/pinned/v2.0.0/sha256.sum",
            "https://releases.example/pinned/v2.0.0/wssp-x86_64-unknown-linux-musl.tar.xz"
        ]
    );
}
#[test]
fn checksum_mismatch_never_stages_or_replaces_any_binary() {
    for corrupt_archive in [false, true] {
        let r = Rig::new();
        let original = r.live();
        if corrupt_archive {
            *r.fetch.archive.lock().unwrap() = b"corrupt archive".to_vec();
        } else {
            *r.fetch.manifest.lock().unwrap() =
                format!("{}  wssp-{}.tar.xz\n", "0".repeat(64), r.agent.gate.target);
        }
        assert_eq!(
            r.agent.run_offer(&r.offer).unwrap_err().0,
            UpdateReason::ChecksumMismatch
        );
        assert_eq!(r.live(), original);
        for name in [
            "wssp.new",
            "wssp.prev",
            ".wssp-recovery-AAAAAAAAAAAAAAAAAAAAAA",
            ".wssp-update-AAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(!r.dir.path().join(name).exists(), "{name}");
        }
        assert_eq!(r.timer.arms.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn manifest_requires_one_exact_well_formed_entry() {
    let hash = "a".repeat(64);
    let target = "test-linux";
    let good = format!("{hash}  wssp-{target}.tar.xz\n");
    assert!(manifest_matches(&good, target, &hash));
    assert!(manifest_matches(&good.replace("  ", " *"), target, &hash));
    for bad in [
        String::new(),
        format!("{good}{good}"),
        good.replace("wssp-", "./wssp-"),
        good.replace("  ", " "),
        format!("garbage\n{good}"),
        good.replace('a', "A"),
        good.replace("tar.xz", "tar.xz.extra"),
    ] {
        assert!(!manifest_matches(&bad, target, &hash), "{bad}");
    }
}
#[test]
fn opt_out_is_reread_after_fetch_and_immediately_before_swap() {
    for step in ["before", "download", "drain", "arm"] {
        let r = Rig::new();
        let original = r.live();
        let config = r.agent.gate.config.clone();
        let hook: Box<dyn Fn() + Send + Sync> =
            Box::new(move || std::fs::write(&config, "remote_updates = \"off\"\n").unwrap());
        match step {
            "before" => r.off(),
            "download" => *r.fetch.hook.lock().unwrap() = Some(hook),
            "drain" => *r.drain.hook.lock().unwrap() = Some(hook),
            "arm" => *r.timer.hook.lock().unwrap() = Some(hook),
            _ => unreachable!(),
        }
        assert_eq!(
            r.agent.run_offer(&r.offer).unwrap_err().0,
            UpdateReason::OptedOut,
            "{step}"
        );
        assert_eq!(r.live(), original, "{step}");
        assert!(!r.drain.restarted.load(Ordering::SeqCst));
    }
}
#[test]
fn prerelease_downgrade_same_version_and_managed_installs_are_refused() {
    assert_eq!(
        gate::newer("1.0.0", "1.0.0"),
        Err(UpdateReason::AlreadyCurrent)
    );
    assert_eq!(
        gate::newer("1.0.0-rc.1", "1.0.0"),
        Err(UpdateReason::Downgrade)
    );
    assert!(gate::newer("1.0.0", "1.0.0-rc.1").is_ok());
    use sandbox_protocol::UpdateMethod;
    for (p, m) in [
        ("/home/u/.cargo/bin/wssp", UpdateMethod::Cargo),
        (
            "/home/linuxbrew/.linuxbrew/bin/wssp",
            UpdateMethod::Homebrew,
        ),
        ("/opt/Cellar/wssp/1/bin/wssp", UpdateMethod::Homebrew),
    ] {
        assert_eq!(gate::method(std::path::Path::new(p), true, None), m);
    }
    assert!(gate::under_service(
        true,
        "0::/user.slice/wssp-host.service"
    ));
    assert!(!gate::under_service(
        false,
        "0::/user.slice/wssp-host.service"
    ));
    assert!(!gate::under_service(true, "0::/wssp-host.service-evil"));
}
#[test]
fn url_rules_and_layout_reject_server_controlled_paths() {
    for s in [
        "https://github.com/releases",
        "http://localhost:1234/r",
        "http://127.0.0.1/r",
        "http://[::1]/r",
    ] {
        assert!(gate::release_base(s).is_ok(), "{s}");
    }
    for s in [
        "http://example.com/r",
        "file:///etc/passwd",
        "https://u:p@example.com/r",
        "https://example.com/r?token=x",
        "https://example.com/#frag",
    ] {
        assert!(gate::release_base(s).is_err(), "{s}");
    }
    assert!(
        Layout::beside(
            std::path::Path::new("relative/wssp"),
            "AAAAAAAAAAAAAAAAAAAAAA"
        )
        .is_err()
    );
    assert!(Layout::beside(std::path::Path::new("/bin/wssp"), "../../escape").is_err());
}
#[test]
fn loopback_downloader_enforces_caps_and_redirect_limit() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    for (redirect, cap) in [(false, 4), (true, 1024)] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut requests = 0;
            loop {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if !matches!(
                            stopped.recv_timeout(std::time::Duration::from_millis(10)),
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                        ) {
                            break;
                        }
                        continue;
                    }
                    Err(e) => panic!("accepting download request: {e}"),
                };
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut buf = [0; 4096];
                assert!(stream.read(&mut buf).unwrap() > 0);
                let response = if redirect {
                    "HTTP/1.1 302 Found\r\nLocation: /again\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n12345678"
                };
                stream.write_all(response.as_bytes()).unwrap();
                requests += 1;
            }
            requests
        });
        let dir = tempfile::tempdir().unwrap();
        let result = HttpDownloader.fetch(
            &format!("http://{addr}/release"),
            &dir.path().join("download"),
            cap,
        );
        stop.send(()).unwrap();
        let requests = server.join().unwrap();
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains(if redirect {
                "too many update redirects"
            } else {
                "size cap"
            }),
            "{error}"
        );
        assert_eq!(requests, if redirect { 6 } else { 1 });
    }
}
#[test]
fn arming_precedes_swap_and_recovery_is_byte_identical() {
    let r = Rig::new();
    let live = r.agent.gate.live.clone();
    let original = r.live();
    let copy = original.clone();
    *r.timer.hook.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(std::fs::read(&live).unwrap(), copy);
    }));
    r.run();
    assert_ne!(r.live(), original);
    let spec = r.timer.spec.lock().unwrap().clone().unwrap();
    assert_eq!(std::fs::read(&spec.program).unwrap(), original);
    assert!(spec.program.parent() == r.agent.gate.live.parent());
    assert!(r.drain.restarted.load(Ordering::SeqCst));
}

#[test]
fn extraction_never_exposes_a_writable_executable_to_other_daemon_forks() {
    let r = Rig::new();
    let archive = r.dir.path().join("probe.tar.xz");
    std::fs::write(&archive, &*r.fetch.archive.lock().unwrap()).unwrap();
    let binary = r.dir.path().join("probe-wssp");
    extract_observed(&archive, &binary, &r.agent.gate.target, || {
        // This runs after tar starts, while the old implementation still held
        // its output writer. A fork on another daemon thread inherits these
        // same descriptors even when they have CLOEXEC set.
        for fd in std::fs::read_dir("/proc/self/fd").unwrap() {
            let fd = fd.unwrap();
            if std::fs::read_link(fd.path()).is_ok_and(|p| p == binary) {
                let info = std::fs::read_to_string(
                    std::path::Path::new("/proc/self/fdinfo").join(fd.file_name()),
                )
                .unwrap();
                let flags = info
                    .lines()
                    .find_map(|line| line.strip_prefix("flags:\t"))
                    .unwrap();
                let flags = u32::from_str_radix(flags, 8).unwrap();
                assert_eq!(flags & 3, 0, "daemon holds executable writer: {info}");
            }
        }
    })
    .unwrap();
    probe_version(&binary, &r.offer.version).unwrap();
}

#[test]
fn executable_copy_is_exact_and_refuses_existing_files_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let r = Rig::new();
    let source = r
        .dir
        .path()
        .join(format!("wssp-{}/wssp", r.agent.gate.target));
    let dest = r.dir.path().join("copy with 'quotes' $and; spaces");
    copy_new(&source, &dest).unwrap();
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        std::fs::read(&source).unwrap()
    );
    assert_eq!(
        std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
        0o755
    );
    probe_version(&dest, &r.offer.version).unwrap();
    assert!(copy_new(&r.agent.gate.live, &dest).is_err());
    let link = r.dir.path().join("link");
    symlink(&dest, &link).unwrap();
    assert!(copy_new(&r.agent.gate.live, &link).is_err());
    assert_eq!(
        std::fs::read(&dest).unwrap(),
        std::fs::read(&source).unwrap()
    );
}

#[test]
fn redirects_never_downgrade_https_or_leave_loopback_over_http() {
    let secure = url::Url::parse("https://releases.example/v2.0.0/archive").unwrap();
    assert!(redirect_target(&secure, "http://127.0.0.1/archive", 0).is_err());
    assert!(redirect_target(&secure, "https://cdn.example/archive", 4).is_ok());
    assert!(redirect_target(&secure, "https://cdn.example/archive", 5).is_err());
    let local = url::Url::parse("http://localhost:8080/archive").unwrap();
    assert!(redirect_target(&local, "http://evil.example/archive", 0).is_err());
    assert!(redirect_target(&local, "http://127.0.0.1:8080/archive", 0).is_ok());
}

#[test]
fn wrong_version_and_symlink_archive_member_are_never_staged() {
    use std::os::unix::fs::symlink;
    for symlink_member in [false, true] {
        let r = Rig::new();
        let original = r.live();
        if symlink_member {
            let member = r
                .dir
                .path()
                .join(format!("wssp-{}/wssp", r.agent.gate.target));
            std::fs::remove_file(&member).unwrap();
            symlink("/bin/false", &member).unwrap();
            let archive = r.dir.path().join("link.tar.xz");
            assert!(
                std::process::Command::new("tar")
                    .arg("-cJf")
                    .arg(&archive)
                    .arg("-C")
                    .arg(r.dir.path())
                    .arg(format!("wssp-{}", r.agent.gate.target))
                    .status()
                    .unwrap()
                    .success()
            );
            let mut offer = r.offer.clone();
            offer.sha256 = sha256_file(&archive).unwrap();
            *r.fetch.manifest.lock().unwrap() =
                format!("{}  wssp-{}.tar.xz\n", offer.sha256, r.agent.gate.target);
            *r.fetch.archive.lock().unwrap() = std::fs::read(archive).unwrap();
            assert!(r.agent.run_offer(&offer).is_err());
        } else {
            let mut offer = r.offer.clone();
            offer.version = "2.1.0".into();
            assert_eq!(
                r.agent.run_offer(&offer).unwrap_err().0,
                UpdateReason::VersionMismatch
            );
        }
        assert_eq!(r.live(), original);
        assert!(!r.dir.path().join("wssp.new").exists());
    }
}
