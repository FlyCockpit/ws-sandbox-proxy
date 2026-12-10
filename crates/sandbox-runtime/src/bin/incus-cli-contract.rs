//! Live Incus CLI contract for the image store, template capture and
//! offload publish (`sandbox_runtime::cli_contract::ImageCli`).
//!
//! Shim tests pin the argv the runtime sends; only a real `incus` proves the
//! CLI accepts it (F2: `copy <instance>/<snapshot> --instance-only` passed
//! every shim test and failed every READY capture live). This runs each
//! [`ImageCli`] form, built by the same builder production uses, against a
//! real Incus: both capture copy sources, snapshot create/delete, the
//! capture VM's config edits (a `-cpu …` value included), template strip,
//! the shrink export, publish with and without an alias, image
//! export/import/delete (unified and split), and the agent wait's
//! `monitor --type=lifecycle --format=json` (its events parsed by the
//! production `parse_lifecycle_event`). It checks what the capture
//! relies on: a capture copy carries no snapshot and no profile and keeps
//! its root on the source's pool. Exit 0 needs every runnable
//! [`ImageCliForm`] to have passed at least once.
//!
//! Throwaway objects only: a project `wssp-contract-<run id>` that this run
//! created (tagged `user.wssp.contract=<run id>`; its own image store and
//! profiles) holding never-started empty VMs with a 1 GiB root. Cleanup
//! deletes only inside a project it created and whose tag it read back, and
//! counts only Incus's exact not-found answer as absence. It never starts a
//! VM and needs no root. Guest-dependent forms (`exec`, `start`,
//! `stop --force`) need a booted guest agent; `contract_for` names the live
//! flow that runs them.
//!
//! Linux only. Never runs in CI (CI compiles it). Run it on an Incus host
//! (`tar` and `qemu-img` build the split-image fixture):
//!
//! ```sh
//! cargo run -p sandbox-runtime --bin incus-cli-contract -- <storage-pool>
//! ```
//!
//! `WSSP_INCUS_BINARY` overrides the `incus` binary. Exit 0 only when every
//! runnable form passed and cleanup is proven; 1 otherwise; 2 on usage
//! errors. An interrupted run leaves its project; `docs/testing.md` has the
//! manual cleanup.

fn main() {
    std::process::exit(run());
}

#[cfg(not(target_os = "linux"))]
fn run() -> i32 {
    eprintln!("incus-cli-contract: Linux-only (Incus host)");
    2
}

#[cfg(target_os = "linux")]
fn run() -> i32 {
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    use sandbox_runtime::cli_contract::{
        CaptureSource, ImageCli, ImageCliForm, NESTING_OFF_QEMU, parse_lifecycle_event,
        printed_fingerprint,
    };
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};
    use std::process::Output;

    /// How the contract covers one form. Exhaustive on purpose (no
    /// wildcard): a new form does not compile until it is classified, and
    /// `run` fails while a `Run` form has not passed.
    #[derive(Debug, PartialEq, Eq)]
    enum Contract {
        Run,
        LiveProven(&'static str),
    }

    fn contract_for(form: ImageCliForm) -> Contract {
        match form {
            ImageCliForm::ImageImport
            | ImageCliForm::ImageImportSplit
            | ImageCliForm::ImageExport
            | ImageCliForm::ImageDelete
            | ImageCliForm::PublishAlias
            | ImageCliForm::Publish
            | ImageCliForm::SnapshotCreate
            | ImageCliForm::SnapshotDelete
            | ImageCliForm::CopySnapshot
            | ImageCliForm::CopyStoppedInstance
            | ImageCliForm::DeviceRemove
            | ImageCliForm::ConfigSet
            | ImageCliForm::ConfigUnset
            | ImageCliForm::TemplateDelete
            | ImageCliForm::DeleteForce
            | ImageCliForm::ExportInstance
            | ImageCliForm::LifecycleMonitor => Contract::Run,
            ImageCliForm::Start | ImageCliForm::StopForce | ImageCliForm::GuestExec => {
                Contract::LiveProven(
                    "needs a booted guest agent: every STOPPED capture and every sandbox create runs it",
                )
            }
        }
    }

    /// The runnable forms that have not passed.
    fn missing_forms(passed: &BTreeSet<ImageCliForm>) -> Vec<ImageCliForm> {
        ImageCliForm::ALL
            .iter()
            .copied()
            .filter(|form| contract_for(*form) == Contract::Run && !passed.contains(form))
            .collect()
    }

    const OWNER_KEY: &str = "user.wssp.contract";

    #[cfg(test)]
    thread_local! {
        static REFUSE_MONITOR_READER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static MONITOR_CHILD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    struct Ctx {
        binary: String,
        project: String,
        run_id: String,
        scratch: PathBuf,
        results: Vec<(String, Result<(), String>)>,
        passed: BTreeSet<ImageCliForm>,
    }

    impl Ctx {
        fn raw(&self, project: bool, args: &[String]) -> Result<Output, String> {
            let mut cmd = sandbox_runtime::host_child_command(
                &self.binary,
                sandbox_runtime::HostChildEnvironment::Incus,
            );
            cmd.env("LC_ALL", "C");
            if project {
                cmd.arg("--project").arg(&self.project);
            }
            cmd.args(args);
            cmd.output().map_err(|err| format!("spawn incus: {err}"))
        }

        fn raw_ok(&self, project: bool, args: &[&str]) -> Result<String, String> {
            let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
            let out = self.raw(project, &args)?;
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).into_owned())
            } else {
                Err(format!(
                    "incus {args:?} exit {}: {}",
                    out.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&out.stderr).trim()
                ))
            }
        }

        /// Run one contract form exactly as production builds it; every
        /// outcome (spawn errors too) is recorded.
        fn call(&mut self, call: ImageCli<'_>) -> Result<String, String> {
            let form = call.form();
            let argv = call.argv();
            let result = match contract_for(form) {
                Contract::LiveProven(why) => Err(format!("not run here: {why}")),
                Contract::Run => self.raw(true, &argv).and_then(|out| {
                    if out.status.success() {
                        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
                    } else {
                        Err(format!(
                            "exit {}: {}",
                            out.status.code().unwrap_or(-1),
                            String::from_utf8_lossy(&out.stderr).trim()
                        ))
                    }
                }),
            };
            if result.is_ok() {
                self.passed.insert(form);
            }
            self.record(
                format!("{} ({})", form.name(), argv.join(" ")),
                result.as_ref().map(|_| ()).map_err(Clone::clone),
            );
            result
        }

        /// `monitor --type=lifecycle --format=json` (argv from the
        /// production builder) must print, for a config edit of `SRC` in
        /// this project, a line `parse_lifecycle_event` reads as
        /// `instance-updated` on `SRC` with `project=<this project>`: the
        /// same parser and source matching the agent wait uses.
        fn lifecycle_monitor(&mut self) -> Result<(), String> {
            use std::io::BufRead;
            use std::os::unix::process::CommandExt;
            let mut cmd = sandbox_runtime::host_child_command(
                &self.binary,
                sandbox_runtime::HostChildEnvironment::Incus,
            );
            cmd.env("LC_ALL", "C")
                .arg("--project")
                .arg(&self.project)
                .args(ImageCli::LifecycleMonitor.argv())
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .process_group(0);
            let mut child = cmd.spawn().map_err(|err| format!("spawn monitor: {err}"))?;
            // Every exit below kills and waits for the monitor.
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err("monitor stdout unavailable".to_owned());
            };
            let (tx, rx) = std::sync::mpsc::channel();
            #[cfg(test)]
            MONITOR_CHILD.set(child.id());
            #[cfg(test)]
            let refused = REFUSE_MONITOR_READER.replace(false);
            #[cfg(not(test))]
            let refused = false;
            let reader = if refused {
                Err(std::io::Error::other("test reader refusal"))
            } else {
                std::thread::Builder::new().spawn(move || {
                    for line in std::io::BufReader::new(stdout).lines() {
                        let Ok(line) = line else { break };
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                })
            };
            if let Err(err) = reader {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("monitor reader thread: {err}"));
            }
            // The monitor connects asynchronously: edit until an event
            // arrives (each edit is a new lifecycle event), at most 20 s.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let mut seen = Vec::new();
            let mut result = Err("no instance-updated event for the contract VM".to_owned());
            'outer: for round in 0.. {
                if std::time::Instant::now() >= deadline {
                    break;
                }
                if let Err(err) = self.raw_ok(
                    true,
                    &[
                        "config",
                        "set",
                        "--",
                        SRC,
                        "user.wssp.contract-monitor",
                        &format!("{round}"),
                    ],
                ) {
                    result = Err(err);
                    break;
                }
                let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
                loop {
                    let line = match rx
                        .recv_timeout(until.saturating_duration_since(std::time::Instant::now()))
                    {
                        Ok(line) => line,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => break,
                        // The monitor exited: fail now with its stderr.
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 'outer,
                    };
                    if let Some(event) = parse_lifecycle_event(&line)
                        && event.instance == SRC
                        && event.action == "instance-updated"
                    {
                        result = if event.project.as_deref() == Some(self.project.as_str()) {
                            Ok(())
                        } else {
                            Err(format!("event project {:?}: {line}", event.project))
                        };
                        break 'outer;
                    }
                    if seen.len() < 4 {
                        seen.push(line);
                    }
                }
            }
            // The monitor is one `incus` process (own process group).
            let _ = child.kill();
            let status = child.wait();
            if result.is_err() {
                let mut stderr = String::new();
                if let Some(mut err) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut err, &mut stderr);
                }
                result = result.map_err(|err| {
                    format!(
                        "{err}; exit {status:?}; stderr {}; lines {seen:?}",
                        stderr.trim()
                    )
                });
            }
            result
        }

        fn record_form(&mut self, form: ImageCliForm, result: Result<(), String>) {
            if result.is_ok() {
                self.passed.insert(form);
            }
            let argv = match form {
                ImageCliForm::LifecycleMonitor => ImageCli::LifecycleMonitor.argv().join(" "),
                _ => String::new(),
            };
            self.record(format!("{} ({argv})", form.name()), result);
        }

        fn record(&mut self, name: String, result: Result<(), String>) {
            match &result {
                Ok(()) => println!("  PASS  {name}"),
                Err(err) => println!("  FAIL  {name}\n        {err}"),
            }
            self.results.push((name, result));
        }

        fn check(&mut self, name: &str, result: Result<(), String>) {
            self.record(name.to_owned(), result);
        }

        fn query(&self, path: &str) -> Result<serde_json::Value, String> {
            let sep = if path.contains('?') { '&' } else { '?' };
            let out = self.raw_ok(
                false,
                &["query", &format!("{path}{sep}project={}", self.project)],
            )?;
            serde_json::from_str(&out).map_err(|err| format!("query {path}: {err}"))
        }

        /// The capture copy is a plain instance: no profile, no snapshot,
        /// its root on the source's pool.
        fn bare_copy(&self, name: &str, pool: &str) -> Result<(), String> {
            let instance = self.query(&format!("/1.0/instances/{name}"))?;
            if instance["profiles"]
                .as_array()
                .is_none_or(|p| !p.is_empty())
            {
                return Err(format!("profiles: {}", instance["profiles"]));
            }
            let root = &instance["devices"]["root"];
            if root["pool"].as_str() != Some(pool) || root["path"].as_str() != Some("/") {
                return Err(format!("root device: {root}"));
            }
            let snapshots = self.query(&format!("/1.0/instances/{name}/snapshots"))?;
            match snapshots.as_array() {
                Some(list) if list.is_empty() => Ok(()),
                _ => Err(format!("snapshots: {snapshots}")),
            }
        }

        fn config_value(&self, instance: &str, key: &str) -> Result<String, String> {
            Ok(self
                .raw_ok(true, &["config", "get", "--", instance, key])?
                .trim_end_matches('\n')
                .to_owned())
        }

        fn image_delete(&mut self, fingerprint: &str) {
            let _ = self.call(ImageCli::ImageDelete {
                fingerprint_hex: fingerprint.trim_start_matches("sha256:"),
            });
        }

        /// `Ok(true)` present, `Ok(false)` only on Incus's exact not-found
        /// answer, `Err` for anything else (never absence evidence).
        fn project_present(&self) -> Result<bool, String> {
            let args = [
                "project".to_owned(),
                "show".to_owned(),
                self.project.clone(),
            ];
            let out = self.raw(false, &args)?;
            let stderr = String::from_utf8_lossy(&out.stderr);
            if out.status.success() {
                Ok(true)
            } else if stderr.trim() == "Error: Project not found" {
                Ok(false)
            } else {
                Err(format!("project show: {}", stderr.trim()))
            }
        }
    }

    fn random_run_id() -> Result<String, String> {
        let mut bytes = [0u8; 6];
        getrandom::fill(&mut bytes).map_err(|err| format!("OS CSPRNG: {err}"))?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    fn valid_pool(pool: &str) -> bool {
        !pool.is_empty()
            && pool.len() <= 63
            && !pool.starts_with('-')
            && pool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }

    pub fn run() -> i32 {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let [pool] = args.as_slice() else {
            eprintln!("usage: incus-cli-contract <storage-pool>");
            return 2;
        };
        if !valid_pool(pool) {
            eprintln!("incus-cli-contract: invalid storage pool name");
            return 2;
        }
        let run_id = match random_run_id() {
            Ok(id) => id,
            Err(err) => {
                eprintln!("incus-cli-contract: {err}");
                return 2;
            }
        };
        let scratch = std::env::temp_dir().join(format!("wssp-cli-contract-{run_id}"));
        if let Err(err) = std::fs::create_dir(&scratch) {
            eprintln!("incus-cli-contract: scratch dir: {err}");
            return 2;
        }
        let mut ctx = Ctx {
            binary: std::env::var("WSSP_INCUS_BINARY").unwrap_or_else(|_| "incus".to_owned()),
            project: format!("wssp-contract-{run_id}"),
            run_id,
            scratch,
            results: Vec::new(),
            passed: BTreeSet::new(),
        };
        println!(
            "incus-cli-contract run {}: project {} pool {pool}",
            ctx.run_id, ctx.project
        );
        match ctx.raw_ok(false, &["version"]) {
            Ok(version) => println!("{}", version.trim()),
            Err(err) => ctx.check("incus version", Err(err)),
        }
        // Owned only when this run's create succeeded: Incus refuses an
        // existing name, so nothing that predates the run is ever swept.
        let owner = format!("{OWNER_KEY}={}", ctx.run_id);
        // Its own image store and profiles, explicitly: with
        // `features.images=false` the project's image list is `default`'s.
        let created = ctx.raw_ok(
            false,
            &[
                "project",
                "create",
                &ctx.project,
                "--config",
                &owner,
                "--config",
                "features.images=true",
                "--config",
                "features.profiles=true",
            ],
        );
        let cleaned = match created {
            Ok(_) => {
                if let Err(err) = cases(&mut ctx, pool) {
                    ctx.check("setup", Err(err));
                }
                cleanup(&mut ctx)
            }
            Err(err) => {
                ctx.check("project create", Err(err));
                true
            }
        };
        let _ = std::fs::remove_dir_all(&ctx.scratch);
        for form in missing_forms(&ctx.passed) {
            ctx.check(
                &format!("coverage: {} passed against this Incus", form.name()),
                Err("never passed".to_owned()),
            );
        }
        let failed = ctx.results.iter().filter(|(_, r)| r.is_err()).count();
        println!(
            "{} passed, {failed} failed; forms passed: {}",
            ctx.results.len() - failed,
            ctx.passed
                .iter()
                .map(|form| form.name())
                .collect::<Vec<_>>()
                .join(", ")
        );
        i32::from(failed > 0 || !cleaned)
    }

    const SRC: &str = "wssp-contract-src";
    const SNAP: &str = "wssp-cap-contract";
    const CAP_SNAP: &str = "wssp-cap-from-snapshot";
    const CAP_STOPPED: &str = "wssp-cap-from-stopped";
    const TEMPLATE: &str = "hostname.tpl";
    const USER_KEY: &str = "user.flycockpit.sandbox_id";

    fn cases(ctx: &mut Ctx, pool: &str) -> Result<(), String> {
        // Setup (plain CLI, not part of the contract): an empty VM shaped
        // like a sandbox root as far as the capture sees it: a profile (the
        // project's own empty `default`), its own root disk on `pool`, a
        // NIC, a wssp user key and an Incus template.
        ctx.raw_ok(
            true,
            &[
                "init",
                SRC,
                "--empty",
                "--vm",
                "--profile",
                "default",
                "--storage",
                pool,
                "--device",
                "root,size=1GiB",
            ],
        )?;
        ctx.raw_ok(
            true,
            &["config", "device", "add", SRC, "eth0", "nic", "nictype=p2p"],
        )?;
        ctx.raw_ok(true, &["config", "set", "--", SRC, USER_KEY, "contract"])?;
        ctx.raw_ok(true, &["config", "template", "create", "--", SRC, TEMPLATE])?;

        // The agent wait's wake-up hint: the production argv in this
        // (non-default) project, and the production parser on a real event.
        let monitor = ctx.lifecycle_monitor();
        ctx.record_form(ImageCliForm::LifecycleMonitor, monitor);

        // READY capture: snapshot, then copy the snapshot.
        ctx.call(ImageCli::SnapshotCreate {
            instance: SRC,
            snapshot: SNAP,
        })?;
        let from_snapshot = ctx.call(ImageCli::CaptureCopy {
            source: CaptureSource::Snapshot {
                instance: SRC,
                snapshot: SNAP,
            },
            target: CAP_SNAP,
        });
        if from_snapshot.is_ok() {
            let bare = ctx.bare_copy(CAP_SNAP, pool);
            ctx.check(
                "snapshot copy: no snapshot, no profile, root on the pool",
                bare,
            );
        }
        // STOPPED capture: the source now has a snapshot the copy must drop.
        ctx.call(ImageCli::CaptureCopy {
            source: CaptureSource::StoppedInstance { instance: SRC },
            target: CAP_STOPPED,
        })?;
        let bare = ctx.bare_copy(CAP_STOPPED, pool);
        ctx.check(
            "stopped copy: no snapshot, no profile, root on the pool",
            bare,
        );

        // The capture VM's edits.
        let vm = CAP_STOPPED;
        let _ = ctx.call(ImageCli::DeviceRemove {
            instance: vm,
            device: "eth0",
        });
        let _ = ctx.call(ImageCli::ConfigUnset {
            instance: vm,
            key: USER_KEY,
        });
        for (key, value) in [
            ("limits.cpu", "1"),
            ("limits.memory", "1024MiB"),
            ("raw.qemu", NESTING_OFF_QEMU),
            ("security.nesting", "false"),
        ] {
            if ctx
                .call(ImageCli::ConfigSet {
                    instance: vm,
                    key,
                    value,
                })
                .is_ok()
            {
                let stored = ctx.config_value(vm, key).and_then(|stored| {
                    (stored == value)
                        .then_some(())
                        .ok_or_else(|| format!("{key} = {stored:?}"))
                });
                ctx.check(&format!("config set stores {key} verbatim"), stored);
            }
        }
        for key in ["raw.qemu", "security.nesting"] {
            let _ = ctx.call(ImageCli::ConfigUnset { instance: vm, key });
        }
        if ctx
            .call(ImageCli::TemplateDelete {
                instance: vm,
                file: TEMPLATE,
            })
            .is_ok()
        {
            let left = ctx
                .query(&format!("/1.0/instances/{vm}/metadata/templates"))
                .and_then(|list| match list.as_array() {
                    Some(list) if list.is_empty() => Ok(()),
                    _ => Err(format!("templates left: {list}")),
                });
            ctx.check("template delete leaves no template", left);
        }

        // Shrink input: the stopped copy as one backup file.
        let backup = ctx.scratch.join("capture.tar.gz");
        let backup_path = utf8(&backup)?;
        if ctx
            .call(ImageCli::ExportInstance {
                instance: vm,
                file: &backup_path,
            })
            .is_ok()
        {
            let written = non_empty_file(&backup);
            ctx.check("export writes the named backup file", written);
        }

        // Publish, export, delete, import the export again, delete.
        let published = ctx.call(ImageCli::Publish { instance: vm })?;
        let fingerprint = printed_fingerprint(&published)
            .ok_or_else(|| format!("publish printed no fingerprint: {published:?}"))?;
        let export_dir = ctx.scratch.join("export");
        std::fs::create_dir(&export_dir).map_err(|err| format!("export dir: {err}"))?;
        let export_dir_path = utf8(&export_dir)?;
        let exported = ctx
            .call(ImageCli::ImageExport {
                fingerprint_hex: fingerprint.trim_start_matches("sha256:"),
                dir: &export_dir_path,
            })
            .map(|_| single_file(&export_dir));
        ctx.image_delete(&fingerprint);
        if let Ok(file) = exported {
            let file = file.and_then(|file| utf8(&file));
            ctx.check(
                "image export writes one unified file",
                file.as_ref().map(|_| ()).map_err(Clone::clone),
            );
            if let Ok(file) = file
                && let Ok(out) = ctx.call(ImageCli::ImageImport { file: &file })
            {
                let same = match printed_fingerprint(&out) {
                    Some(imported) if imported == fingerprint => Ok(()),
                    other => Err(format!("import printed {other:?}, published {fingerprint}")),
                };
                ctx.check("import prints the published fingerprint", same);
                ctx.image_delete(&fingerprint);
            }
        }

        // Offload publish (alias) of the snapshot copy.
        if from_snapshot.is_ok() {
            let alias = format!("wssp-off-contract-{}", ctx.run_id);
            if let Ok(out) = ctx.call(ImageCli::PublishAlias {
                instance: CAP_SNAP,
                alias: &alias,
            }) {
                match printed_fingerprint(&out) {
                    Some(fingerprint) => ctx.image_delete(&fingerprint),
                    None => ctx.check("publish --alias prints a fingerprint", Err(out)),
                }
            }
        }

        // A split image (metadata tarball + qcow2 disk).
        match split_image(&ctx.scratch) {
            Ok((meta, disk)) => {
                let (meta, disk) = (utf8(&meta)?, utf8(&disk)?);
                if let Ok(out) = ctx.call(ImageCli::ImageImportSplit {
                    meta: &meta,
                    disk: &disk,
                }) {
                    match printed_fingerprint(&out) {
                        Some(fingerprint) => ctx.image_delete(&fingerprint),
                        None => ctx.check("split import prints a fingerprint", Err(out)),
                    }
                }
            }
            Err(err) => ctx.check("split image fixture (needs tar and qemu-img)", Err(err)),
        }

        // Capture cleanup order: the VMs, then the snapshot.
        for instance in [CAP_SNAP, CAP_STOPPED] {
            if from_snapshot.is_ok() || instance == CAP_STOPPED {
                let _ = ctx.call(ImageCli::DeleteForce { instance });
            }
        }
        let _ = ctx.call(ImageCli::SnapshotDelete {
            instance: SRC,
            snapshot: SNAP,
        });
        Ok(())
    }

    fn utf8(path: &Path) -> Result<String, String> {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| "scratch path is not UTF-8".to_owned())
    }

    fn non_empty_file(path: &Path) -> Result<(), String> {
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(()),
            Ok(meta) => Err(format!("{} bytes, file: {}", meta.len(), meta.is_file())),
            Err(err) => Err(err.to_string()),
        }
    }

    fn single_file(dir: &Path) -> Result<PathBuf, String> {
        let files: Vec<PathBuf> = std::fs::read_dir(dir)
            .map_err(|err| err.to_string())?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| path.is_file())
            .collect();
        match files.as_slice() {
            [file] => Ok(file.clone()),
            other => Err(format!("image export wrote {} files", other.len())),
        }
    }

    /// `metadata.tar.gz` + an empty 64 MiB qcow2 `rootfs.img`.
    fn split_image(scratch: &Path) -> Result<(PathBuf, PathBuf), String> {
        let dir = scratch.join("split");
        std::fs::create_dir(&dir).map_err(|err| err.to_string())?;
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            other => return Err(format!("unsupported architecture {other}")),
        };
        std::fs::write(
            dir.join("metadata.yaml"),
            format!(
                "architecture: {arch}\ncreation_date: 1765000000\nproperties:\n  description: wssp cli contract\n"
            ),
        )
        .map_err(|err| err.to_string())?;
        let status = |program: &str, args: &[&str]| -> Result<(), String> {
            let out = sandbox_runtime::host_child_command(
                program,
                sandbox_runtime::HostChildEnvironment::PathOnly,
            )
            .args(args)
            .current_dir(&dir)
            .output()
            .map_err(|err| format!("{program}: {err}"))?;
            out.status.success().then_some(()).ok_or_else(|| {
                format!("{program}: {}", String::from_utf8_lossy(&out.stderr).trim())
            })
        };
        status("tar", &["-czf", "metadata.tar.gz", "metadata.yaml"])?;
        status(
            "qemu-img",
            &["create", "-q", "-f", "qcow2", "rootfs.img", "64M"],
        )?;
        Ok((dir.join("metadata.tar.gz"), dir.join("rootfs.img")))
    }

    /// Remove every object of the project this run created, then the
    /// project. Only after the owner tag reads back as this run's id; only
    /// Incus's exact not-found answer proves it gone. `false` = objects may
    /// remain (the manual cleanup in `docs/testing.md` applies).
    fn cleanup(ctx: &mut Ctx) -> bool {
        let result = cleanup_owned(ctx);
        let ok = result.is_ok();
        ctx.check(
            "cleanup: this run's project and every object in it removed",
            result,
        );
        ok
    }

    fn cleanup_owned(ctx: &Ctx) -> Result<(), String> {
        let tag = ctx.raw_ok(false, &["project", "get", &ctx.project, OWNER_KEY])?;
        if tag.trim() != ctx.run_id {
            return Err(format!("owner tag {:?} is not this run's", tag.trim()));
        }
        // Its image list must be its own before any image is deleted.
        let images = ctx.raw_ok(false, &["project", "get", &ctx.project, "features.images"])?;
        if images.trim() != "true" {
            return Err(format!("features.images is {:?}", images.trim()));
        }
        let names = |list: serde_json::Value| -> Result<Vec<String>, String> {
            list.as_array()
                .ok_or_else(|| format!("not a list: {list}"))?
                .iter()
                .map(|url| {
                    let url = url.as_str().ok_or("not a URL")?;
                    let last = url.rsplit('/').next().unwrap_or_default();
                    let name = last.split('?').next().unwrap_or_default();
                    (!name.is_empty() && !name.starts_with('-'))
                        .then(|| name.to_owned())
                        .ok_or_else(|| format!("bad URL {url}"))
                })
                .collect()
        };
        let mut errors = Vec::new();
        // The copies first: a copy may be a clone of the source's snapshot.
        let mut instances = names(ctx.query("/1.0/instances")?)?;
        instances.sort_by_key(|name| *name == SRC);
        for name in instances {
            if let Err(err) = ctx.raw_ok(true, &["delete", &name, "--force"]) {
                errors.push(err);
            }
        }
        for hex in names(ctx.query("/1.0/images")?)? {
            if let Err(err) = ctx.raw_ok(true, &["image", "delete", &hex]) {
                errors.push(err);
            }
        }
        if let Err(err) = ctx.raw_ok(false, &["project", "delete", &ctx.project]) {
            errors.push(err);
        }
        // A lost delete answer followed by proven absence is still clean.
        match ctx.project_present()? {
            false => Ok(()),
            true => Err(format!("project still present: {}", errors.join("; "))),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{Contract, ImageCliForm, contract_for, missing_forms};

        #[test]
        fn monitor_reader_refusal_kills_and_reaps_before_return() {
            use std::os::unix::fs::PermissionsExt;
            let scratch =
                std::env::temp_dir().join(format!("wssp-contract-reader-{}", std::process::id()));
            std::fs::create_dir_all(&scratch).unwrap();
            let binary = scratch.join("incus");
            // exec avoids leaving a descendant when contract kills its child.
            std::fs::write(&binary, "#!/bin/sh\ntrap '' TERM\nexec sleep 60\n").unwrap();
            std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut ctx = super::Ctx {
                binary: binary.to_str().unwrap().to_owned(),
                project: "test".into(),
                run_id: "test".into(),
                scratch: scratch.clone(),
                results: Vec::new(),
                passed: Default::default(),
            };
            super::REFUSE_MONITOR_READER.set(true);
            let start = std::time::Instant::now();
            let error = ctx.lifecycle_monitor().unwrap_err();
            assert!(error.contains("monitor reader thread"), "{error}");
            assert!(start.elapsed() < std::time::Duration::from_secs(1));
            let pid = super::MONITOR_CHILD.get();
            assert!(pid > 1);
            assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
            std::fs::remove_file(binary).unwrap();
            std::fs::remove_dir(scratch).unwrap();
        }

        #[test]
        fn pool_names_are_plain_identifiers() {
            assert!(super::valid_pool("wssp-btrfs"));
            for bad in ["", "-x", "a b", "a/b"] {
                assert!(!super::valid_pool(bad), "{bad}");
            }
        }

        #[test]
        fn every_runnable_form_must_pass() {
            let runnable: Vec<_> = ImageCliForm::ALL
                .iter()
                .copied()
                .filter(|form| contract_for(*form) == Contract::Run)
                .collect();
            assert_eq!(missing_forms(&Default::default()), runnable);
            let all: std::collections::BTreeSet<_> = runnable.iter().copied().collect();
            assert!(missing_forms(&all).is_empty());
            // Omitting any one runnable form fails the run on exactly it.
            for form in &runnable {
                let mut passed = all.clone();
                passed.remove(form);
                assert_eq!(missing_forms(&passed), [*form]);
            }
            // Only the guest-dependent forms are left to live flows.
            let live: Vec<_> = ImageCliForm::ALL
                .iter()
                .copied()
                .filter(|form| contract_for(*form) != Contract::Run)
                .collect();
            assert_eq!(
                live,
                [
                    ImageCliForm::Start,
                    ImageCliForm::StopForce,
                    ImageCliForm::GuestExec
                ]
            );
        }
    }
}
