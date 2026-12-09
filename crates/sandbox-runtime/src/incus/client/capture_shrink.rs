//! Shrink a disposable copy of the stopped, already scrubbed Incus root.
//! Libguestfs attaches it to a separate, trusted, networkless appliance.

use super::*;
use crate::capture::CaptureShrink;
use crate::host_child::{Environment, command};
use std::path::PathBuf;

const GIB: u64 = 1 << 30;
const GPT_TAIL: u64 = 1 << 20;
const HELPER: &str = include_str!("capture-shrink.py");

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Disk {
    disk_bytes: u64,
    partition_start: u64,
    partition_bytes: u64,
    filesystem_bytes: u64,
    used_bytes: u64,
    minimum_bytes: u64,
    sector_bytes: u64,
    block_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
struct Plan {
    disk_gib: u32,
    filesystem_bytes: u64,
    partition_end_sector: u64,
}

impl Disk {
    fn plan(&self, source_gib: u32) -> Result<Option<Plan>, RuntimeError> {
        let invalid = || refused("invalid disk geometry");
        let source_bytes = u64::from(source_gib) * GIB;
        if !(1..=2048).contains(&source_gib)
            || !matches!(self.sector_bytes, 512 | 4096)
            || !matches!(self.block_bytes, 1024 | 2048 | 4096 | 65536)
            || self.disk_bytes != source_bytes
            || self.partition_start < GPT_TAIL
            || !self.partition_start.is_multiple_of(self.sector_bytes)
            || !self.partition_bytes.is_multiple_of(self.sector_bytes)
            || self
                .partition_start
                .checked_add(self.partition_bytes)
                .ok_or_else(invalid)?
                >= self.disk_bytes
            || self.used_bytes == 0
            || self.used_bytes > self.filesystem_bytes
            || self.minimum_bytes == 0
            || self.minimum_bytes > self.filesystem_bytes
            || self.filesystem_bytes > self.partition_bytes
        {
            return Err(invalid());
        }
        let headroom = self.used_bytes.div_ceil(4).max(4 * GIB);
        let filesystem_bytes = (self.used_bytes + headroom)
            .max(self.minimum_bytes)
            .div_ceil(self.block_bytes)
            * self.block_bytes;
        let disk_gib = (self.partition_start + filesystem_bytes + GPT_TAIL).div_ceil(GIB);
        if disk_gib >= u64::from(source_gib) {
            return Ok(None);
        }
        let partition_end = disk_gib * GIB - GPT_TAIL;
        // Keep the root's start fixed and never grow its partition. This
        // also covers sources that already have unused space past the root.
        let partition_end = partition_end.min(self.partition_start + self.partition_bytes);
        Ok(Some(Plan {
            disk_gib: u32::try_from(disk_gib).map_err(|_| invalid())?,
            filesystem_bytes: self.filesystem_bytes.min(filesystem_bytes),
            partition_end_sector: partition_end / self.sector_bytes - 1,
        }))
    }
}

fn refused(message: &'static str) -> RuntimeError {
    RuntimeError::new(SandboxErrorCode::CaptureFailed, message)
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) struct PreparedCapture {
    scratch: Scratch,
    disk_gib: u32,
}

impl IncusClient {
    fn capture_tool(
        &self,
        program: &str,
        args: &[&str],
        staging: &Path,
        step: &'static str,
    ) -> Result<Output, RuntimeError> {
        let mut child = command(program, Environment::PathOnly);
        child
            .args(args)
            .current_dir(staging)
            .env("LC_ALL", "C")
            .env("LIBGUESTFS_BACKEND_SETTINGS", "force_kvm")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let out = run_process_cancellable_with_stdin(
            child,
            None,
            IMAGE_IO_TIMEOUT,
            self.host_permit(),
            false,
            Some(&self.host_children),
        )
        .map_err(|_| refused(step))?;
        if !out.status.success() {
            return Err(refused(step));
        }
        Ok(out)
    }

    fn capture_appliance(
        &self,
        args: &[&str],
        staging: &Path,
        step: &'static str,
    ) -> Result<Output, RuntimeError> {
        let mut argv = vec!["-I", "-B", "-c", HELPER];
        argv.extend(args);
        self.capture_tool("/usr/bin/python3", &argv, staging, step)
    }

    pub(super) fn prepare_shrunk_capture(
        &self,
        vm: &str,
        instance: &serde_json::Value,
        request: &CaptureShrink,
    ) -> Result<Option<PreparedCapture>, RuntimeError> {
        let arch = instance["architecture"]
            .as_str()
            .filter(|arch| matches!(*arch, "x86_64" | "aarch64"))
            .ok_or_else(|| refused("unsupported capture architecture"))?;
        let path = request.staging.join("disk");
        std::fs::create_dir(&path)
            .map_err(|_| refused("could not create shrink scratch directory"))?;
        let scratch = Scratch(path);
        let staging = &scratch.0;
        self.capture_appliance(&["available"], staging, "libguestfs appliance unavailable")?;
        let backup = staging.join("capture.tar.gz");
        let backup_path = backup
            .to_str()
            .ok_or_else(|| refused("invalid staging path"))?;
        crate::guard::probe::refuse_shared_incus_server(self.guard_probe.as_ref())?;
        let result = self.image_run(
            &[
                "export",
                vm,
                backup_path,
                "--instance-only",
                "--compression=gzip",
            ],
            IMAGE_IO_TIMEOUT,
        )?;
        if result.exit_code != 0 {
            return Err(refused("capture disk export failed"));
        }
        let source_bytes = (u64::from(request.source_disk_gib) * GIB).to_string();
        let observed = self.capture_appliance(
            &["inspect", &source_bytes, arch],
            staging,
            "capture disk inspection failed",
        )?;
        let disk: Disk = serde_json::from_slice(&observed.stdout)
            .map_err(|_| refused("invalid capture disk inspection"))?;
        let Some(plan) = disk.plan(request.source_disk_gib)? else {
            return Ok(None);
        };
        let disk_bytes = (u64::from(plan.disk_gib) * GIB).to_string();
        self.capture_appliance(
            &[
                "resize",
                &disk_bytes,
                &plan.filesystem_bytes.to_string(),
                &plan.partition_end_sector.to_string(),
            ],
            staging,
            "capture filesystem or partition resize failed",
        )?;
        self.capture_tool(
            "qemu-img",
            &[
                "convert",
                "-f",
                "raw",
                "-O",
                "qcow2",
                "-c",
                "disk.raw",
                "rootfs.img",
            ],
            staging,
            "capture disk conversion failed",
        )?;
        self.capture_tool(
            "qemu-img",
            &["check", "-f", "qcow2", "rootfs.img"],
            staging,
            "capture qcow2 check failed",
        )?;
        self.capture_appliance(
            &["verify", &disk_bytes],
            staging,
            "capture filesystem check failed",
        )?;
        Ok(Some(PreparedCapture {
            scratch,
            disk_gib: plan.disk_gib,
        }))
    }

    pub(super) fn import_shrunk_capture(
        &self,
        prepared: PreparedCapture,
    ) -> Result<(crate::ResolvedHostImage, u32), RuntimeError> {
        let image = prepared.scratch.0.join("image.tar");
        let deadline = Instant::now() + IMAGE_IO_TIMEOUT;
        crate::image_validate::validate_capture_image(&image, &|| {
            Instant::now() < deadline && !self.host_children.is_closed() && !self.io_cancelled()
        })?;
        crate::guard::probe::refuse_shared_incus_server(self.guard_probe.as_ref())?;
        let fingerprint = self.import_validated_image(&image)?;
        let resolved = self.resolve_image_ref(&fingerprint)?;
        Ok((resolved, prepared.disk_gib))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk(used_bytes: u64) -> Disk {
        Disk {
            disk_bytes: 64 * GIB,
            partition_start: GIB,
            partition_bytes: 62 * GIB,
            filesystem_bytes: 62 * GIB,
            used_bytes,
            minimum_bytes: used_bytes,
            sector_bytes: 512,
            block_bytes: 4096,
        }
    }

    #[test]
    fn leaves_four_gib_or_a_quarter_of_used_space_and_rounds_the_disk_up() {
        let small = disk(7 * GIB).plan(64).unwrap().unwrap();
        assert_eq!(small.filesystem_bytes, 11 * GIB);
        assert_eq!(small.disk_gib, 13);
        assert_eq!((small.partition_end_sector + 1) * 512, 13 * GIB - GPT_TAIL);
        let large = disk(20 * GIB + 1).plan(64).unwrap().unwrap();
        assert_eq!(large.filesystem_bytes, 25 * GIB + 4096);
        assert_eq!(large.disk_gib, 27);
    }

    #[test]
    fn impossible_sizes_fall_back_and_invalid_geometry_fails_closed() {
        assert_eq!(disk(54 * GIB).plan(64).unwrap(), None);
        assert!(disk(7 * GIB).plan(32).is_err());
        assert!(disk(u64::MAX).plan(64).is_err());
        let mut source = disk(7 * GIB);
        source.minimum_bytes = 15 * GIB;
        assert_eq!(source.plan(64).unwrap().unwrap().filesystem_bytes, 15 * GIB);
        source.partition_start = u64::MAX / 512 * 512;
        assert!(source.plan(64).is_err());
    }

    /// The shrink path's unpack drops Incus templates (files and the
    /// metadata's top-level `templates`), keeps every other metadata key, and
    /// refuses metadata still naming templates. Runs the real helper with a
    /// stand-in `guestfs` module, in a scratch directory.
    #[test]
    fn unpack_drops_incus_templates_from_the_shrunk_image() {
        let dir = std::env::temp_dir().join(format!(
            "wssp-shrink-unpack-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cleanup = Scratch(dir.clone());
        let harness = r#"
import io, json, os, sys, tarfile, types
sys.modules["guestfs"] = types.ModuleType("guestfs")
g = {"__name__": "shrink"}
exec(compile(sys.argv[1], "capture-shrink", "exec"), g)
def backup(metadata):
    with tarfile.open("capture.tar.gz", "w:gz") as tar:
        for name, data in (
            ("backup/virtual-machine.img", bytes(4096)),
            ("backup/virtual-machine/metadata.yaml", metadata),
            ("backup/virtual-machine/templates/hostname.tpl", b"{{ instance.name }}\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
result = {}
os.chdir(sys.argv[2])
backup(b"architecture: x86_64\nproperties:\n  os: ubuntu\ntemplates:\n  /etc/hostname:\n    when:\n    - create\n    template: hostname.tpl\nexpiry_date: 0\n")
g["unpack"](4096, "x86_64")
result["metadata"] = open("metadata.yaml").read()
result["templates"] = os.path.exists("templates")
for name in ("disk.raw", "metadata.yaml"):
    os.unlink(name)
backup(b'"templates": {"/etc/hosts": {}}\n')
try:
    g["unpack"](4096, "x86_64")
    result["refused"] = False
except ValueError:
    result["refused"] = True
print(json.dumps(result))
"#;
        let out = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B", "-c", harness, HELPER])
            .arg(&dir)
            .env_clear()
            .output()
            .expect("python3");
        let result: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&out.stderr)));
        assert_eq!(
            result["metadata"],
            "architecture: x86_64\nproperties:\n  os: ubuntu\nexpiry_date: 0\n"
        );
        assert_eq!(result["templates"], false);
        assert_eq!(result["refused"], true);
        drop(cleanup);
    }

    #[test]
    fn shutdown_reaps_a_shrink_tool_and_removes_its_scratch() {
        let (client, log) = crate::incus::shim_tests::client_for_with_log("running");
        let dir = log.parent().unwrap().join("capture-shrink");
        std::fs::create_dir(&dir).unwrap();
        let cleanup = Scratch(dir.clone());
        let worker_client = client.clone();
        let worker = std::thread::spawn(move || {
            worker_client.capture_tool(
                "/bin/sh",
                &["-c", "printf '%s' \"$$\" > child.pid; exec sleep 60"],
                &cleanup.0,
                "shrink tool stopped",
            )
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Ok(pid) = std::fs::read_to_string(dir.join("child.pid"))
                && !pid.is_empty()
            {
                break Some(pid);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        client.shutdown_local_children().unwrap();
        assert_eq!(
            worker.join().unwrap().unwrap_err().message,
            "shrink tool stopped"
        );
        let pid = pid.expect("shrink tool started");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
        assert!(!dir.exists());
    }
}
