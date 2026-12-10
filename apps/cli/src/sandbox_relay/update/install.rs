//! All replacement files live beside the executable; network input never chooses a path.
use super::{gate, state};
use anyhow::{Context, Result};
use sandbox_protocol::{HostUpdateOffer, UpdateReason};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const ARCHIVE_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const MANIFEST_MAX_BYTES: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15 * 60);

pub trait Downloader: Send + Sync {
    fn fetch(&self, url: &str, into: &Path, max_bytes: u64) -> Result<()>;
    fn fetch_until(&self, url: &str, into: &Path, max_bytes: u64, deadline: Instant) -> Result<()> {
        anyhow::ensure!(Instant::now() < deadline, "update download timed out");
        self.fetch(url, into, max_bytes)?;
        anyhow::ensure!(Instant::now() < deadline, "update download timed out");
        Ok(())
    }
}
pub struct HttpDownloader;
impl Downloader for HttpDownloader {
    fn fetch(&self, url: &str, into: &Path, max_bytes: u64) -> Result<()> {
        self.fetch_until(url, into, max_bytes, Instant::now() + TIMEOUT)
    }
    fn fetch_until(&self, url: &str, into: &Path, max_bytes: u64, deadline: Instant) -> Result<()> {
        let mut url = url::Url::parse(url)?;
        gate::validate_url(&url)?;
        let mut redirects = 0usize;
        let mut rate_limit_retries = 0usize;
        let mut rate_limit_backoff = Duration::from_secs(2);
        loop {
            let agent = crate::tls::Trust::default().http_agent(
                ureq::Agent::config_builder()
                    .max_redirects(0)
                    .http_status_as_error(false)
                    .timeout_global(Some(deadline.saturating_duration_since(Instant::now())))
                    .build(),
            )?;
            anyhow::ensure!(Instant::now() < deadline, "update download timed out");
            let mut response = agent
                .get(url.as_str())
                .call()
                .context("fetching host-pinned update")?;
            let code = response.status().as_u16();
            if [301, 302, 303, 307, 308].contains(&code) {
                url = redirect_target(
                    &url,
                    response
                        .headers()
                        .get("location")
                        .context("redirect has no location")?
                        .to_str()?,
                    redirects,
                )?;
                redirects += 1;
                continue;
            }
            if code == 429 {
                let requested = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(crate::auth::parse_retry_after_header)
                    .filter(|&secs| secs > 0)
                    .map(Duration::from_secs);
                let delay = match requested {
                    Some(delay) => delay,
                    None => {
                        let delay = rate_limit_backoff;
                        rate_limit_backoff = (rate_limit_backoff * 2).min(Duration::from_secs(60));
                        delay
                    }
                };
                if rate_limit_retries < 5
                    && Instant::now()
                        .checked_add(delay)
                        .is_some_and(|at| at < deadline)
                {
                    rate_limit_retries += 1;
                    tracing::debug!(?delay, rate_limit_retries, "update download rate limited");
                    std::thread::sleep(delay);
                    continue;
                }
                anyhow::bail!("update download rate limited (HTTP 429)");
            }
            anyhow::ensure!(code == 200, "update download returned HTTP {code}");
            if let Some(n) = response.headers().get("content-length") {
                anyhow::ensure!(
                    n.to_str()?.parse::<u64>()? <= max_bytes,
                    "update download exceeds size cap"
                );
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(into)?;
            let mut reader = response
                .body_mut()
                .with_config()
                .limit(max_bytes + 1)
                .reader()
                .take(max_bytes + 1);
            let copied = std::io::copy(&mut reader, &mut file)?;
            anyhow::ensure!(copied <= max_bytes, "update download exceeds size cap");
            file.sync_all()?;
            return Ok(());
        }
    }
}
pub(super) fn redirect_target(
    from: &url::Url,
    location: &str,
    redirects: usize,
) -> Result<url::Url> {
    anyhow::ensure!(redirects < 5, "too many update redirects");
    let next = from.join(location)?;
    gate::validate_url(&next)?;
    anyhow::ensure!(
        from.scheme() != "https" || next.scheme() == "https",
        "update redirect downgraded HTTPS"
    );
    Ok(next)
}

#[derive(Debug, Clone)]
pub struct Layout {
    pub live: PathBuf,
    pub new: PathBuf,
    pub prev: PathBuf,
    pub failed: PathBuf,
    pub staging: PathBuf,
    pub recovery: PathBuf,
}
impl Layout {
    pub fn beside(live: &Path, id: &str) -> Result<Self> {
        anyhow::ensure!(
            live.is_absolute() && sandbox_protocol::valid_update_id(id),
            "invalid update layout"
        );
        let dir = live.parent().context("binary has no parent")?;
        let name = live
            .file_name()
            .context("binary has no filename")?
            .to_string_lossy();
        anyhow::ensure!(
            !matches!(name.as_ref(), "wssp.new" | "wssp.prev" | "wssp.failed")
                && !name.starts_with(".wssp-update-")
                && !name.starts_with(".wssp-recovery-"),
            "live executable `{}` uses a reserved update working filename; rename it and update the service ExecStart before enabling remote updates",
            live.display()
        );
        Ok(Self {
            live: live.into(),
            new: dir.join("wssp.new"),
            prev: dir.join("wssp.prev"),
            failed: dir.join("wssp.failed"),
            staging: dir.join(format!(".wssp-update-{id}")),
            recovery: dir.join(format!(".wssp-recovery-{id}")),
        })
    }
    pub fn dir(&self) -> Result<&Path> {
        self.live.parent().context("binary has no parent")
    }
}
pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash
        .finish()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
pub fn urls(base: &str, version: &str, target: &str) -> Result<(String, String)> {
    anyhow::ensure!(
        sandbox_protocol::valid_update_version(version)
            && sandbox_protocol::valid_update_target(target),
        "invalid release coordinates"
    );
    let base = gate::release_base(base)?;
    let release = format!("{base}/v{version}");
    Ok((
        format!("{release}/sha256.sum"),
        format!("{release}/wssp-{target}.tar.xz"),
    ))
}
pub fn manifest_matches(text: &str, target: &str, offered: &str) -> bool {
    if text.len() > MANIFEST_MAX_BYTES as usize {
        return false;
    }
    let artifact = format!("wssp-{target}.tar.xz");
    let mut found = 0;
    for line in text.lines() {
        // sha256sum's text and binary formats: HASH<space><space|*>NAME.
        if line.len() < 67 || !line.is_ascii() {
            return false;
        }
        let hash = &line[..64];
        let sep = &line[64..66];
        let name = &line[66..];
        if !sandbox_protocol::valid_update_sha256(hash)
            || !matches!(sep, "  " | " *")
            || name.is_empty()
            || name
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return false;
        }
        if name == artifact {
            found += 1;
            if hash != offered {
                return false;
            }
        }
    }
    found == 1
}
/// Reserved provenance hook. This release verifies manifest/archive SHA-256,
/// but does not yet verify Sigstore or actions/attest provenance.
pub fn verify_provenance(_archive: &Path) -> Result<()> {
    Ok(())
}

pub struct Verified {
    pub binary: PathBuf,
    staging: PathBuf,
}
impl Drop for Verified {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.staging);
    }
}
/// No wssp.new/prev/recovery file is created until both independent hashes match.
pub fn download_verified(
    downloader: &dyn Downloader,
    gate: &gate::Gate,
    offer: &HostUpdateOffer,
    progress: impl FnMut(sandbox_protocol::UpdatePhase),
) -> Result<Verified, UpdateReason> {
    download_verified_until(downloader, gate, offer, progress, Instant::now() + TIMEOUT)
}
pub(super) fn download_verified_until(
    downloader: &dyn Downloader,
    gate: &gate::Gate,
    offer: &HostUpdateOffer,
    mut progress: impl FnMut(sandbox_protocol::UpdatePhase),
    deadline: Instant,
) -> Result<Verified, UpdateReason> {
    let layout =
        Layout::beside(&gate.live, &offer.update_id).map_err(|_| UpdateReason::Internal)?;
    gate.allowed()?;
    let base = gate.base().map_err(|_| UpdateReason::Internal)?;
    let (manifest_url, archive_url) =
        urls(&base, &offer.version, &gate.target).map_err(|_| UpdateReason::Internal)?;
    std::fs::create_dir(&layout.staging).map_err(|_| UpdateReason::Busy)?;
    if state::private_dir(&layout.staging).is_err() {
        return Err(UpdateReason::Internal);
    }
    let verified = Verified {
        binary: layout.staging.join("wssp"),
        staging: layout.staging.clone(),
    };
    progress(sandbox_protocol::UpdatePhase::Downloading);
    let manifest = layout.staging.join("sha256.sum");
    downloader
        .fetch_until(&manifest_url, &manifest, MANIFEST_MAX_BYTES, deadline)
        .map_err(|_| UpdateReason::DownloadFailed)?;
    gate.allowed()?;
    let text = std::fs::read_to_string(&manifest).map_err(|_| UpdateReason::ChecksumMismatch)?;
    if !manifest_matches(&text, &gate.target, &offer.sha256) {
        return Err(UpdateReason::ChecksumMismatch);
    }
    let archive = layout.staging.join("release.tar.xz");
    downloader
        .fetch_until(&archive_url, &archive, ARCHIVE_MAX_BYTES, deadline)
        .map_err(|_| UpdateReason::DownloadFailed)?;
    gate.allowed()?;
    progress(sandbox_protocol::UpdatePhase::Verifying);
    if sha256_file(&archive).map_err(|_| UpdateReason::ChecksumMismatch)? != offer.sha256 {
        return Err(UpdateReason::ChecksumMismatch);
    }
    verify_provenance(&archive).map_err(|_| UpdateReason::ChecksumMismatch)?;
    gate.allowed()?;
    extract_until(&archive, &verified.binary, &gate.target, deadline, || {})
        .map_err(|_| UpdateReason::DownloadFailed)?;
    gate.allowed()?;
    probe_version_until(&verified.binary, &offer.version, deadline).map_err(|e| {
        tracing::warn!("probing verified host update: {e:#}");
        UpdateReason::VersionMismatch
    })?;
    Ok(verified)
}
#[cfg(test)]
pub(super) fn extract_observed(
    archive: &Path,
    into: &Path,
    target: &str,
    started: impl FnOnce(),
) -> Result<()> {
    extract_until(
        archive,
        into,
        target,
        Instant::now() + Duration::from_secs(120),
        started,
    )
}
fn extract_until(
    archive: &Path,
    into: &Path,
    target: &str,
    deadline: Instant,
    started: impl FnOnce(),
) -> Result<()> {
    anyhow::ensure!(Instant::now() < deadline, "update extraction timed out");
    let archive = archive.to_str().context("archive path is not UTF-8")?;
    let member = format!("wssp-{target}/wssp");
    let listing = crate::commands::guard::tools::run(
        "/usr/bin/tar",
        &["-tvf", archive, "--", &member],
        None,
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(120)),
    )?;
    let text = String::from_utf8(listing.stdout)?;
    let lines: Vec<_> = text.lines().collect();
    anyhow::ensure!(
        listing.success && lines.len() == 1 && lines[0].starts_with('-'),
        "archive binary is not one regular file"
    );
    // Extract only the regular member to stdout: archive paths and links are never materialized.
    // Open the output only in the child. Otherwise an unrelated daemon fork
    // can inherit our writable fd until exec, making the version probe fail
    // with ETXTBSY even after this thread has closed its copy.
    use std::os::unix::process::CommandExt;
    // A `HostChild`: its group is signalled only while it is unreaped, so
    // the cleanup kill below never reaches a recycled pid.
    let mut child = sandbox_runtime::HostChild::spawn(
        sandbox_runtime::host_child_command(
            "/bin/sh",
            sandbox_runtime::HostChildEnvironment::PathOnly,
        )
        .process_group(0)
        .args([
            "-c",
            "umask 077; set -C; exec /usr/bin/tar -xOf \"$1\" -- \"$2\" > \"$3\"",
            "wssp-update-extract",
            archive,
            &member,
        ])
        .arg(into)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null()),
    )?;
    let deadline = deadline.min(Instant::now() + Duration::from_secs(120));
    let result = (|| -> Result<()> {
        started();
        loop {
            anyhow::ensure!(
                match std::fs::metadata(into) {
                    Ok(m) => m.len() <= ARCHIVE_MAX_BYTES,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                    Err(e) => return Err(e.into()),
                } && Instant::now() < deadline,
                "extracted binary exceeds bounds"
            );
            // Observed without reaping; `finish` kills what is left of the
            // group while the exited leader still pins it, then reaps.
            if child.exited()? {
                anyhow::ensure!(child.finish()?.success(), "tar extraction failed");
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        // A no-op once `finish` above reaped it (failed extraction).
        child.kill_group();
        let _ = child.reap();
    }
    result?;
    let file = File::open(into)?;
    anyhow::ensure!(
        file.metadata()?.len() <= ARCHIVE_MAX_BYTES,
        "extracted binary exceeds cap"
    );
    file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    file.sync_all()?;
    Ok(())
}
#[cfg(test)]
pub fn probe_version(path: &Path, version: &str) -> Result<()> {
    probe_version_until(path, version, Instant::now() + Duration::from_secs(30))
}
fn probe_version_until(path: &Path, version: &str, deadline: Instant) -> Result<()> {
    anyhow::ensure!(Instant::now() < deadline, "update verification timed out");
    let out = crate::commands::guard::tools::run(
        path.to_str().context("binary path is not UTF-8")?,
        &["--version"],
        None,
        deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(30)),
    )?;
    anyhow::ensure!(Instant::now() < deadline, "update verification timed out");
    anyhow::ensure!(
        out.success && String::from_utf8(out.stdout)?.trim() == format!("wssp {version}"),
        "downloaded binary version differs from offer"
    );
    Ok(())
}
pub fn copy_new(source: &Path, dest: &Path) -> Result<()> {
    // Staged/recovery executables must also never have a daemon-owned writer
    // that another fork can retain across the swap and restart.
    let out = crate::commands::guard::tools::run(
        "/bin/sh",
        &[
            "-c",
            "umask 077; set -C; exec /bin/cat -- \"$1\" > \"$2\"",
            "wssp-update-copy",
            source.to_str().context("source path is not UTF-8")?,
            dest.to_str().context("destination path is not UTF-8")?,
        ],
        None,
        Duration::from_secs(120),
    )?;
    anyhow::ensure!(out.success, "copying update executable failed");
    let out = File::open(dest)?;
    out.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    out.sync_all()?;
    Ok(())
}
static COPY_ATOMIC_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Copy via a sibling temp file, fsyncing and setting mode 0755 before atomic
/// rename so an interrupted copy never leaves a truncated destination file.
pub fn copy_atomic(source: &Path, dest: &Path) -> Result<()> {
    let dir = dest.parent().context("destination has no parent")?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .context("destination has invalid file name")?;
    let seq = COPY_ATOMIC_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = dir.join(format!(".{name}.tmp.{}.{seq}.{nanos}", std::process::id()));
    let result = (|| -> Result<()> {
        copy_new(source, &tmp)?;
        std::fs::rename(&tmp, dest)?;
        state::sync_dir(dir)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}
pub fn link_or_copy(source: &Path, dest: &Path) -> Result<()> {
    if std::fs::hard_link(source, dest).is_err() {
        copy_new(source, dest)?;
    }
    File::open(dest)?.sync_all()?;
    Ok(())
}
pub fn stage(layout: &Layout, verified: &Path) -> Result<String> {
    copy_new(verified, &layout.new)?;
    link_or_copy(&layout.live, &layout.prev)?;
    link_or_copy(&layout.prev, &layout.recovery)?;
    let from = sha256_file(&layout.live)?;
    anyhow::ensure!(
        sha256_file(&layout.prev)? == from && sha256_file(&layout.recovery)? == from,
        "recovery copy differs from live binary"
    );
    state::sync_dir(layout.dir()?)?;
    Ok(from)
}
pub fn swap(layout: &Layout) -> Result<()> {
    std::fs::rename(&layout.new, &layout.live)?;
    state::sync_dir(layout.dir()?)
}
pub fn restore(layout: &Layout, from_sha256: &str) -> Result<()> {
    if sha256_file(&layout.live).is_ok_and(|h| h == from_sha256) {
        return Ok(());
    }
    anyhow::ensure!(
        sha256_file(&layout.prev)? == from_sha256,
        "previous binary hash differs from recovery intent"
    );
    if !layout.failed.exists() && layout.live.try_exists()? {
        link_or_copy(&layout.live, &layout.failed)?;
    }
    std::fs::rename(&layout.prev, &layout.live)?;
    state::sync_dir(layout.dir()?)
}
pub fn sweep(layout: &Layout, recovery: bool) -> Result<()> {
    let mut paths = vec![&layout.new, &layout.prev, &layout.failed];
    if recovery {
        paths.push(&layout.recovery);
    }
    // Validate the entire sweep before removing anything, even for a manually
    // constructed layout or an older persisted record.
    anyhow::ensure!(
        paths.iter().all(|p| **p != layout.live),
        "refusing to sweep the live executable"
    );
    for p in paths {
        match std::fs::remove_file(p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    state::sync_dir(layout.dir()?)
}
