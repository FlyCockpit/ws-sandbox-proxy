//! The one argv builder for every `incus` CLI call of the image store,
//! template capture and offload publish (`client/images.rs`,
//! `client/capture_shrink.rs`).
//!
//! Invariant: each argv the runtime runs on these paths is one an `incus` CLI
//! (pinned: 7.7) accepts. Shim tests only pin what we send, so a form the
//! real CLI refuses (`copy <instance>/<snapshot> --instance-only`, a value
//! that starts with `-` without `--`) passed every unit test and failed only
//! live. Enforcement: `IncusClient::image_run` takes an [`ImageCli`], never a
//! raw argv, and the live contract (`incus-cli-contract`, see
//! `docs/testing.md`) must run every [`ImageCliForm`] it classifies as
//! runnable against a real Incus (its `contract_for` matches the forms
//! exhaustively): a new form fails that run until the contract covers it.

/// The audited x86 nesting mask for Incus before 7.3 (a value that starts
/// with `-`).
pub use super::client::NESTING_OFF_QEMU;

/// The capture copy's source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureSource<'a> {
    /// The snapshot a READY capture took while the guest was frozen. A
    /// snapshot copy never carries snapshots, and Incus refuses
    /// `--instance-only` for it (`cmd/incus/copy.go`).
    Snapshot {
        instance: &'a str,
        snapshot: &'a str,
    },
    /// A STOPPED sandbox itself: `--instance-only` keeps its own snapshots
    /// out of the capture VM.
    StoppedInstance { instance: &'a str },
}

/// One `incus` CLI call (the `--project` prefix is added by the runner).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageCli<'a> {
    /// `image import <unified-file>`.
    ImageImport { file: &'a str },
    /// `image import <metadata> <disk>` (an upstream split image).
    ImageImportSplit { meta: &'a str, disk: &'a str },
    /// `image export <hex> <dir>/` (the trailing `/` names a directory).
    ImageExport {
        fingerprint_hex: &'a str,
        dir: &'a str,
    },
    /// `image delete <hex>`.
    ImageDelete { fingerprint_hex: &'a str },
    /// `publish <stopped> --alias <alias> --compression zstd` (offload).
    PublishAlias { instance: &'a str, alias: &'a str },
    /// `publish <stopped> --compression zstd` (capture).
    Publish { instance: &'a str },
    /// `snapshot create <instance> <snapshot>`.
    SnapshotCreate {
        instance: &'a str,
        snapshot: &'a str,
    },
    /// `snapshot delete <instance> <snapshot>`.
    SnapshotDelete {
        instance: &'a str,
        snapshot: &'a str,
    },
    /// The capture copy: never any profile, never a snapshot.
    CaptureCopy {
        source: CaptureSource<'a>,
        target: &'a str,
    },
    /// `config device remove <instance> <device>`.
    DeviceRemove { instance: &'a str, device: &'a str },
    /// `config set -- <instance> <key> <value>`: `--` because a value may
    /// start with `-` (`raw.qemu` = `-cpu host,-svm,-vmx`).
    ConfigSet {
        instance: &'a str,
        key: &'a str,
        value: &'a str,
    },
    /// `config unset <instance> <key>`.
    ConfigUnset { instance: &'a str, key: &'a str },
    /// `config template delete -- <instance> <file>` (a file may start
    /// with `-`).
    TemplateDelete { instance: &'a str, file: &'a str },
    /// `start <instance>`.
    Start { instance: &'a str },
    /// `stop <instance> --force`.
    StopForce { instance: &'a str },
    /// `delete <instance> --force`.
    DeleteForce { instance: &'a str },
    /// `export <stopped> <file> --instance-only --compression=gzip` (the
    /// shrink appliance's input).
    ExportInstance { instance: &'a str, file: &'a str },
    /// `exec <instance> [--user 0] -- <guest argv…>`: needs a booted guest
    /// agent, so the live contract cannot run it on an empty VM.
    GuestExec {
        instance: &'a str,
        root: bool,
        command: &'a [&'a str],
    },
}

/// Declares [`ImageCliForm`], its `ALL` list and names from one list, so a
/// form cannot exist without being in `ALL` (the live contract's coverage
/// check iterates `ALL`).
macro_rules! image_cli_forms {
    ($($form:ident => $name:literal,)+) => {
        /// One CLI form per [`ImageCli`] variant (two for the capture copy,
        /// one per source): what the live contract must cover.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum ImageCliForm {
            $($form,)+
        }

        impl ImageCliForm {
            /// Every form, generated with the enum.
            pub const ALL: &'static [Self] = &[$(Self::$form,)+];

            pub fn name(self) -> &'static str {
                match self {
                    $(Self::$form => $name,)+
                }
            }
        }
    };
}

image_cli_forms! {
    ImageImport => "image import",
    ImageImportSplit => "image import (split)",
    ImageExport => "image export",
    ImageDelete => "image delete",
    PublishAlias => "publish --alias",
    Publish => "publish",
    SnapshotCreate => "snapshot create",
    SnapshotDelete => "snapshot delete",
    CopySnapshot => "copy <instance>/<snapshot>",
    CopyStoppedInstance => "copy <stopped instance>",
    DeviceRemove => "config device remove",
    ConfigSet => "config set",
    ConfigUnset => "config unset",
    TemplateDelete => "config template delete",
    Start => "start",
    StopForce => "stop --force",
    DeleteForce => "delete --force",
    ExportInstance => "export --instance-only",
    GuestExec => "exec",
}

impl ImageCli<'_> {
    pub fn form(&self) -> ImageCliForm {
        match self {
            Self::ImageImport { .. } => ImageCliForm::ImageImport,
            Self::ImageImportSplit { .. } => ImageCliForm::ImageImportSplit,
            Self::ImageExport { .. } => ImageCliForm::ImageExport,
            Self::ImageDelete { .. } => ImageCliForm::ImageDelete,
            Self::PublishAlias { .. } => ImageCliForm::PublishAlias,
            Self::Publish { .. } => ImageCliForm::Publish,
            Self::SnapshotCreate { .. } => ImageCliForm::SnapshotCreate,
            Self::SnapshotDelete { .. } => ImageCliForm::SnapshotDelete,
            Self::CaptureCopy {
                source: CaptureSource::Snapshot { .. },
                ..
            } => ImageCliForm::CopySnapshot,
            Self::CaptureCopy {
                source: CaptureSource::StoppedInstance { .. },
                ..
            } => ImageCliForm::CopyStoppedInstance,
            Self::DeviceRemove { .. } => ImageCliForm::DeviceRemove,
            Self::ConfigSet { .. } => ImageCliForm::ConfigSet,
            Self::ConfigUnset { .. } => ImageCliForm::ConfigUnset,
            Self::TemplateDelete { .. } => ImageCliForm::TemplateDelete,
            Self::Start { .. } => ImageCliForm::Start,
            Self::StopForce { .. } => ImageCliForm::StopForce,
            Self::DeleteForce { .. } => ImageCliForm::DeleteForce,
            Self::ExportInstance { .. } => ImageCliForm::ExportInstance,
            Self::GuestExec { .. } => ImageCliForm::GuestExec,
        }
    }
}

impl ImageCli<'_> {
    /// The argv after `incus [--project <p>]`.
    pub fn argv(&self) -> Vec<String> {
        let owned = |parts: &[&str]| parts.iter().map(|part| (*part).to_owned()).collect();
        match *self {
            Self::ImageImport { file } => owned(&["image", "import", file]),
            Self::ImageImportSplit { meta, disk } => owned(&["image", "import", meta, disk]),
            Self::ImageExport {
                fingerprint_hex,
                dir,
            } => {
                let dir = if dir.ends_with('/') {
                    dir.to_owned()
                } else {
                    format!("{dir}/")
                };
                owned(&["image", "export", fingerprint_hex, &dir])
            }
            Self::ImageDelete { fingerprint_hex } => owned(&["image", "delete", fingerprint_hex]),
            Self::PublishAlias { instance, alias } => owned(&[
                "publish",
                instance,
                "--alias",
                alias,
                "--compression",
                "zstd",
            ]),
            Self::Publish { instance } => owned(&["publish", instance, "--compression", "zstd"]),
            Self::SnapshotCreate { instance, snapshot } => {
                owned(&["snapshot", "create", instance, snapshot])
            }
            Self::SnapshotDelete { instance, snapshot } => {
                owned(&["snapshot", "delete", instance, snapshot])
            }
            Self::CaptureCopy { source, target } => match source {
                CaptureSource::Snapshot { instance, snapshot } => owned(&[
                    "copy",
                    &format!("{instance}/{snapshot}"),
                    target,
                    "--no-profiles",
                ]),
                CaptureSource::StoppedInstance { instance } => {
                    owned(&["copy", instance, target, "--instance-only", "--no-profiles"])
                }
            },
            Self::DeviceRemove { instance, device } => {
                owned(&["config", "device", "remove", instance, device])
            }
            Self::ConfigSet {
                instance,
                key,
                value,
            } => owned(&["config", "set", "--", instance, key, value]),
            Self::ConfigUnset { instance, key } => owned(&["config", "unset", instance, key]),
            Self::TemplateDelete { instance, file } => {
                owned(&["config", "template", "delete", "--", instance, file])
            }
            Self::Start { instance } => owned(&["start", instance]),
            Self::StopForce { instance } => owned(&["stop", instance, "--force"]),
            Self::DeleteForce { instance } => owned(&["delete", instance, "--force"]),
            Self::ExportInstance { instance, file } => owned(&[
                "export",
                instance,
                file,
                "--instance-only",
                "--compression=gzip",
            ]),
            Self::GuestExec {
                instance,
                root,
                command,
            } => {
                let mut argv: Vec<String> = owned(&["exec", instance]);
                if root {
                    argv.extend(owned(&["--user", "0"]));
                }
                argv.push("--".to_owned());
                argv.extend(owned(command));
                argv
            }
        }
    }
}

/// The `sha256:<hex>` an `incus publish` / `image import` printed
/// ("… fingerprint: <hex>" on stdout); `None` when there is none.
pub fn printed_fingerprint(stdout: &str) -> Option<String> {
    stdout.lines().find_map(|line| {
        let (_, tail) = line.split_once("fingerprint:")?;
        let hex = tail.trim().trim_start_matches("sha256:");
        (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("sha256:{}", hex.to_ascii_lowercase()))
    })
}

#[cfg(test)]
mod tests {
    use super::{CaptureSource, ImageCli, ImageCliForm};

    #[test]
    fn form_names_are_unique() {
        let names: std::collections::BTreeSet<_> =
            ImageCliForm::ALL.iter().map(|form| form.name()).collect();
        assert_eq!(names.len(), ImageCliForm::ALL.len());
    }

    #[test]
    fn a_snapshot_copy_never_passes_instance_only_and_never_carries_profiles() {
        let snapshot = ImageCli::CaptureCopy {
            source: CaptureSource::Snapshot {
                instance: "wssp-sbx-a",
                snapshot: "wssp-cap-op1",
            },
            target: "wssp-cap-op1",
        }
        .argv();
        assert_eq!(
            snapshot,
            [
                "copy",
                "wssp-sbx-a/wssp-cap-op1",
                "wssp-cap-op1",
                "--no-profiles"
            ]
        );
        let stopped = ImageCli::CaptureCopy {
            source: CaptureSource::StoppedInstance {
                instance: "wssp-sbx-a",
            },
            target: "wssp-cap-op1",
        }
        .argv();
        assert_eq!(
            stopped,
            [
                "copy",
                "wssp-sbx-a",
                "wssp-cap-op1",
                "--instance-only",
                "--no-profiles"
            ]
        );
    }

    #[test]
    fn values_and_template_names_that_start_with_a_dash_stay_positional() {
        let set = ImageCli::ConfigSet {
            instance: "wssp-cap-op1",
            key: "raw.qemu",
            value: "-cpu host,-svm,-vmx",
        }
        .argv();
        assert_eq!(
            set,
            [
                "config",
                "set",
                "--",
                "wssp-cap-op1",
                "raw.qemu",
                "-cpu host,-svm,-vmx"
            ]
        );
        let template = ImageCli::TemplateDelete {
            instance: "wssp-cap-op1",
            file: "-hosts.tpl",
        }
        .argv();
        assert_eq!(template[3..], ["--", "wssp-cap-op1", "-hosts.tpl"]);
        let exec = ImageCli::GuestExec {
            instance: "wssp-cap-op1",
            root: true,
            command: &["python3", "-I"],
        }
        .argv();
        assert_eq!(
            exec,
            ["exec", "wssp-cap-op1", "--user", "0", "--", "python3", "-I"]
        );
    }

    #[test]
    fn image_export_always_names_a_directory() {
        for dir in ["/s/x", "/s/x/"] {
            assert_eq!(
                ImageCli::ImageExport {
                    fingerprint_hex: "ab",
                    dir
                }
                .argv()[3],
                "/s/x/"
            );
        }
    }
}
