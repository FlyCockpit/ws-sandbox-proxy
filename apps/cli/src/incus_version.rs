//! Operator copy for the local Incus server's version against the tested
//! series (`sandbox_protocol::incus_tested_series`). An untested running
//! version only warns. An untested upgrade target needs explicit approval.
//! Nested virtualization requires local consent and runtime preflight.

const DOCS_BASE: &str = "https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs";

/// Where the tested list and the hold-and-upgrade advice are documented.
pub fn tested_versions_url() -> String {
    format!(
        "{DOCS_BASE}/{}",
        sandbox_protocol::incus_tested_versions_doc()
    )
}

/// The tested series as one comma-separated line (`7.5, 7.6`).
pub fn tested_series_text() -> String {
    sandbox_protocol::incus_tested_series().join(", ")
}

/// The warning for an untested Incus version; `None` when it is tested.
pub fn untested_warning(version: &str) -> Option<String> {
    (!sandbox_protocol::is_tested_incus_version(version)).then(|| {
        format!(
            "incus {version} is not a version this wssp release was tested on (tested: {}); sandboxes may still work, but hold the incus package and upgrade one host first: {}",
            tested_series_text(),
            tested_versions_url()
        )
    })
}

/// Refuse an untested upgrade target unless explicitly authorized.
#[cfg(target_os = "linux")]
pub fn check_upgrade_target(version: &str, allow_untested: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        sandbox_protocol::valid_incus_version(version)
            && version.split_once('.').is_some_and(|(major, rest)| {
                !major.is_empty()
                    && major.bytes().all(|byte| byte.is_ascii_digit())
                    && rest.starts_with(|c: char| c.is_ascii_digit())
            }),
        "expected an upstream incus release version such as 7.7.1"
    );
    if let Some(warning) = untested_warning(version) {
        anyhow::ensure!(
            allow_untested,
            "refusing untested incus target {version} (tested: {}); pass --allow-untested-incus to proceed: {}",
            tested_series_text(),
            tested_versions_url()
        );
        crate::output::warning(warning)?;
    }
    Ok(())
}

/// Read-only view of the local Incus version for host status and config.
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncusReport {
    /// The Incus server's reported release; `null` when it could not be read.
    pub version: Option<String>,
    /// `null` when the version is unknown.
    pub tested: Option<bool>,
    pub tested_series: &'static [String],
    pub docs: String,
}

impl IncusReport {
    /// Ask the local Incus daemon (the project and binary `wssp host run` uses).
    pub fn local(kind: sandbox_runtime::HostRuntimeKind) -> Self {
        let version = match kind {
            sandbox_runtime::HostRuntimeKind::Fake => None,
            #[cfg(target_os = "linux")]
            sandbox_runtime::HostRuntimeKind::IncusKvm => {
                let config = sandbox_runtime::IncusConfig::from_env();
                sandbox_runtime::IncusClient::new(config.binary, config.project)
                    .server_version()
                    .ok()
                    .flatten()
            }
        };
        Self::for_version(version)
    }

    pub fn for_version(version: Option<String>) -> Self {
        Self {
            tested: version
                .as_deref()
                .map(sandbox_protocol::is_tested_incus_version),
            version,
            tested_series: sandbox_protocol::incus_tested_series(),
            docs: tested_versions_url(),
        }
    }

    /// The read-only `# incus_version = …` comment line.
    pub fn comment(&self) -> String {
        match (&self.version, self.tested) {
            (Some(version), Some(true)) => format!("# incus_version = {version} (tested)"),
            (Some(version), _) => format!(
                "# incus_version = {version} (NOT TESTED; tested: {})",
                tested_series_text()
            ),
            (None, _) => "# incus_version = unknown (incus did not answer)".to_string(),
        }
    }

    /// The stderr warning, when the version is known and untested.
    pub fn warning(&self) -> Option<String> {
        self.version.as_deref().and_then(untested_warning)
    }
}

/// Current node-local nested virtualization evidence. Never a substitute for
/// launch admission, which loads config and runs preflight again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedVirtReport {
    pub nested_virt: bool,
    pub nested_virt_for_others: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nested_virt_reason: Option<sandbox_protocol::NestedVirtReason>,
}

impl NestedVirtReport {
    pub fn for_consent(
        own: bool,
        foreign: bool,
        preflight: impl FnOnce() -> Result<(), &'static str>,
    ) -> Self {
        use sandbox_protocol::NestedVirtReason;
        if !own {
            return Self::refused(NestedVirtReason::NodePolicy);
        }
        if let Err(reason) = preflight() {
            return Self::refused(match reason {
                "kernel_disabled" => NestedVirtReason::KernelDisabled,
                _ => NestedVirtReason::RuntimeUnsupported,
            });
        }
        Self {
            nested_virt: true,
            nested_virt_for_others: foreign,
            nested_virt_reason: None,
        }
    }

    fn refused(reason: sandbox_protocol::NestedVirtReason) -> Self {
        Self {
            nested_virt: false,
            nested_virt_for_others: false,
            nested_virt_reason: Some(reason),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_virt_evidence_requires_consent_and_a_fresh_successful_preflight() {
        use sandbox_protocol::NestedVirtReason;
        let off = NestedVirtReport::for_consent(false, true, || {
            panic!("default-off must not query runtime")
        });
        assert!(!off.nested_virt && !off.nested_virt_for_others);
        assert_eq!(off.nested_virt_reason, Some(NestedVirtReason::NodePolicy));
        let own = NestedVirtReport::for_consent(true, false, || Ok(()));
        assert!(own.nested_virt && !own.nested_virt_for_others);
        assert!(NestedVirtReport::for_consent(true, true, || Ok(())).nested_virt_for_others);
        for (reason, expected) in [
            ("kernel_disabled", NestedVirtReason::KernelDisabled),
            ("runtime_unsupported", NestedVirtReason::RuntimeUnsupported),
            ("unknown", NestedVirtReason::RuntimeUnsupported),
        ] {
            let failed = NestedVirtReport::for_consent(true, true, || Err(reason));
            assert!(!failed.nested_virt && !failed.nested_virt_for_others);
            assert_eq!(failed.nested_virt_reason, Some(expected));
        }
    }

    #[test]
    fn warns_only_outside_the_tested_series() {
        let tested = &sandbox_protocol::incus_tested_series()[0];
        assert_eq!(untested_warning(tested), None);
        let warning = untested_warning("999.0").unwrap();
        assert!(warning.starts_with("incus 999.0 is not a version"));
        assert!(warning.contains(&tested_series_text()));
        assert!(warning.ends_with("docs/guide/hosts.md#tested-incus-versions"));
    }

    #[test]
    fn config_show_report() {
        let tested = sandbox_protocol::incus_tested_series()[0].clone();
        let ok = IncusReport::for_version(Some(tested.clone()));
        assert_eq!(ok.tested, Some(true));
        assert_eq!(ok.comment(), format!("# incus_version = {tested} (tested)"));
        assert_eq!(ok.warning(), None);
        let untested = IncusReport::for_version(Some("999.0".into()));
        assert_eq!(untested.tested, Some(false));
        assert!(untested.comment().contains("NOT TESTED"));
        assert!(untested.warning().is_some());
        let unknown = IncusReport::for_version(None);
        assert_eq!(unknown.tested, None);
        assert_eq!(unknown.warning(), None);
        let json = serde_json::to_value(&untested).unwrap();
        assert_eq!(json["version"], "999.0");
        assert_eq!(json["tested"], false);
        assert!(json["testedSeries"].is_array());
        assert!(
            json["docs"]
                .as_str()
                .unwrap()
                .contains("#tested-incus-versions")
        );
    }

    #[test]
    fn docs_anchor_exists_in_the_hosts_guide() {
        let guide = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/guide/hosts.md"
        ));
        assert!(guide.contains("\n## Tested Incus versions\n"));
        let rows: Vec<&str> = guide
            .lines()
            .filter_map(|line| line.strip_prefix("| "))
            .filter_map(|rest| rest.split_once(' ').map(|(first, _)| first))
            .collect();
        for series in sandbox_protocol::incus_tested_series() {
            assert!(rows.contains(&series.as_str()), "{series}");
        }
    }
}
