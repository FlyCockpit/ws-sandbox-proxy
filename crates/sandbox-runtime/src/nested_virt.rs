//! Read-only host preflight. Consent is checked separately by the daemon.

/// Live consent supplied by the daemon for one opted-in workload's launch.
/// The check runs again after provisioning, immediately before the VM starts.
#[derive(Clone)]
pub struct NestedVirtConsent(std::sync::Arc<dyn Fn() -> bool + Send + Sync>);

impl NestedVirtConsent {
    pub fn new(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(check))
    }

    pub fn allowed(&self) -> bool {
        (self.0)()
    }
}

impl std::fmt::Debug for NestedVirtConsent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NestedVirtConsent").finish()
    }
}

pub(crate) fn native_vm_nesting(version: Option<&str>) -> bool {
    let Some(version) = version else {
        return false;
    };
    let mut parts = version.split(['.', '-', '+']);
    matches!(
        (
            parts.next().and_then(|part| part.parse::<u64>().ok()),
            parts.next().and_then(|part| part.parse::<u64>().ok()),
        ),
        (Some(7), Some(3..)) | (Some(8..), Some(_))
    )
}

fn preflight(
    platform_supported: bool,
    version: Option<&str>,
    read: impl Fn(&str) -> Option<String>,
) -> Result<(), &'static str> {
    if !platform_supported || !native_vm_nesting(version) {
        return Err("runtime_unsupported");
    }
    for vendor in ["kvm_amd", "kvm_intel"] {
        if read(&format!("/sys/module/{vendor}/parameters/nested"))
            .is_some_and(|value| matches!(value.trim(), "1" | "Y" | "y"))
        {
            return Ok(());
        }
    }
    Err("kernel_disabled")
}

/// Establish native VM nesting support without changing the host. Unknown
/// versions, non-x86 Linux hosts and unreadable kernel parameters fail closed.
/// The daemon must also check live node-local owner/foreign-workload consent.
pub fn nested_virt_preflight(incus_version: Option<&str>) -> Result<(), &'static str> {
    preflight(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        incus_version,
        |path| std::fs::read_to_string(path).ok(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_requires_native_support_before_reading_kernel() {
        for version in [
            None,
            Some("6.14"),
            Some("7.2.9"),
            Some("unknown"),
            Some("8"),
        ] {
            assert_eq!(
                preflight(true, version, |_| panic!("unexpected IO")),
                Err("runtime_unsupported")
            );
        }
        assert_eq!(
            preflight(false, Some("7.7"), |_| panic!("unexpected IO")),
            Err("runtime_unsupported")
        );
    }

    #[test]
    fn both_kernel_vendors_and_failure_paths_are_discriminated() {
        for vendor in ["kvm_amd", "kvm_intel"] {
            for enabled in ["1\n", "Y\n", "y"] {
                assert_eq!(
                    preflight(true, Some("7.3"), |path| {
                        path.contains(vendor).then(|| enabled.into())
                    }),
                    Ok(())
                );
            }
        }
        for disabled in [None, Some("0"), Some("N"), Some("yes"), Some("")] {
            assert_eq!(
                preflight(true, Some("8.0"), |_| disabled.map(str::to_string)),
                Err("kernel_disabled")
            );
        }
    }
}
