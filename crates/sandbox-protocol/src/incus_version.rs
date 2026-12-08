//! Incus release series this wssp release was tested on. The list lives in
//! `packages/sandbox-contracts/src/incus-versions.json`, shared with the
//! server and dashboard, and `docs/guide/hosts.md#tested-incus-versions`
//! mirrors it. An untested version is a warning, never a refusal.
use serde::Deserialize;
use std::sync::LazyLock;

/// Bound on the daemon-reported Incus version carried in the relay hello.
pub const INCUS_VERSION_MAX_LEN: usize = 32;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IncusVersions {
    tested_series: Vec<String>,
    docs_path: String,
}

static INCUS_VERSIONS: LazyLock<IncusVersions> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../packages/sandbox-contracts/src/incus-versions.json"
    ))
    .expect("incus version manifest")
});

/// Tested Incus release series (`major.minor`), oldest first.
pub fn incus_tested_series() -> &'static [String] {
    &INCUS_VERSIONS.tested_series
}

/// Docs page, relative to the repository's `docs/`, that explains the list.
pub fn incus_tested_versions_doc() -> &'static str {
    &INCUS_VERSIONS.docs_path
}

/// Whether a reported Incus server version (`7.6`, `7.6.2`) belongs to a
/// tested series. Another series, a pre-release or unparseable text is not.
pub fn is_tested_incus_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let number = |part: Option<&str>| {
        part.filter(|p| (1..=4).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u32>().ok())
    };
    let (Some(major), Some(minor)) = (number(parts.next()), number(parts.next())) else {
        return false;
    };
    match parts.next() {
        None => {}
        Some(patch) if number(Some(patch)).is_some() && parts.next().is_none() => {}
        Some(_) => return false,
    }
    let series = format!("{major}.{minor}");
    incus_tested_series().contains(&series)
}

/// A hello `incusVersion` value: non-empty, bounded, version characters only.
pub fn valid_incus_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= INCUS_VERSION_MAX_LEN
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'~'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Case {
        version: String,
        tested: bool,
    }

    #[test]
    fn tested_version_cases_match_the_server() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../fixtures/incus_version_cases.json")).unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            assert_eq!(
                is_tested_incus_version(&case.version),
                case.tested,
                "{:?}",
                case.version
            );
        }
    }

    #[test]
    fn manifest_series_are_tested_and_valid() {
        assert!(!incus_tested_series().is_empty());
        for series in incus_tested_series() {
            assert!(is_tested_incus_version(series), "{series}");
            assert!(valid_incus_version(series), "{series}");
        }
        assert!(incus_tested_versions_doc().starts_with("guide/hosts.md#"));
    }

    #[test]
    fn hello_version_bounds() {
        assert!(valid_incus_version("7.6.1"));
        assert!(valid_incus_version("6.0.5~rc1+git"));
        assert!(!valid_incus_version(""));
        assert!(!valid_incus_version("7.6 beta"));
        assert!(!valid_incus_version(&"7".repeat(INCUS_VERSION_MAX_LEN + 1)));
    }
}
