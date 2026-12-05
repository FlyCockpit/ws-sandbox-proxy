#[test]
fn release_guard_version_matches_runtime() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../../crates/sandbox-protocol/fixtures/release_guard_version.json"
    ))
    .unwrap();
    assert_eq!(
        fixture["releaseGuardVersion"].as_u64(),
        Some(u64::from(sandbox_runtime::guard::GUARD_VERSION))
    );
}
