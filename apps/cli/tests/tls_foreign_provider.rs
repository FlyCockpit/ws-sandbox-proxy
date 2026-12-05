//! Isolated-process proof that every wssp TLS entry point fails closed (no
//! silent fallback) if a foreign rustls crypto provider was already installed.

#[allow(dead_code)]
#[path = "../test-support/certificates.rs"]
mod certificates;

#[test]
fn all_tls_entry_points_fail_closed_when_foreign_provider_is_installed() {
    let mut foreign = rustls::crypto::aws_lc_rs::default_provider();
    foreign
        .kx_groups
        .retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
    assert_ne!(
        foreign.kx_groups.first().map(|g| g.name()),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    foreign
        .install_default()
        .expect("pre-installing foreign provider in fresh process must succeed");

    let err = wssp::tls::install_crypto_provider()
        .expect_err("install_crypto_provider must refuse a pre-installed foreign provider");
    assert!(
        err.to_string().contains("already installed"),
        "unexpected error: {err}"
    );

    assert!(
        wssp::tls::default_client_config().is_err(),
        "default_client_config must fail closed"
    );
    assert!(
        wssp::tls::Trust::default().wss_client_config().is_err(),
        "wss_client_config must fail closed"
    );
    assert!(
        wssp::tls::Trust::default()
            .http_agent(ureq::Agent::config_builder().build())
            .is_err(),
        "http_agent must fail closed"
    );
    assert!(
        wssp::tls::ws_connector(None, true).is_err(),
        "ws_connector(None, true) must fail closed"
    );

    let certs = certificates::generate();
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &certs.ca_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(
        wssp::tls::Trust::load(Some(&ca_path)).is_err(),
        "Trust::load with extra CA must fail closed"
    );

    #[cfg(target_os = "linux")]
    {
        assert!(
            wssp::tls::Trust::http_agent_from(
                None,
                ureq::Agent::config_builder().build(),
                std::time::Duration::from_secs(5),
            )
            .is_err(),
            "http_agent_from must fail closed"
        );
        assert!(
            wssp::sandbox_relay::credentials::proxy::upstream::webpki_client_config().is_none(),
            "credential proxy upstream default config must fail closed"
        );
    }
}
