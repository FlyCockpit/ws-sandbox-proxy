//! Isolated-process proof that wssp's TLS helpers install the single
//! process-wide non-FIPS `aws-lc-rs` provider with `prefer-post-quantum`
//! automatically when `install_crypto_provider()` was not called first.

use std::sync::Arc;

#[test]
fn tls_builders_install_aws_lc_rs_prefer_pq_provider_without_prior_init() {
    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "test must start with no process-wide rustls provider installed"
    );

    let wss_config = wssp::tls::Trust::default()
        .wss_client_config()
        .expect("default wss config installs provider");
    assert_eq!(
        wss_config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );
    assert!(!wss_config.crypto_provider().fips());

    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("process-wide rustls provider must be installed");
    assert!(Arc::ptr_eq(installed, wss_config.crypto_provider()));
    assert!(!installed.fips());
    assert_eq!(
        installed
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );

    // Subsequent installation and every other centralized builder reuse the same provider.
    wssp::tls::install_crypto_provider().expect("install_crypto_provider is idempotent");
    let _agent = wssp::tls::Trust::default()
        .http_agent(ureq::Agent::config_builder().build())
        .expect("http_agent succeeds with installed provider");
    let connector = wssp::tls::ws_connector(None, true)
        .expect("ws_connector succeeds")
        .expect("wss needs a TLS connector");
    assert!(matches!(connector, tungstenite::Connector::Rustls(_)));
    assert!(
        wssp::tls::ws_connector(None, false)
            .expect("plain ws returns None")
            .is_none()
    );

    #[cfg(target_os = "linux")]
    {
        let _idle = wssp::tls::Trust::http_agent_from(
            None,
            ureq::Agent::config_builder().build(),
            std::time::Duration::from_secs(5),
        )
        .expect("http_agent_from succeeds with installed provider");
    }

    // Verify individual entry points also initialize the provider from scratch
    // in a fresh process with no prior TLS setup.
    let exe = std::env::current_exe().expect("current test binary");
    for probe in [
        "fresh_process_http_agent_initializes_provider",
        "fresh_process_ws_connector_initializes_provider",
    ] {
        let status = std::process::Command::new(&exe)
            .args(["--exact", probe, "--ignored"])
            .status()
            .expect("spawn fresh provider init probe");
        assert!(status.success(), "{probe} failed: {status}");
    }
}

#[test]
#[ignore = "invoked in a fresh child by tls_builders_install_aws_lc_rs_prefer_pq_provider_without_prior_init"]
fn fresh_process_http_agent_initializes_provider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let _agent = wssp::tls::Trust::default()
        .http_agent(ureq::Agent::config_builder().build())
        .expect("http_agent initializes process-wide provider");
    let installed = rustls::crypto::CryptoProvider::get_default().expect("provider installed");
    assert!(!installed.fips());
    assert_eq!(
        installed
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );
}

#[test]
#[ignore = "invoked in a fresh child by tls_builders_install_aws_lc_rs_prefer_pq_provider_without_prior_init"]
fn fresh_process_ws_connector_initializes_provider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    let connector = wssp::tls::ws_connector(None, true)
        .expect("ws_connector initializes process-wide provider")
        .expect("wss needs TLS connector");
    assert!(matches!(connector, tungstenite::Connector::Rustls(_)));
    let installed = rustls::crypto::CryptoProvider::get_default().expect("provider installed");
    assert!(!installed.fips());
    assert_eq!(
        installed
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );
}
