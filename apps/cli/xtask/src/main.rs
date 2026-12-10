//! Project automation for the CLI workspace.
//!
//! Run via the `cargo xtask` alias (see `.cargo/config.toml`):
//!
//!   cargo xtask sync-docs         # regenerate harness mirrors
//!   cargo xtask sync-docs --check # CI: fail on drift
//!   cargo xtask vendored-russh --check # CI: third_party/russh-0.65.4 is the crate plus its patch, in use
//!   cargo xtask vendored-russh --advisories # CI: RustSec advisories cargo-deny cannot see
//!   cargo xtask vendored-russh --update <version> # move the vendored copy (third_party/README.md)
//!   cargo xtask leak-check -- <command…> # CI (Linux): fail when a process the command started outlives it
//!
//! Written in Rust (not bash) so it behaves identically on every platform and
//! needs no tools beyond cargo.

mod leak;
mod sync;
mod vendored;

use std::sync::OnceLock;

use anyhow::Result;
use clap::{Parser, Subcommand};

static CRYPTO_PROVIDER: OnceLock<Result<(), String>> = OnceLock::new();

const EXPECTED_KX_GROUPS: [rustls::NamedGroup; 4] = [
    rustls::NamedGroup::X25519MLKEM768,
    rustls::NamedGroup::X25519,
    rustls::NamedGroup::secp256r1,
    rustls::NamedGroup::secp384r1,
];

fn verify_provider(provider: &rustls::crypto::CryptoProvider) -> std::result::Result<(), String> {
    if provider.fips() {
        return Err("rustls crypto provider must not run in FIPS mode".to_owned());
    }
    let groups: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    if groups != EXPECTED_KX_GROUPS {
        return Err(format!(
            "rustls crypto provider key-exchange groups {groups:?} do not match expected {EXPECTED_KX_GROUPS:?}"
        ));
    }
    Ok(())
}

pub(crate) fn install_crypto_provider() -> Result<()> {
    CRYPTO_PROVIDER
        .get_or_init(|| {
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            verify_provider(&provider)?;
            provider.install_default().map_err(|_| {
                "another rustls crypto provider was already installed before xtask initialized TLS"
                    .to_owned()
            })?;
            let active = rustls::crypto::CryptoProvider::get_default()
                .ok_or_else(|| "rustls crypto provider was not installed".to_owned())?;
            verify_provider(active)
        })
        .clone()
        .map_err(|message| anyhow::anyhow!("{message}"))
}

#[derive(Parser)]
#[command(name = "xtask", about = "Project automation tasks")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Regenerate harness-specific docs (CLAUDE.md, .cursorrules) from AGENTS.md.
    SyncDocs(sync::Args),
    /// Check, audit or upgrade the vendored `third_party/russh-0.65.4`.
    VendoredRussh(vendored::Args),
    /// Run a test command; fail when a process it started outlives it (Linux).
    LeakCheck(leak::Args),
}

fn main() -> Result<()> {
    install_crypto_provider()?;
    match Cli::parse().command {
        Command::SyncDocs(args) => sync::run(args),
        Command::VendoredRussh(args) => vendored::run(args),
        Command::LeakCheck(args) => leak::run(args),
    }
}

/// Locate the workspace root (the directory containing the root `Cargo.toml`
/// with a `[workspace]` table) by walking up from this crate.
fn workspace_root() -> std::path::PathBuf {
    // CARGO_MANIFEST_DIR for xtask is `<root>/xtask`; its parent is the root.
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask is always nested under the workspace root")
        .to_path_buf()
}
