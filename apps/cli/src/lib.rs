//! Shared implementation for the `wssp` binary.
//!
//! The binary entry point stays thin, while command definitions, config, exit
//! codes, logging, paths, and output helpers live here so they can be tested and
//! documented like normal Rust code.
//!
//! The host side (`wssp host`: the node daemon, its relay, guard and
//! capacity probes) is Linux-only and compiled only there. On other
//! platforms the user commands are the whole CLI and `wssp host` refuses
//! (`commands::host`).

// Everything printed goes through `output` (terminal-safe text, raw byte
// streams); `output::tests::direct_std_streams_are_only_the_audited_ones`
// covers direct writers to the standard streams.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

pub mod api;
pub mod auth;
pub mod cli;
pub mod commands;
pub mod config;
pub mod connect_client;
pub mod display_text;
pub mod exit;
#[cfg(target_os = "linux")]
pub mod guard_report;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod host_process;
pub mod host_role;
pub mod incus_version;
pub mod logging;
pub mod output;
pub mod paths;
#[cfg(target_os = "linux")]
pub mod sandbox_relay;
#[cfg(target_os = "linux")]
pub mod shutdown;
pub mod slug;
pub mod state;
#[cfg(target_os = "linux")]
pub mod storage_capacity;
pub mod tls;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod tunnel_client_exec;
pub mod user_state;
#[cfg(target_os = "linux")]
pub mod vm_capacity;

#[cfg(test)]
mod release_identity;
#[cfg(all(test, target_os = "linux"))]
mod sandbox_relay_protocol_tests {
    include!("sandbox_relay/protocol_test.rs");
}

#[cfg(all(test, target_os = "linux"))]
#[path = "../../../crates/sandbox-runtime/tests/support/managed_child.rs"]
pub(crate) mod managed_child;
