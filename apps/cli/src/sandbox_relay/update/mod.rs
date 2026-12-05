//! Host-pinned self replacement with durable rollback and an independent dead-man.
pub mod agent;
pub mod deadman;
pub mod gate;
pub mod install;
pub mod session;
pub mod state;

pub const DEFAULT_RELEASE_BASE: &str =
    "https://github.com/FlyCockpit/ws-sandbox-proxy/releases/download";

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;

#[cfg(test)]
mod agent_tests;
#[cfg(test)]
mod deadman_tests;
#[cfg(test)]
mod install_tests;
#[cfg(test)]
mod test_support;

#[cfg(test)]
mod regression_tests;

#[cfg(test)]
mod review_tests;

#[cfg(test)]
mod round3_tests;

#[cfg(test)]
mod round4_tests;
