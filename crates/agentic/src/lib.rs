#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod artifact;
pub mod bridge;
pub mod config;
pub mod domains;
pub mod executor;
pub mod server;
pub mod wire;

pub use domains::Domains;
pub use protocol::{Error, Result};
pub use state::agentic::Agentic;

pub const SERVICE: &str = "agentic";
pub const MAX_WIRE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 2 * protocol::MAX_FRAME;
pub const REQUEST_TTL_MS: u64 = 30_000;
pub const EXECUTION_LEASE_MS: u64 = 60_000;
pub const EXECUTION_TIMEOUT_MS: u64 = 30_000;
pub const EXECUTION_COMMIT_MARGIN_MS: u64 = 5_000;
