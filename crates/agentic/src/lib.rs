#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod adaptive;
mod arguments;
pub mod artifact;
pub mod bridge;
pub mod config;
pub mod content;
pub mod contributions;
pub mod delegation;
pub mod directory;
pub mod discovery;
pub mod domains;
pub mod executor;
mod membership;
mod page;
pub mod partitions;
pub mod reference;
pub mod replication;
pub mod resources;
pub mod scheduler;
pub mod server;
pub mod settlement;
pub mod verification;
pub mod wire;
pub mod worker;
#[cfg(feature = "zkvm")]
pub mod zkvm;

pub use domains::Domains;
pub use protocol::{Error, Result};
pub use state::agentic::Agentic;

pub const SERVICE: &str = "agentic";
pub const MAX_WIRE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_REQUEST_BYTES: usize = 2 * protocol::MAX_FRAME;
pub const REQUEST_TTL_MS: u64 = 30_000;
pub const EXECUTION_COMMIT_MARGIN_MS: u64 = 5_000;
