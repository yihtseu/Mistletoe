#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Deterministic office activities, files, reports, and AI budgets.
pub mod office;

#[cfg(feature = "documents")]
pub use office::documents;
pub use office::{Event, Phase, Task, Window, files};

pub const MAX_RECORDS: usize = 10_000;
