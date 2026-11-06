#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Deterministic office activities with optional, backwards-compatible game composition.
#[cfg(feature = "game")]
pub mod game;
pub mod office;

#[cfg(feature = "game")]
pub use game::{EventAction, EventsDomain, EventsState, points, workflows};
#[cfg(feature = "documents")]
pub use office::documents;
pub use office::{Event, Phase, Task, Window, files};

const MAX_RECORDS: usize = 10_000;
