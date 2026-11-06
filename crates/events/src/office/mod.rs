//! Game-independent office records, activity policies, files, reports, and AI budgets.
pub mod activities;
#[cfg(feature = "documents")]
pub mod documents;
pub mod files;
pub mod points;
pub mod workflows;

pub use activities::{Event, Phase, Task, Window};
