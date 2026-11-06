//! Game composition retained for compatibility until migration to the game host.
mod domain;
pub mod points;
pub mod workflows;

pub use crate::office::activities::{Event, Phase, Task, Window};
pub use domain::{EventAction, EventsDomain, EventsState};
