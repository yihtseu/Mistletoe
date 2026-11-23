#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Reference Lean 4 formal verifier engine for the toolchain-agnostic
//! research verification contract in `protocol::research`.
//!
//! The engine enforces the shared soundness policy
//! ([`protocol::research::SoundnessPolicy`]) against Lean artifacts:
//!
//! - The artifact bundle arrives as an in-memory path-to-content map and is
//!   materialized into a fresh temporary directory. The documented entry point
//!   is the file `Main.lean` at the bundle root; verification runs
//!   `lean Main.lean` in that directory (no lake build, single-file
//!   elaboration plus its transitive imports from the bundle).
//! - Specifications live under the `spec/` prefix. The artifact CLI computes
//!   `specification_digest` as
//!   `protocol::research::merkle::prefixed_root("spec", files)` and this
//!   engine recomputes the same digest to detect specification drift.
//! - `content_digest` is `protocol::research::merkle::root(files)` over the
//!   full bundle and is recomputed before any toolchain work; a mismatch is a
//!   hard protocol error, not an outcome.
//! - `evidence_digest` commits to the framed encoding documented on
//!   [`LeanEngine::verify`]; it contains no wall-clock timestamps or local
//!   paths, so identical runs produce identical evidence.

pub use protocol::{self, Error, Result};

mod engine;
mod scan;
mod toolchain;

pub use engine::LeanEngine;
pub use toolchain::Toolchain;
