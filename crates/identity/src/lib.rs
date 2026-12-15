#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Device identity without network transport.
mod identity;
pub use identity::{Identity, PublicKey, verify_device_signature, verify_transport_binding};
pub use libp2p_identity::{Keypair, PeerId};
pub use protocol::{Error, Result};

pub mod mcp_envelope;
pub mod trust;
