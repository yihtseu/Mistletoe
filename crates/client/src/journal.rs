//! Relay journal requests without loading or using the caller's private key.
use crate::{Node, PeerId, Result, protocol::McpEnvelope};
pub use authority::journal::*;
use state::Domain;

/// Send through the caller-owned relay node and verify the authority response.
pub async fn request_delegated<D: Domain>(
    node: &Node,
    peer: PeerId,
    genesis_hash: &str,
    request: Request,
    delegation: Option<McpEnvelope>,
    protocol: &'static str,
) -> Result<Response<D>> {
    request_exchange(
        node,
        peer,
        &Exchange {
            genesis_hash: genesis_hash.into(),
            delegation,
            request,
        },
        protocol,
    )
    .await
}

pub use crate::trust::history_since;
