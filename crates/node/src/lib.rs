#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Authenticated service transport and admission.
pub use identity::Identity;
pub use ipnet::IpNet;
pub use libp2p::multiaddr::Protocol as AddressProtocol;
pub use libp2p::{Multiaddr, PeerId, Stream};
pub use protocol::{self, Error, Result};
mod access;
mod node;
mod routing;
pub use routing::RoutingPolicy;
mod service;
pub use access::AccessPolicy;
pub use node::{
    IncomingSession, Node, NodeConfig, RelayConfig, SessionPolicy, SessionStream, attribute_session,
};
pub use service::{Service, ServiceId};
