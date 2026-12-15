use crate::{AddressProtocol, Error, Multiaddr, PeerId};
use ipnet::IpNet;
use libp2p::{
    core::{Endpoint, transport::PortUse},
    swarm::{
        ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
        THandlerOutEvent, ToSwarm,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::IpAddr,
    sync::Arc,
    task::{Context, Poll},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingPolicy {
    pub preferred_networks: Vec<IpNet>,
    pub excluded_networks: Vec<IpNet>,
    pub advertised_networks: Option<Vec<IpNet>>,
    pub external_addresses: Vec<Multiaddr>,
    pub dial_concurrency: u8,
}

impl Default for RoutingPolicy {
    fn default() -> Self {
        Self {
            preferred_networks: Vec::new(),
            excluded_networks: Vec::new(),
            advertised_networks: None,
            external_addresses: Vec::new(),
            dial_concurrency: 3,
        }
    }
}

fn ip(address: &Multiaddr) -> Option<IpAddr> {
    address
        .iter()
        .find_map(|part| match part {
            AddressProtocol::Ip4(ip) => Some(ip.into()),
            AddressProtocol::Ip6(ip) => Some(ip.into()),
            _ => None,
        })
        .map(|ip: IpAddr| ip.to_canonical())
}

impl RoutingPolicy {
    pub(crate) fn allows(&self, address: &Multiaddr) -> bool {
        ip(address).is_none_or(|ip| {
            !ip.is_unspecified()
                && !self
                    .excluded_networks
                    .iter()
                    .any(|network| network.contains(&ip))
        })
    }

    pub(crate) fn advertises(&self, address: &Multiaddr) -> bool {
        self.allows(address)
            && self.advertised_networks.as_ref().is_none_or(|nets| {
                ip(address).is_some_and(|ip| nets.iter().any(|net| net.contains(&ip)))
            })
    }

    pub(crate) fn priority(&self, address: &Multiaddr) -> usize {
        let Some(ip) = ip(address) else {
            return self.preferred_networks.len();
        };
        self.preferred_networks
            .iter()
            .position(|net| net.contains(&ip))
            .unwrap_or_else(|| {
                self.preferred_networks.len()
                    + usize::from(
                        ip.is_loopback()
                            || match ip {
                                IpAddr::V4(ip) => ip.is_link_local(),
                                IpAddr::V6(ip) => ip.is_unicast_link_local(),
                            },
                    )
            })
    }

    pub(crate) fn order(&self, addresses: &mut Vec<Multiaddr>) {
        let mut seen = HashSet::new();
        addresses.retain(|addr| self.allows(addr) && seen.insert(addr.clone()));
        addresses.sort_by_key(|addr| self.priority(addr));
    }
}

pub(crate) struct Routed<B> {
    pub inner: B,
    pub policy: Arc<RoutingPolicy>,
}

impl<B: NetworkBehaviour> NetworkBehaviour for Routed<B> {
    type ConnectionHandler = B::ConnectionHandler;
    type ToSwarm = B::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner
            .handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner
            .handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if addresses.iter().any(|addr| !self.policy.allows(addr)) {
            return Err(ConnectionDenied::new(Error::Denied));
        }
        let mut candidates = self
            .inner
            .handle_pending_outbound_connection(id, peer, addresses, role)?;
        self.policy.order(&mut candidates);
        Ok(candidates)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role: Endpoint,
        port: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if !self.policy.allows(addr) {
            return Err(ConnectionDenied::new(Error::Denied));
        }
        self.inner
            .handle_established_outbound_connection(id, peer, addr, role, port)
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        match event {
            FromSwarm::NewListenAddr(e) if !self.policy.advertises(e.addr) => return,
            FromSwarm::ExpiredListenAddr(e) if !self.policy.advertises(e.addr) => return,
            FromSwarm::NewExternalAddrCandidate(e) if !self.policy.advertises(e.addr) => return,
            FromSwarm::ExternalAddrConfirmed(e)
                if !self.policy.advertises(e.addr)
                    && !self.policy.external_addresses.contains(e.addr) =>
            {
                return;
            }
            FromSwarm::NewExternalAddrOfPeer(e) if !self.policy.allows(e.addr) => return,
            _ => {}
        }
        self.inner.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer: PeerId,
        id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer, id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}
