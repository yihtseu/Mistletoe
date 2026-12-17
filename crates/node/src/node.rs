use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent, behaviour::toggle::Toggle};
use libp2p::{
    Multiaddr, PeerId, Stream, StreamProtocol, Swarm, SwarmBuilder, autonat, dcutr, identify, kad,
    mdns, noise, ping, relay, tcp, yamux,
};
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout, timeout_at},
};

use crate::{AccessPolicy, Error, Identity, Result, Service, ServiceId, protocol::*};
use crate::{RoutingPolicy, routing::Routed};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_CAPACITY: usize = 64;
const DISCOVERY_CONCURRENCY: usize = 8;
const DISCONNECTED_IDENTITY_CAPACITY: usize = 1024;

const BIND_KIND_PROOF: u8 = 0;
const BIND_KIND_LOOKUP: u8 = 1;

struct TransportBind {
    public_key: Vec<u8>,
    signature: Vec<u8>,
}

async fn write_bind_frame(stream: &mut Stream, bind: &TransportBind) -> Result<()> {
    if bind.public_key.len() != protocol::ML_DSA_65_PUBLIC_KEY_BYTES
        || bind.signature.len() != protocol::ML_DSA_65_SIGNATURE_BYTES
    {
        return Err(Error::Protocol("invalid identity binding length".into()));
    }
    stream
        .write_all(&[BIND_KIND_PROOF])
        .await
        .map_err(network)?;
    stream.write_all(&bind.public_key).await.map_err(network)?;
    stream.write_all(&bind.signature).await.map_err(network)?;
    stream.flush().await.map_err(network)?;
    Ok(())
}

async fn read_bind_payload(stream: &mut Stream) -> Result<TransportBind> {
    let mut public_key = vec![0u8; protocol::ML_DSA_65_PUBLIC_KEY_BYTES];
    let mut signature = vec![0u8; protocol::ML_DSA_65_SIGNATURE_BYTES];
    stream.read_exact(&mut public_key).await.map_err(network)?;
    stream.read_exact(&mut signature).await.map_err(network)?;
    Ok(TransportBind {
        public_key,
        signature,
    })
}

async fn read_bind_frame(stream: &mut Stream) -> Result<TransportBind> {
    let mut kind = [0u8; 1];
    stream.read_exact(&mut kind).await.map_err(network)?;
    if kind[0] != BIND_KIND_PROOF {
        return Err(Error::Protocol(
            "unexpected identity binding message".into(),
        ));
    }
    read_bind_payload(stream).await
}

fn split_circuit_address(address: &Multiaddr) -> Option<(Multiaddr, PeerId, Option<PeerId>)> {
    let parts: Vec<_> = address.iter().collect();
    let circuit_idx = parts
        .iter()
        .position(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))?;
    let mut relay_addr = Multiaddr::empty();
    let mut relay_peer = None;
    for part in &parts[..circuit_idx] {
        if let libp2p::multiaddr::Protocol::P2p(peer) = part {
            relay_peer = Some(*peer);
        }
        relay_addr.push(part.clone());
    }
    let relay_peer = relay_peer?;
    let target_peer = parts[circuit_idx + 1..].iter().find_map(|p| {
        if let libp2p::multiaddr::Protocol::P2p(peer) = p {
            Some(*peer)
        } else {
            None
        }
    });
    Some((relay_addr, relay_peer, target_peer))
}

#[derive(Default)]
struct PeerBindings {
    transport_to_identity: HashMap<PeerId, PeerId>,
    identity_to_transport: HashMap<PeerId, PeerId>,
    disconnected: hashlink::LinkedHashMap<PeerId, PeerId>,
}

impl PeerBindings {
    fn verified_peers<'a>(&self, transports: impl Iterator<Item = &'a PeerId>) -> Vec<PeerId> {
        let mut peers: Vec<_> = transports
            .filter_map(|transport| self.transport_to_identity.get(transport).copied())
            .filter(|identity| self.identity_to_transport.contains_key(identity))
            .collect();
        peers.sort_unstable();
        peers.dedup();
        peers
    }
}

struct SharedBindings {
    map: RwLock<PeerBindings>,
    changed: watch::Sender<u64>,
}

impl SharedBindings {
    fn new() -> Self {
        let (changed, _) = watch::channel(0u64);
        Self {
            map: RwLock::new(PeerBindings::default()),
            changed,
        }
    }

    async fn insert(&self, transport: PeerId, identity: PeerId) {
        let mut map = self.map.write().await;
        if let Some(old_identity) = map.transport_to_identity.insert(transport, identity)
            && old_identity != identity
            && map.identity_to_transport.get(&old_identity) == Some(&transport)
        {
            map.identity_to_transport.remove(&old_identity);
        }
        map.identity_to_transport.insert(identity, transport);
        map.disconnected.remove(&transport);
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    async fn remove_transport(&self, transport: PeerId) {
        let mut map = self.map.write().await;
        if let Some(identity) = map.transport_to_identity.remove(&transport) {
            if map.identity_to_transport.get(&identity) == Some(&transport) {
                map.identity_to_transport.remove(&identity);
            }
            map.disconnected.insert(transport, identity);
            if map.disconnected.len() > DISCONNECTED_IDENTITY_CAPACITY {
                map.disconnected.pop_front();
            }
        }
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    async fn identity_for(&self, transport: PeerId) -> Option<PeerId> {
        self.map
            .read()
            .await
            .transport_to_identity
            .get(&transport)
            .copied()
    }

    async fn known_identity_for(&self, transport: PeerId) -> Option<PeerId> {
        let map = self.map.read().await;
        map.transport_to_identity
            .get(&transport)
            .or_else(|| map.disconnected.get(&transport))
            .copied()
    }

    async fn transport_for(&self, identity: PeerId) -> Option<PeerId> {
        self.map
            .read()
            .await
            .identity_to_transport
            .get(&identity)
            .copied()
    }

    async fn wait_identity(&self, transport: PeerId) -> Result<PeerId> {
        let mut rx = self.changed.subscribe();
        timeout(REQUEST_TIMEOUT, async {
            loop {
                if let Some(identity) = self.identity_for(transport).await {
                    return Ok(identity);
                }
                rx.changed().await.map_err(|_| Error::Stopped)?;
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn wait_transport(&self, identity: PeerId) -> Result<PeerId> {
        let mut rx = self.changed.subscribe();
        timeout(Duration::from_secs(1), async {
            loop {
                if let Some(transport) = self.transport_for(identity).await {
                    return Ok(transport);
                }
                rx.changed().await.map_err(|_| Error::Stopped)?;
            }
        })
        .await
        .map_err(|_| Error::Network("peer not connected".into()))?
    }
}

enum BindOutcome {
    Verified {
        transport: PeerId,
        identity: PeerId,
    },
    Failed {
        transport: PeerId,
        id: libp2p::swarm::ConnectionId,
    },
}

pub struct IncomingStreams {
    rx: mpsc::Receiver<(PeerId, Stream)>,
    task: JoinHandle<()>,
}

impl IncomingStreams {
    fn new(mut inner: libp2p_stream::IncomingStreams, bindings: Arc<SharedBindings>) -> Self {
        let (tx, rx) = mpsc::channel(128);
        let task = tokio::spawn(async move {
            while let Some((transport, stream)) = inner.next().await {
                if let Some(identity) = bindings.identity_for(transport).await {
                    if tx.send((identity, stream)).await.is_err() {
                        break;
                    }
                    continue;
                }
                let bindings = bindings.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Ok(identity) = bindings.wait_identity(transport).await {
                        let _ = tx.send((identity, stream)).await;
                    }
                });
            }
        });
        Self { rx, task }
    }

    pub async fn next(&mut self) -> Option<(PeerId, Stream)> {
        self.rx.recv().await
    }
}

impl Drop for IncomingStreams {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn strip_p2p_suffix(address: &Multiaddr) -> Option<(Multiaddr, PeerId)> {
    let mut parts: Vec<_> = address.iter().collect();
    let Some(libp2p::multiaddr::Protocol::P2p(peer)) = parts.pop() else {
        return None;
    };
    while matches!(parts.last(), Some(libp2p::multiaddr::Protocol::P2p(prev)) if *prev == peer) {
        parts.pop();
    }
    let mut stripped = Multiaddr::empty();
    for part in parts {
        stripped.push(part);
    }
    Some((stripped, peer))
}

/// Requires the selected attribute for trusted sessions and tracks changes to its value.
pub fn attribute_session(kind: impl Into<String>) -> SessionPolicy {
    let kind = kind.into();
    Arc::new(move |state, member| state.attribute(member, &kind).map(str::to_owned))
}

pub type SessionPolicy =
    Arc<dyn Fn(&identity::trust::TrustState, &str) -> Option<String> + Send + Sync>;

struct SessionPolicies {
    changes: watch::Receiver<()>,
    extension: Option<SessionPolicy>,
}

/// Bounds apply equally to standalone and embedded relay hosts.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub max_reservations: usize,
    pub max_circuits: usize,
    pub max_circuit_bytes: u64,
    pub max_circuit_duration: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_reservations: 128,
            max_circuits: 128,
            max_circuit_bytes: 256 * 1024 * 1024,
            max_circuit_duration: Duration::from_secs(3600),
        }
    }
}

#[derive(Clone)]
pub struct NodeConfig {
    pub namespace: Namespace,
    pub listen: Vec<Multiaddr>,
    pub routing: RoutingPolicy,
    pub relay: Option<RelayConfig>,
    pub hole_punching: bool,
    pub max_sessions: usize,
    /// Stable nodes may serve DHT queries; consumer nodes remain clients.
    pub discovery_server: bool,
    pub lan_discovery: bool,
    pub bootstrap: Vec<Multiaddr>,
    /// Optional binding for trusted sessions. A policy returning `None` denies admission;
    /// a changed or removed binding closes the session. No policy retains live trust checks.
    /// Defaults to `None`; hosts can select `attribute_session(kind)`.
    pub session_policy: Option<SessionPolicy>,
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("namespace", &self.namespace)
            .field("listen", &self.listen)
            .field("routing", &self.routing)
            .field("relay", &self.relay)
            .field("hole_punching", &self.hole_punching)
            .field("max_sessions", &self.max_sessions)
            .field("discovery_server", &self.discovery_server)
            .field("lan_discovery", &self.lan_discovery)
            .field("bootstrap", &self.bootstrap)
            .field(
                "session_policy",
                &self.session_policy.as_ref().map(|_| "custom"),
            )
            .finish()
    }
}

impl NodeConfig {
    pub fn new(namespace: Namespace) -> Self {
        Self {
            namespace,
            listen: vec![
                Multiaddr::empty()
                    .with(libp2p::multiaddr::Protocol::Ip4(
                        std::net::Ipv4Addr::UNSPECIFIED,
                    ))
                    .with(libp2p::multiaddr::Protocol::Udp(0))
                    .with(libp2p::multiaddr::Protocol::QuicV1),
            ],
            routing: RoutingPolicy::default(),
            relay: None,
            hole_punching: true,
            max_sessions: 128,
            discovery_server: false,
            lan_discovery: false,
            bootstrap: Vec::new(),
            session_policy: None,
        }
    }
}

struct UnitOutHandler<H>(H);

impl<H> libp2p::swarm::ConnectionHandler for UnitOutHandler<H>
where
    H: libp2p::swarm::ConnectionHandler<
            FromBehaviour = std::convert::Infallible,
            ToBehaviour = std::convert::Infallible,
        >,
{
    type FromBehaviour = ();
    type ToBehaviour = ();
    type InboundProtocol = H::InboundProtocol;
    type OutboundProtocol = H::OutboundProtocol;
    type InboundOpenInfo = H::InboundOpenInfo;
    type OutboundOpenInfo = H::OutboundOpenInfo;

    fn listen_protocol(
        &self,
    ) -> libp2p::swarm::SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        self.0.listen_protocol()
    }

    fn on_behaviour_event(&mut self, (): Self::FromBehaviour) {}

    fn connection_keep_alive(&self) -> bool {
        self.0.connection_keep_alive()
    }

    fn on_connection_event(
        &mut self,
        event: libp2p::swarm::handler::ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        self.0.on_connection_event(event);
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<
        libp2p::swarm::ConnectionHandlerEvent<
            Self::OutboundProtocol,
            Self::OutboundOpenInfo,
            Self::ToBehaviour,
        >,
    > {
        self.0
            .poll(cx)
            .map(|event| event.map_custom(|never| match never {}))
    }
}

struct NonEmptyOut<B>(B);

impl<B> libp2p::swarm::NetworkBehaviour for NonEmptyOut<B>
where
    B: libp2p::swarm::NetworkBehaviour,
    B::ConnectionHandler: libp2p::swarm::ConnectionHandler<
            FromBehaviour = std::convert::Infallible,
            ToBehaviour = std::convert::Infallible,
        >,
{
    type ConnectionHandler = UnitOutHandler<B::ConnectionHandler>;
    type ToSwarm = B::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<(), libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)
            .map(UnitOutHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: libp2p::core::Endpoint,
    ) -> std::result::Result<Vec<Multiaddr>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: libp2p::core::Endpoint,
        port_use: libp2p::core::transport::PortUse,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )
            .map(UnitOutHandler)
    }

    fn on_swarm_event(&mut self, event: libp2p::swarm::FromSwarm) {
        self.0.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: libp2p::swarm::ConnectionId,
        (): libp2p::swarm::THandlerOutEvent<Self>,
    ) {
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>>
    {
        self.0
            .poll(cx)
            .map(|event| event.map_in(|never| match never {}))
    }
}

struct ConnectionLimits(NonEmptyOut<libp2p::connection_limits::Behaviour>);

impl libp2p::swarm::NetworkBehaviour for ConnectionLimits {
    type ConnectionHandler = UnitOutHandler<libp2p::swarm::dummy::ConnectionHandler>;
    type ToSwarm = ();

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<(), libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: libp2p::core::Endpoint,
    ) -> std::result::Result<Vec<Multiaddr>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: libp2p::core::Endpoint,
        port_use: libp2p::core::transport::PortUse,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn on_swarm_event(&mut self, event: libp2p::swarm::FromSwarm) {
        self.0.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: libp2p::swarm::ConnectionId,
        (): libp2p::swarm::THandlerOutEvent<Self>,
    ) {
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>>
    {
        self.0
            .poll(cx)
            .map(|event| event.map_out(|never| match never {}))
    }
}

struct UnitInHandler<H>(H);

impl<H> libp2p::swarm::ConnectionHandler for UnitInHandler<H>
where
    H: libp2p::swarm::ConnectionHandler<FromBehaviour = std::convert::Infallible>,
{
    type FromBehaviour = ();
    type ToBehaviour = H::ToBehaviour;
    type InboundProtocol = H::InboundProtocol;
    type OutboundProtocol = H::OutboundProtocol;
    type InboundOpenInfo = H::InboundOpenInfo;
    type OutboundOpenInfo = H::OutboundOpenInfo;

    fn listen_protocol(
        &self,
    ) -> libp2p::swarm::SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        self.0.listen_protocol()
    }

    fn on_behaviour_event(&mut self, (): Self::FromBehaviour) {}

    fn connection_keep_alive(&self) -> bool {
        self.0.connection_keep_alive()
    }

    fn on_connection_event(
        &mut self,
        event: libp2p::swarm::handler::ConnectionEvent<
            Self::InboundProtocol,
            Self::OutboundProtocol,
            Self::InboundOpenInfo,
            Self::OutboundOpenInfo,
        >,
    ) {
        self.0.on_connection_event(event);
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<
        libp2p::swarm::ConnectionHandlerEvent<
            Self::OutboundProtocol,
            Self::OutboundOpenInfo,
            Self::ToBehaviour,
        >,
    > {
        self.0.poll(cx)
    }
}

struct NonEmptyIn<B>(B);

impl<B> libp2p::swarm::NetworkBehaviour for NonEmptyIn<B>
where
    B: libp2p::swarm::NetworkBehaviour,
    B::ConnectionHandler:
        libp2p::swarm::ConnectionHandler<FromBehaviour = std::convert::Infallible>,
{
    type ConnectionHandler = UnitInHandler<B::ConnectionHandler>;
    type ToSwarm = B::ToSwarm;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<(), libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)
            .map(UnitInHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: libp2p::core::Endpoint,
    ) -> std::result::Result<Vec<Multiaddr>, libp2p::swarm::ConnectionDenied> {
        self.0.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: libp2p::swarm::ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: libp2p::core::Endpoint,
        port_use: libp2p::core::transport::PortUse,
    ) -> std::result::Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        self.0
            .handle_established_outbound_connection(
                connection_id,
                peer,
                addr,
                role_override,
                port_use,
            )
            .map(UnitInHandler)
    }

    fn on_swarm_event(&mut self, event: libp2p::swarm::FromSwarm) {
        self.0.on_swarm_event(event);
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: libp2p::swarm::ConnectionId,
        event: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
        self.0
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>>
    {
        self.0
            .poll(cx)
            .map(|event| event.map_in(|never| match never {}))
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    // Reject excess connections before protocol handlers record them.
    limits: ConnectionLimits,
    kad: kad::Behaviour<kad::store::MemoryStore>,
    mdns: Toggle<NonEmptyOut<mdns::tokio::Behaviour>>,
    autonat: autonat::Behaviour,
    identify: identify::Behaviour,
    ping: NonEmptyIn<ping::Behaviour>,
    streams: NonEmptyOut<libp2p_stream::Behaviour>,
    relay_client: relay::client::Behaviour,
    relay_server: Toggle<relay::Behaviour>,
    dcutr: Toggle<dcutr::Behaviour>,
}

type Catalog = Arc<RwLock<HashMap<ServiceId, Service>>>;

enum Command {
    Dial(Multiaddr, oneshot::Sender<Result<()>>),
    DialCircuit(Multiaddr, PeerId, oneshot::Sender<Result<()>>),
    Listen(Multiaddr, oneshot::Sender<Result<()>>),
    External(Multiaddr),
    Provide(ServiceId, oneshot::Sender<Result<()>>),
    Withdraw(ServiceId),
    Discover(kad::RecordKey, oneshot::Sender<Result<Vec<PeerId>>>),
    Peers(oneshot::Sender<Vec<PeerId>>),
    PeerAddresses(PeerId, oneshot::Sender<Vec<Multiaddr>>),
    DialPeer(PeerId, oneshot::Sender<Result<()>>),
    Shutdown(oneshot::Sender<Result<()>>),
}

/// An authorized byte stream. The permit keeps admission bounded until dropped.
pub struct IncomingSession {
    pub peer: PeerId,
    pub service: ServiceId,
    pub stream: SessionStream,
    pub claims: Option<Vec<u8>>,
    pub(crate) _permit: OwnedSemaphorePermit,
}

/// Running node. Dropping it stops the swarm and cancels its protocol tasks.
pub struct Node {
    dialer: Dialer,
    namespace: Namespace,
    peer: PeerId,
    local_transport: PeerId,
    commands: mpsc::Sender<Command>,
    control: libp2p_stream::Control,
    bindings: Arc<SharedBindings>,
    catalog: Catalog,
    policy_changes: watch::Sender<()>,
    addresses: watch::Receiver<Vec<Multiaddr>>,
    incoming: Option<mpsc::Receiver<IncomingSession>>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Node {
    /// Application protocols must authenticate/authorize every operation themselves.
    pub fn accept_protocol(&self, protocol: &str) -> Result<IncomingStreams> {
        let inner = self
            .control
            .clone()
            .accept(
                StreamProtocol::try_from_owned(self.namespace.resolve_protocol(protocol))
                    .map_err(network)?,
            )
            .map_err(network)?;
        Ok(IncomingStreams::new(inner, self.bindings.clone()))
    }

    pub async fn open_protocol(&self, peer: PeerId, protocol: &str) -> Result<Stream> {
        let transport = self.bindings.wait_transport(peer).await?;
        timeout(
            REQUEST_TIMEOUT,
            self.control.clone().open_stream(
                transport,
                StreamProtocol::try_from_owned(self.namespace.resolve_protocol(protocol))
                    .map_err(network)?,
            ),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(network)
    }
    pub async fn start(identity: Identity, config: NodeConfig) -> Result<Self> {
        config.namespace.validate()?;
        let namespace = config.namespace.clone();
        if config.listen.is_empty() || config.max_sessions == 0 || config.max_sessions > 4096 {
            return Err(Error::Protocol(
                "listen address required; max_sessions must be 1..=4096".into(),
            ));
        }
        if let Some(relay) = &config.relay
            && (relay.max_reservations == 0
                || relay.max_circuits == 0
                || relay.max_circuit_bytes == 0
                || relay.max_circuit_duration.is_zero())
        {
            return Err(Error::Protocol("relay limits must be positive".into()));
        }
        let local_identity = identity.peer_id();
        let peer = identity.transport_peer_id();
        let signer = Arc::new(identity.clone());
        let relay_config = config.relay.clone();
        let policy = Arc::new(config.routing);
        let concurrency = std::num::NonZeroU8::new(policy.dial_concurrency)
            .filter(|n| n.get() <= 8)
            .ok_or_else(|| Error::protocol("dial_concurrency must be 1..=8"))?;
        if policy
            .external_addresses
            .iter()
            .any(|addr| !policy.allows(addr))
        {
            return Err(Error::protocol(
                "external address excluded by routing policy",
            ));
        }
        if config.bootstrap.len() > COMMAND_CAPACITY {
            return Err(Error::Capacity);
        }
        for address in &config.bootstrap {
            if !matches!(
                address.iter().last(),
                Some(libp2p::multiaddr::Protocol::P2p(_))
            ) {
                return Err(Error::Protocol(
                    "bootstrap address must end in PeerId".into(),
                ));
            }
        }
        let mut kad_config = kad::Config::new(
            StreamProtocol::try_from_owned(namespace.kad_protocol()).map_err(network)?,
        );
        kad_config.set_query_timeout(Duration::from_secs(10));
        kad_config.set_provider_record_ttl(Some(Duration::from_secs(600)));
        kad_config.set_provider_publication_interval(Some(Duration::from_secs(120)));
        let mut kad =
            kad::Behaviour::with_config(peer, kad::store::MemoryStore::new(peer), kad_config);
        kad.set_mode(Some(if config.discovery_server {
            kad::Mode::Server
        } else {
            kad::Mode::Client
        }));
        let mdns = if config.lan_discovery {
            Some(NonEmptyOut(
                mdns::tokio::Behaviour::new(mdns::Config::default(), peer).map_err(network)?,
            ))
        } else {
            None
        };
        let mut swarm = SwarmBuilder::with_existing_identity(identity.into_transport_keypair())
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(network)?
            .with_quic()
            .with_dns()
            .map_err(network)?
            .with_relay_client(noise::Config::new, yamux::Config::default)
            .map_err(network)?
            .with_behaviour(|key, relay_client| Routed {
                policy: policy.clone(),
                inner: Behaviour {
                    kad,
                    mdns: mdns.into(),
                    autonat: autonat::Behaviour::new(peer, autonat::Config::default()),
                    identify: identify::Behaviour::new(
                        identify::Config::new(namespace.node_protocol(), key.public())
                            .with_push_listen_addr_updates(true)
                            .with_cache_size(0),
                    ),
                    ping: NonEmptyIn(ping::Behaviour::default()),
                    streams: NonEmptyOut(libp2p_stream::Behaviour::new()),
                    relay_client,
                    relay_server: relay_config
                        .map(|limits| {
                            relay::Behaviour::new(
                                peer,
                                relay::Config {
                                    max_reservations: limits.max_reservations,
                                    max_circuits: limits.max_circuits,
                                    max_circuit_bytes: limits.max_circuit_bytes,
                                    max_circuit_duration: limits.max_circuit_duration,
                                    ..Default::default()
                                },
                            )
                        })
                        .into(),
                    dcutr: config
                        .hole_punching
                        .then(|| dcutr::Behaviour::new(peer))
                        .into(),
                    limits: ConnectionLimits(NonEmptyOut(
                        libp2p::connection_limits::Behaviour::new(
                            libp2p::connection_limits::ConnectionLimits::default()
                                .with_max_pending_incoming(Some(64))
                                .with_max_pending_outgoing(Some(64))
                                .with_max_established(Some(512))
                                .with_max_established_per_peer(Some(4)),
                        ),
                    )),
                },
            })
            .map_err(network)?
            .with_swarm_config(|cfg| {
                cfg.with_dial_concurrency_factor(concurrency)
                    .with_idle_connection_timeout(Duration::from_secs(120))
            })
            .build();

        for address in config.listen {
            swarm.listen_on(address).map_err(network)?;
        }
        for address in &policy.external_addresses {
            swarm.add_external_address(address.clone());
        }
        let mut control = swarm.behaviour().inner.streams.0.new_control();
        let directories = control
            .accept(
                StreamProtocol::try_from_owned(namespace.directory_protocol()).map_err(network)?,
            )
            .map_err(network)?;
        let sessions = control
            .accept(StreamProtocol::try_from_owned(namespace.session_protocol()).map_err(network)?)
            .map_err(network)?;
        let identity_binds = control
            .accept(
                StreamProtocol::try_from_owned(namespace.identity_bind_protocol())
                    .map_err(network)?,
            )
            .map_err(network)?;
        let bindings = Arc::new(SharedBindings::new());
        let (commands, rx) = mpsc::channel(COMMAND_CAPACITY);
        let mut published = Vec::new();
        for addr in &policy.external_addresses {
            published.push(qualify_address(&bindings, addr.clone(), local_identity, peer).await);
        }
        policy.order(&mut published);
        let (addresses_tx, addresses) = watch::channel(published);
        let (incoming_tx, incoming) = mpsc::channel(config.max_sessions);
        let catalog = Arc::new(RwLock::new(HashMap::new()));
        let (policy_changes, changes) = watch::channel(());
        let dialer = Dialer {
            commands: commands.clone(),
            bindings: bindings.clone(),
            control: control.clone(),
            namespace: namespace.clone(),
            policy,
            health: Default::default(),
        };
        let task = tokio::spawn(
            NodeRuntime {
                dialer: dialer.clone(),
                swarm,
                commands: rx,
                addresses: addresses_tx,
                directories,
                sessions,
                identity_binds,
                control: control.clone(),
                bindings: bindings.clone(),
                signer,
                local_identity,
                catalog: catalog.clone(),
                incoming: incoming_tx,
                max_sessions: config.max_sessions,
                bootstrap: config.bootstrap,
                policy_changes: changes,
                session_policy: config.session_policy,
                namespace: namespace.clone(),
            }
            .run(),
        );
        let mut node = Self {
            dialer,
            namespace,
            peer: local_identity,
            local_transport: peer,
            commands,
            control,
            bindings,
            catalog,
            policy_changes,
            addresses,
            incoming: Some(incoming),
            task: tokio::sync::Mutex::new(Some(task)),
        };
        timeout(REQUEST_TIMEOUT, async {
            node.addresses.changed().await.map_err(|_| Error::Stopped)?;
            Ok::<_, Error>(())
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(node)
    }

    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Addresses include the local PeerId, and are not assertions of public reachability.
    pub fn addresses(&self) -> Vec<Multiaddr> {
        self.addresses.borrow().clone()
    }

    pub fn watch_addresses(&self) -> watch::Receiver<Vec<Multiaddr>> {
        self.addresses.clone()
    }

    pub fn take_incoming(&mut self) -> Result<mpsc::Receiver<IncomingSession>> {
        self.incoming
            .take()
            .ok_or_else(|| Error::Protocol("incoming receiver already taken".into()))
    }

    pub async fn publish(&self, mut service: Service) -> Result<()> {
        service.protocol = self.namespace.resolve_protocol(&service.protocol);
        service.validate()?;
        let mut catalog = self.catalog.write().await;
        if !catalog.contains_key(&service.id) && catalog.len() >= MAX_SERVICES {
            return Err(Error::Capacity);
        }
        let id = service.id;
        catalog.insert(id, service);
        self.policy_changes.send_replace(());
        drop(catalog);
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Provide(id, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    /// Removes discovery and closes authorized sessions on their pending or next I/O.
    pub async fn withdraw(&self, service: ServiceId) {
        self.catalog.write().await.remove(&service);
        self.policy_changes.send_replace(());
        let _ = self.commands.send(Command::Withdraw(service)).await;
    }

    async fn discover_key(&self, key: kad::RecordKey) -> Result<Vec<PeerId>> {
        let deadline = Instant::now() + REQUEST_TIMEOUT;
        let providers = timeout_at(deadline, async {
            let (tx, rx) = oneshot::channel();
            self.commands
                .send(Command::Discover(key, tx))
                .await
                .map_err(|_| Error::Stopped)?;
            rx.await.map_err(|_| Error::Stopped)?
        })
        .await
        .map_err(|_| Error::Timeout)??;
        let local = |peer: &PeerId| *peer == self.local_transport || *peer == self.peer;
        let dials = futures::stream::iter(providers.iter().copied()).for_each_concurrent(
            DISCOVERY_CONCURRENCY,
            |provider| async move {
                if !local(&provider) && self.bindings.identity_for(provider).await.is_none() {
                    let _ = self.dial_peer(provider).await;
                }
            },
        );
        let _ = timeout_at(deadline, dials).await;
        let mut resolved = self
            .bindings
            .map
            .read()
            .await
            .verified_peers(providers.iter());
        if providers.iter().any(local)
            && let Err(index) = resolved.binary_search(&self.peer)
        {
            resolved.insert(index, self.peer);
        }
        Ok(resolved)
    }

    /// DHT provider claims are hints. Confirm the authenticated host directory and
    /// service authorization before using a returned peer; discovery grants no authority.
    pub async fn discover(&self, service: ServiceId) -> Result<Vec<PeerId>> {
        self.discover_key(provider_key(&self.namespace, service))
            .await
    }

    /// LAN peers announced over mDNS. Hints only; authorization is checked on use.
    pub async fn peers(&self) -> Result<Vec<PeerId>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Peers(tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)
    }

    /// Every address the peer announced on the local network, reachable-looking
    /// candidates first. Hints only; authorization is checked on use.
    pub async fn peer_addresses(&self, peer: PeerId) -> Result<Vec<Multiaddr>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::PeerAddresses(peer, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)
    }

    /// Dial a peer announced by discovery, reusing the addresses mDNS or identify supplied.
    pub async fn dial_peer(&self, peer: PeerId) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::DialPeer(peer, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Stopped)?
    }

    /// Discover protocol providers as untrusted hints, then query each host directory.
    pub async fn discover_protocol(&self, protocol: &str) -> Result<Vec<PeerId>> {
        let protocol = self.namespace.resolve_protocol(protocol);
        if protocol::validate_identifier(&protocol).is_err() || !protocol.is_ascii() {
            return Err(Error::Protocol("invalid discovery protocol".into()));
        }
        self.discover_key(protocol_key(&self.namespace, &protocol))
            .await
    }

    pub async fn dial(&self, address: Multiaddr) -> Result<()> {
        let (_, peer) = strip_p2p_suffix(&address)
            .ok_or_else(|| Error::protocol("dial address must end in PeerId"))?;
        self.dial_candidates(peer, vec![address], REQUEST_TIMEOUT)
            .await
    }

    pub async fn dial_candidates(
        &self,
        peer: PeerId,
        addresses: Vec<Multiaddr>,
        budget: Duration,
    ) -> Result<()> {
        timeout(budget, self.dialer.connect(peer, addresses, budget))
            .await
            .map_err(|_| Error::Timeout)?
    }

    /// To reserve a relay: listen on /.../p2p/RELAY/p2p-circuit, then wait for
    /// the circuit address in watch_addresses before publishing it to clients.
    pub async fn listen_on(&self, address: Multiaddr) -> Result<()> {
        if let Some((relay_addr, _, None)) = split_circuit_address(&address) {
            self.dial(relay_addr).await?;
        }
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Listen(address, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    pub async fn add_external_address(&self, address: Multiaddr) -> Result<()> {
        if !self.dialer.policy.advertises(&address) {
            return Err(Error::Denied);
        }
        self.commands
            .send(Command::External(address))
            .await
            .map_err(|_| Error::Stopped)
    }

    /// Authenticated per-host directory. Results are claims of this connected host,
    /// not globally certified ownership or a decentralized consensus snapshot.
    pub async fn list_services(&self, peer: PeerId) -> Result<Vec<ServiceRecord>> {
        Ok(self.directory(peer).await?.services)
    }

    pub async fn directory(&self, peer: PeerId) -> Result<DirectoryResponse> {
        let transport = self.bindings.wait_transport(peer).await?;
        timeout(REQUEST_TIMEOUT, async {
            let mut stream = self
                .control
                .clone()
                .open_stream(transport, StreamProtocol::try_from_owned(self.namespace.directory_protocol()).map_err(network)?)
                .await
                .map_err(network)?;
            write_frame(&mut stream, &DirectoryRequest {}).await?;
            let mut response: DirectoryResponse = read_frame(&mut stream).await?;
            if response.services.len() > MAX_SERVICES || response.addresses.len() > MAX_DIRECTORY_ADDRESSES {
                return Err(Error::Capacity);
            }
            let mut routes = Vec::with_capacity(response.addresses.len());
            for address in &response.addresses {
                let parsed: Multiaddr = address.parse().map_err(network)?;
                if address.len() > MAX_DIRECTORY_ADDRESS_BYTES || !matches!(parsed.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(id)) if id == peer) {
                    return Err(Error::Protocol("invalid directory address".into()));
                }
                routes.push(parsed);
            }
            self.dialer.policy.order(&mut routes);
            response.addresses = routes.iter().map(ToString::to_string).collect();
            let mut ids = std::collections::HashSet::new();
            for record in &response.services {
                let id = record.id.parse()?;
                Service {
                    metadata: record.metadata.clone(),
                    id,
                    name: record.name.clone(),
                    protocol: record.protocol.clone(),
                    access: AccessPolicy::Deny,
                }
                .validate()?;
                if !ids.insert(id) {
                    return Err(Error::Protocol("duplicate service id".into()));
                }
            }
            Ok(response)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub async fn open_service(&self, peer: PeerId, service: ServiceId) -> Result<Stream> {
        let transport = self.bindings.wait_transport(peer).await?;
        timeout(REQUEST_TIMEOUT, async {
            let mut stream = self
                .control
                .clone()
                .open_stream(
                    transport,
                    StreamProtocol::try_from_owned(self.namespace.session_protocol())
                        .map_err(network)?,
                )
                .await
                .map_err(network)?;
            write_frame(
                &mut stream,
                &OpenRequest {
                    service_id: service.to_string(),
                },
            )
            .await?;
            let response: OpenResponse = read_frame(&mut stream).await?;
            match Status::try_from(response.status) {
                Ok(Status::Accepted) => Ok(stream),
                Ok(Status::Denied) => Err(Error::Denied),
                Ok(Status::AuthorityUnavailable) => Err(Error::AuthorityUnavailable),
                Ok(Status::NotFound) => Err(Error::NotFound),
                Ok(Status::Busy) => Err(Error::Capacity),
                _ => Err(Error::Protocol("unknown session status".into())),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut running = self.task.lock().await;
        let Some(task) = running.as_mut() else {
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        let stopped = match self.commands.send(Command::Shutdown(tx)).await {
            Ok(()) => rx
                .await
                .map_err(|_| Error::Stopped)
                .and_then(|result| result),
            Err(_) => Err(Error::Stopped),
        };
        let joined = task.await.map_err(network);
        running.take();
        match (stopped, joined) {
            (Ok(()), result) | (result, Ok(())) => result,
            (Err(stopped), Err(joined)) => Err(network(format!("{stopped}; {joined}"))),
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut() {
            task.abort();
        }
    }
}

fn network(error: impl std::fmt::Display) -> Error {
    Error::Network(error.to_string())
}

#[derive(Clone)]
struct Dialer {
    commands: mpsc::Sender<Command>,
    bindings: Arc<SharedBindings>,
    control: libp2p_stream::Control,
    namespace: Namespace,
    policy: Arc<RoutingPolicy>,
    health: Arc<RwLock<HashMap<Multiaddr, RouteSample>>>,
}

struct RouteSample {
    recorded: tokio::time::Instant,
    latency: Option<Duration>,
}

impl Dialer {
    async fn connect(
        &self,
        peer: PeerId,
        mut addresses: Vec<Multiaddr>,
        budget: Duration,
    ) -> Result<()> {
        if addresses.iter().any(
            |a| !matches!(a.iter().last(),Some(libp2p::multiaddr::Protocol::P2p(id)) if id == peer),
        ) {
            return Err(Error::protocol("candidate must end with the expected peer"));
        }
        self.policy.order(&mut addresses);
        if addresses.is_empty() {
            return Err(Error::Denied);
        }
        if self.bindings.transport_for(peer).await.is_some() {
            return Ok(());
        }
        {
            let health = self.health.read().await;
            addresses.sort_by_key(|addr| {
                let sample = health
                    .get(addr)
                    .filter(|sample| sample.recorded.elapsed() < Duration::from_secs(60));
                (
                    sample.is_some_and(|s| s.latency.is_none()),
                    self.policy.priority(addr),
                    sample.and_then(|s| s.latency).unwrap_or(Duration::MAX),
                )
            });
        }
        let parallel = usize::from(self.policy.dial_concurrency);
        let rounds =
            u32::try_from(addresses.len().div_ceil(parallel)).map_err(|_| Error::Capacity)?;
        let slice = budget.min(REQUEST_TIMEOUT) / rounds;
        let delay =
            Duration::from_millis(40).min(slice / (2 * u32::from(self.policy.dial_concurrency)));
        let race_start = tokio::time::Instant::now();
        let attempts = futures::stream::iter(addresses.into_iter().enumerate())
            .map(|(index, addr)| async move {
                if index > 0 && index < parallel {
                    tokio::time::sleep_until(race_start + delay * index as u32).await;
                }
                let start = tokio::time::Instant::now();
                let result = timeout(slice, self.dial(addr.clone()))
                    .await
                    .unwrap_or(Err(Error::Timeout));
                let mut health = self.health.write().await;
                if health.len() >= 1024
                    && let Some(oldest) = health
                        .iter()
                        .min_by_key(|(_, v)| v.recorded)
                        .map(|(a, _)| a.clone())
                {
                    health.remove(&oldest);
                }
                health.insert(
                    addr,
                    RouteSample {
                        recorded: tokio::time::Instant::now(),
                        latency: result.is_ok().then(|| start.elapsed()),
                    },
                );
                result
            })
            .buffer_unordered(parallel);
        futures::pin_mut!(attempts);
        let mut last = Error::Timeout;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(()) => return Ok(()),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn lookup_transport_hint(&self, relay: PeerId, target: PeerId) -> Result<PeerId> {
        let relay_transport = self.bindings.wait_transport(relay).await?;
        let protocol = StreamProtocol::try_from_owned(self.namespace.identity_bind_protocol())
            .map_err(network)?;
        timeout(REQUEST_TIMEOUT, async {
            let mut stream = self
                .control
                .clone()
                .open_stream(relay_transport, protocol)
                .await
                .map_err(network)?;
            let target_bytes = target.to_bytes();
            stream
                .write_all(&[BIND_KIND_LOOKUP])
                .await
                .map_err(network)?;
            stream
                .write_all(&(target_bytes.len() as u16).to_be_bytes())
                .await
                .map_err(network)?;
            stream.write_all(&target_bytes).await.map_err(network)?;
            stream.flush().await.map_err(network)?;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await.map_err(network)?;
            let size = u16::from_be_bytes(len) as usize;
            if size == 0 || size > 128 {
                return Err(Error::NotFound);
            }
            let mut bytes = vec![0u8; size];
            stream.read_exact(&mut bytes).await.map_err(network)?;
            PeerId::from_bytes(&bytes).map_err(network)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    async fn dial(&self, mut address: Multiaddr) -> Result<()> {
        if let Some((relay_addr, relay_peer, Some(target_peer))) = split_circuit_address(&address) {
            self.dial_direct(relay_addr).await?;
            let relay_transport = self.bindings.wait_transport(relay_peer).await?;
            let target_transport = match self.bindings.transport_for(target_peer).await {
                Some(transport) => transport,
                None => self.lookup_transport_hint(relay_peer, target_peer).await?,
            };
            let mut rewritten = Multiaddr::empty();
            for part in address.iter() {
                match part {
                    libp2p::multiaddr::Protocol::P2p(id) if id == relay_peer => {
                        rewritten.push(libp2p::multiaddr::Protocol::P2p(relay_transport));
                    }
                    libp2p::multiaddr::Protocol::P2p(id) if id == target_peer => {
                        rewritten.push(libp2p::multiaddr::Protocol::P2p(target_transport));
                    }
                    other => rewritten.push(other),
                }
            }
            address = rewritten;
            let (tx, rx) = oneshot::channel();
            self.commands
                .send(Command::DialCircuit(address, target_peer, tx))
                .await
                .map_err(|_| Error::Stopped)?;
            return timeout(REQUEST_TIMEOUT, rx)
                .await
                .map_err(|_| Error::Timeout)?
                .map_err(|_| Error::Stopped)?;
        }
        self.dial_direct(address).await
    }

    async fn dial_direct(&self, address: Multiaddr) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Dial(address, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Stopped)?
    }
}
async fn qualify_address(
    bindings: &SharedBindings,
    address: Multiaddr,
    local_identity: PeerId,
    local_transport: PeerId,
) -> Multiaddr {
    let mut out = Multiaddr::empty();
    let mut ends_with_local = false;
    let parts: Vec<_> = address.iter().collect();
    let last_idx = parts.len().saturating_sub(1);
    for (idx, part) in parts.into_iter().enumerate() {
        if let libp2p::multiaddr::Protocol::P2p(peer) = part {
            let mapped = if peer == local_transport || peer == local_identity {
                if idx == last_idx {
                    ends_with_local = true;
                }
                local_identity
            } else {
                bindings.known_identity_for(peer).await.unwrap_or(peer)
            };
            out.push(libp2p::multiaddr::Protocol::P2p(mapped));
        } else {
            out.push(part);
        }
    }
    if !ends_with_local {
        out.push(libp2p::multiaddr::Protocol::P2p(local_identity));
    }
    out
}

struct PendingDial {
    peer: PeerId,
    address: Multiaddr,
    transport: Option<PeerId>,
    replies: Vec<oneshot::Sender<Result<()>>>,
}

impl PendingDial {
    fn finish(self, result: Result<()>) {
        for reply in self.replies {
            let value = match &result {
                Ok(()) => Ok(()),
                Err(Error::Denied) => Err(Error::Denied),
                Err(Error::Network(reason)) => Err(Error::Network(reason.clone())),
                Err(error) => Err(network(error)),
            };
            let _ = reply.send(value);
        }
    }
}

#[derive(Default)]
struct Dials(HashMap<libp2p::swarm::ConnectionId, PendingDial>);

impl Dials {
    fn start(
        &mut self,
        swarm: &mut Swarm<Routed<Behaviour>>,
        peer: PeerId,
        address: Multiaddr,
        circuit: bool,
        reply: oneshot::Sender<Result<()>>,
    ) {
        self.0.retain(|_, dial| {
            dial.replies.retain(|r| !r.is_closed());
            !dial.replies.is_empty()
        });
        if self
            .0
            .values()
            .map(|dial| dial.replies.len())
            .sum::<usize>()
            >= COMMAND_CAPACITY
        {
            let _ = reply.send(Err(Error::Capacity));
            return;
        }
        if let Some(dial) = self
            .0
            .values_mut()
            .find(|d| d.peer == peer && d.address == address)
        {
            dial.replies.push(reply);
            return;
        }
        let opts = if circuit {
            libp2p::swarm::dial_opts::DialOpts::from(address.clone())
        } else {
            libp2p::swarm::dial_opts::DialOpts::unknown_peer_id()
                .address(address.clone())
                .build()
        };
        let id = opts.connection_id();
        match swarm.dial(opts) {
            Ok(()) => {
                self.0.insert(
                    id,
                    PendingDial {
                        peer,
                        address,
                        transport: None,
                        replies: vec![reply],
                    },
                );
            }
            Err(error) => {
                let _ = reply.send(Err(network(error)));
            }
        }
    }

    fn bound(&mut self, transport: PeerId, identity: Option<PeerId>) {
        for (_, dial) in self
            .0
            .extract_if(|_, dial| dial.transport == Some(transport))
        {
            let result = match identity {
                Some(peer) if peer == dial.peer => Ok(()),
                Some(_) => Err(Error::Denied),
                None => Err(network("identity binding failed")),
            };
            dial.finish(result);
        }
    }
}

struct NodeRuntime {
    swarm: Swarm<Routed<Behaviour>>,
    dialer: Dialer,
    commands: mpsc::Receiver<Command>,
    addresses: watch::Sender<Vec<Multiaddr>>,
    directories: libp2p_stream::IncomingStreams,
    sessions: libp2p_stream::IncomingStreams,
    identity_binds: libp2p_stream::IncomingStreams,
    control: libp2p_stream::Control,
    bindings: Arc<SharedBindings>,
    signer: Arc<Identity>,
    local_identity: PeerId,
    catalog: Catalog,
    incoming: mpsc::Sender<IncomingSession>,
    max_sessions: usize,
    bootstrap: Vec<Multiaddr>,
    policy_changes: watch::Receiver<()>,
    session_policy: Option<SessionPolicy>,
    namespace: Namespace,
}

impl NodeRuntime {
    async fn run(self) {
        let Self {
            mut swarm,
            dialer,
            mut commands,
            addresses,
            mut directories,
            mut sessions,
            mut identity_binds,
            control,
            bindings,
            signer,
            local_identity,
            catalog,
            incoming,
            max_sessions,
            bootstrap,
            policy_changes,
            session_policy,
            namespace,
        } = self;
        let local_transport = *swarm.local_peer_id();
        let bind_protocol = match StreamProtocol::try_from_owned(namespace.identity_bind_protocol())
        {
            Ok(protocol) => protocol,
            Err(_) => return,
        };
        let (bind_tx, mut bind_rx) = mpsc::channel::<BindOutcome>(COMMAND_CAPACITY * 4);
        let permits = Arc::new(Semaphore::new(max_sessions));
        let handlers = Arc::new(Semaphore::new(max_sessions));
        let mut tasks = JoinSet::new();
        let mut external = addresses.borrow().clone();
        let mut pending = Dials::default();
        let policy = dialer.policy.clone();
        let mut seeds = HashMap::<PeerId, Vec<Multiaddr>>::new();
        for address in bootstrap {
            if let Some((_, peer)) = strip_p2p_suffix(&address) {
                seeds.entry(peer).or_default().push(address);
            }
        }
        let mut pending_transport: HashMap<PeerId, Vec<oneshot::Sender<Result<()>>>> =
            HashMap::new();
        type DiscoveryQuery = (oneshot::Sender<Result<Vec<PeerId>>>, HashSet<PeerId>);
        let mut queries: HashMap<kad::QueryId, DiscoveryQuery> = HashMap::new();
        let mut advertised: HashMap<ServiceId, String> = HashMap::new();
        let mut lan_peers: std::collections::BTreeMap<PeerId, Vec<Multiaddr>> =
            std::collections::BTreeMap::new();
        let mut identified = HashMap::<PeerId, Vec<Multiaddr>>::new();
        let mut compatible_peers = HashSet::new();
        let mut maintenance = tokio::time::interval(Duration::from_secs(30));
        let mut binding = HashMap::new();
        loop {
            tokio::select! {
                _=maintenance.tick()=>{
                    queries.retain(|_,(sender,_)|!sender.is_closed());
                    for (&peer, routes) in &seeds {
                        if bindings.transport_for(peer).await.is_none() && !pending.0.values().any(|dial| dial.peer == peer && dial.replies.iter().any(|r| !r.is_closed())) {
                            let dialer = dialer.clone();
                            let routes = routes.clone();
                            tasks.spawn(async move {
                                if let Err(error) = dialer.connect(peer, routes, REQUEST_TIMEOUT).await {
                                    tracing::debug!(%peer,%error,"bootstrap dial failed");
                                }
                            });
                        }
                    }
                    if !seeds.is_empty(){let _=swarm.behaviour_mut().inner.kad.bootstrap();}
                },
                Some(outcome) = bind_rx.recv() => match outcome {
                    BindOutcome::Verified { transport, identity } => {
                        binding.remove(&transport);
                        if !swarm.is_connected(&transport) { continue; }
                        bindings.insert(transport,identity).await;
                        pending.bound(transport,Some(identity));
                        if let Some(waiting) = pending_transport.remove(&transport) {
                            for response in waiting { let _ = response.send(Ok(())); }
                        }
                    }
                    BindOutcome::Failed { transport, id } => {
                        if binding.get(&transport) != Some(&id) { continue; }
                        binding.remove(&transport);
                        pending.bound(transport,None);
                        if let Some(waiting) = pending_transport.remove(&transport) {
                            for response in waiting {
                                let _ = response.send(Err(network("identity binding failed")));
                            }
                        }
                    }
                },
                command = commands.recv() => match command {
                    Some(Command::Dial(address, response)) => {
                        let Some((stripped, peer)) = strip_p2p_suffix(&address) else {
                            let _ = response.send(Err(Error::protocol("dial address must end in PeerId")));
                            continue;
                        };
                        if let Some(transport) = bindings.transport_for(peer).await && swarm.is_connected(&transport) {
                            let _ = response.send(Ok(()));
                            continue;
                        }
                        pending.start(&mut swarm,peer,stripped,false,response);
                    }
                    Some(Command::DialCircuit(address, peer, response)) => {
                        if let Some(transport) = bindings.transport_for(peer).await && swarm.is_connected(&transport) {
                            let _ = response.send(Ok(()));
                            continue;
                        }
                        pending.start(&mut swarm,peer,address,true,response);
                    }
                    Some(Command::Provide(service,response))=>{
                        let protocol = catalog.read().await.get(&service).map(|s| s.protocol.clone());
                        let result = if let Some(protocol) = protocol {
                            if let Some(old) = advertised.insert(service, protocol.clone())
                                && old != protocol && !advertised.values().any(|p| p == &old) {
                                swarm.behaviour_mut().inner.kad.stop_providing(&protocol_key(&namespace, &old));
                            }
                            swarm.behaviour_mut().inner.kad.start_providing(provider_key(&namespace, service))
                                .and_then(|_| swarm.behaviour_mut().inner.kad.start_providing(protocol_key(&namespace, &protocol)))
                                .map(|_| ()).map_err(network)
                        } else { Err(Error::NotFound) };
                        let _=response.send(result);
                    }
                    Some(Command::Withdraw(service))=>{
                        swarm.behaviour_mut().inner.kad.stop_providing(&provider_key(&namespace, service));
                        if let Some(protocol) = advertised.remove(&service)
                            && !advertised.values().any(|p| p == &protocol) {
                            swarm.behaviour_mut().inner.kad.stop_providing(&protocol_key(&namespace, &protocol));
                        }
                    }
                    Some(Command::Discover(service,response))=>{
                        queries.retain(|_,(sender,_)|!sender.is_closed());
                        if queries.len()>=COMMAND_CAPACITY{let _=response.send(Err(Error::Capacity));continue;}
                        let query=swarm.behaviour_mut().inner.kad.get_providers(service);
                        queries.insert(query,(response,HashSet::new()));
                    }
                    Some(Command::Peers(response)) => {
                        let peers = lan_peers.keys().filter(|p| compatible_peers.contains(*p));
                        let out = bindings.map.read().await.verified_peers(peers);
                        let _ = response.send(out);
                    }
                    Some(Command::PeerAddresses(peer, response)) => {
                        let transport = bindings.transport_for(peer).await.unwrap_or(peer);
                        let mut all = identified.get(&transport).cloned().unwrap_or_default();
                        if compatible_peers.contains(&transport) && let Some(lan) = lan_peers.get(&transport) {
                            all.extend_from_slice(lan);
                        }
                        for addr in &mut all {
                            if matches!(addr.iter().last(),Some(libp2p::multiaddr::Protocol::P2p(p)) if p == transport) {
                                addr.pop();
                            }
                            addr.push(libp2p::multiaddr::Protocol::P2p(peer));
                        }
                        policy.order(&mut all);
                        let _ = response.send(all);
                    }
                    Some(Command::DialPeer(peer, response)) => {
                        let transport = bindings.transport_for(peer).await.unwrap_or(peer);
                        if swarm.is_connected(&transport) {
                            if bindings.identity_for(transport).await.is_some() {
                                let _ = response.send(Ok(()));
                                continue;
                            }
                            if binding.contains_key(&transport) {
                                pending_transport.entry(transport).or_default().push(response);
                                continue;
                            }
                        }
                        match swarm.dial(libp2p::swarm::dial_opts::DialOpts::peer_id(transport).build()) {
                            Ok(()) => { pending_transport.entry(transport).or_default().push(response); }
                            Err(error) => { let _ = response.send(Err(network(error))); }
                        }
                    }
                    Some(Command::Listen(address, response)) => {
                        let mut listen_addr = Multiaddr::empty();
                        for part in address.iter() {
                            if let libp2p::multiaddr::Protocol::P2p(id) = part {
                                let mapped = bindings.transport_for(id).await.unwrap_or(id);
                                listen_addr.push(libp2p::multiaddr::Protocol::P2p(mapped));
                            } else {
                                listen_addr.push(part);
                            }
                        }
                        let _ = response.send(swarm.listen_on(listen_addr).map(|_| ()).map_err(network));
                    }
                    Some(Command::External(address)) => {
                        swarm.add_external_address(address.clone());
                        let address = qualify_address(&bindings,address,local_identity,local_transport).await;
                        if !external.contains(&address) {external.push(address.clone());}
                        addresses.send_modify(|all| {
                            all.push(address);
                            policy.order(all);
                        });
                    }
                    Some(Command::Shutdown(response)) => {
                        tasks.abort_all();
                        let result = timeout(REQUEST_TIMEOUT, async {
                            while tasks.join_next().await.is_some() {}
                            while swarm.network_info().connection_counters().num_established() > 0 {
                                let peers: Vec<_> = swarm.connected_peers().copied().collect();
                                for peer in peers { let _ = swarm.disconnect_peer_id(peer); }
                                if swarm.next().await.is_none() { return Err(Error::Stopped); }
                            }
                            Ok(())
                        }).await.unwrap_or(Err(Error::Timeout));
                        drop(swarm);
                        let _ = response.send(result);
                        return;
                    }
                    None => return,
                },
                Some((peer, mut stream)) = directories.next() => {
                    let Ok(permit) = handlers.clone().try_acquire_owned() else { continue; };
                    let catalog = catalog.clone();
                    let mut host_addresses: Vec<String> = addresses.borrow().iter().map(ToString::to_string)
                        .filter(|a| a.len() <= MAX_DIRECTORY_ADDRESS_BYTES).collect();
                    if policy.preferred_networks.is_empty() { host_addresses.sort_by_key(|a| !a.contains("/p2p-circuit/")); }
                    host_addresses.truncate(MAX_DIRECTORY_ADDRESSES);
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = timeout(REQUEST_TIMEOUT, async {
                            let _: DirectoryRequest = read_frame(&mut stream).await?;
                            let mut services: Vec<_> = catalog.read().await.values().map(Service::record).collect();
                            services.sort_by(|a, b| a.id.cmp(&b.id));
                            write_frame(&mut stream, &DirectoryResponse { services, addresses: host_addresses }).await
                        }).await;
                        if !matches!(result, Ok(Ok(()))) { tracing::debug!(%peer, "directory exchange failed"); }
                    });
                }
                Some((remote_transport, mut stream)) = identity_binds.next() => {
                    let Ok(permit) = handlers.clone().try_acquire_owned() else { continue; };
                    let (bindings, signer, bind_tx) = (bindings.clone(), signer.clone(), bind_tx.clone());
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = timeout(REQUEST_TIMEOUT, async {
                            let mut kind = [0u8; 1];
                            stream.read_exact(&mut kind).await.map_err(network)?;
                            if kind[0] == BIND_KIND_LOOKUP {
                                let mut len = [0u8; 2];
                                stream.read_exact(&mut len).await.map_err(network)?;
                                let size = u16::from_be_bytes(len) as usize;
                                if size == 0 || size > 128 {
                                    return Err(Error::Protocol("invalid lookup peer".into()));
                                }
                                let mut target_bytes = vec![0u8; size];
                                stream.read_exact(&mut target_bytes).await.map_err(network)?;
                                let target = PeerId::from_bytes(&target_bytes).map_err(network)?;
                                let reply = bindings
                                    .transport_for(target)
                                    .await
                                    .map(|p| p.to_bytes())
                                    .unwrap_or_default();
                                stream
                                    .write_all(&(reply.len() as u16).to_be_bytes())
                                    .await
                                    .map_err(network)?;
                                if !reply.is_empty() {
                                    stream.write_all(&reply).await.map_err(network)?;
                                }
                                stream.flush().await.map_err(network)?;
                                return Ok::<_, Error>(());
                            }
                            if kind[0] != BIND_KIND_PROOF {
                                return Err(Error::Protocol("unknown identity binding kind".into()));
                            }
                            let remote = read_bind_payload(&mut stream).await?;
                            let remote_identity = identity::verify_transport_binding(
                                remote_transport,
                                local_transport,
                                &remote.public_key,
                                &remote.signature,
                            )?;
                            let (public_key, signature) =
                                signer.sign_transport_binding(local_transport, remote_transport)?;
                            let _ = bind_tx
                                .send(BindOutcome::Verified {
                                    transport: remote_transport,
                                    identity: remote_identity,
                                })
                                .await;
                            write_bind_frame(
                                &mut stream,
                                &TransportBind {
                                    public_key: public_key.to_bytes(),
                                    signature,
                                },
                            )
                            .await?;
                            Ok::<_, Error>(())
                        })
                        .await;
                        if !matches!(result, Ok(Ok(()))) {
                            tracing::debug!(%remote_transport, "incoming identity binding failed");
                        }
                    });
                }
                Some((remote_transport, stream)) = sessions.next() => {
                    let Ok(permit) = handlers.clone().try_acquire_owned() else { continue; };
                    let (catalog, incoming, permits, bindings) = (catalog.clone(), incoming.clone(), permits.clone(), bindings.clone());
                    let policies = SessionPolicies { changes: policy_changes.clone(), extension: session_policy.clone() };
                    tasks.spawn(async move {
                        let _permit = permit;
                        let Ok(peer) = bindings.wait_identity(remote_transport).await else {
                            tracing::debug!(%remote_transport, "session from unbound transport peer");
                            return;
                        };
                        let result = timeout(REQUEST_TIMEOUT, accept_session(peer, local_identity, stream, catalog, incoming, permits, policies)).await;
                        if !matches!(result, Ok(Ok(()))) { tracing::debug!(%peer, "session negotiation failed"); }
                    });
                }
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(error) = result { tracing::error!(%error, "protocol task failed"); }
                }
                event = swarm.select_next_some() => match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let address = qualify_address(&bindings, address, local_identity, local_transport).await;
                        dialer.health.write().await.clear();
                        maintenance.reset_immediately();
                        addresses.send_modify(|all| {
                            if policy.advertises(&address) && !all.contains(&address) {
                                all.push(address.clone());
                                all.sort_by_key(|addr|policy.priority(addr));
                            }
                        });
                        tracing::info!(%address, "listening");
                    }
                    SwarmEvent::ExpiredListenAddr { address, .. } => {
                        dialer.health.write().await.clear();
                        maintenance.reset_immediately();
                        let address = qualify_address(&bindings, address, local_identity, local_transport).await;
                        addresses.send_modify(|all| all.retain(|a| a != &address || external.contains(a)));
                    }
                    SwarmEvent::ListenerClosed { addresses: expired, reason, .. } => {
                        dialer.health.write().await.clear();
                        maintenance.reset_immediately();
                        let mut mapped = Vec::with_capacity(expired.len());
                        for addr in expired {
                            mapped.push(qualify_address(&bindings, addr, local_identity, local_transport).await);
                        }
                        addresses.send_modify(|all| all.retain(|a| !mapped.contains(a) || external.contains(a)));
                        if let Err(error) = reason { tracing::warn!(%error, "listener closed"); }
                    }
                    SwarmEvent::ConnectionEstablished {
                        peer_id,
                        connection_id,
                        ..
                    } => {
                        if let Some(dial) = pending.0.get_mut(&connection_id) {
                            dial.transport = Some(peer_id);
                        }
                        if let Some(identity) = bindings.identity_for(peer_id).await {
                            pending.bound(peer_id,Some(identity));
                            continue;
                        }
                        let std::collections::hash_map::Entry::Vacant(slot) = binding.entry(peer_id) else { continue; };
                        slot.insert(connection_id);
                        let confirmations = bindings.clone();
                        let (mut control, signer, bind_tx, bind_protocol) = (
                            control.clone(),
                            signer.clone(),
                            bind_tx.clone(),
                            bind_protocol.clone(),
                        );
                        tasks.spawn(async move {
                            let result = timeout(REQUEST_TIMEOUT, async {
                                let mut stream = control
                                    .open_stream(peer_id, bind_protocol)
                                    .await
                                    .map_err(network)?;
                                let (public_key, signature) =
                                    signer.sign_transport_binding(local_transport, peer_id)?;
                                write_bind_frame(
                                    &mut stream,
                                    &TransportBind {
                                        public_key: public_key.to_bytes(),
                                        signature,
                                    },
                                )
                                .await?;
                                let remote = read_bind_frame(&mut stream).await?;
                                let remote_identity = identity::verify_transport_binding(
                                    peer_id,
                                    local_transport,
                                    &remote.public_key,
                                    &remote.signature,
                                )?;
                                let _ = bind_tx
                                    .send(BindOutcome::Verified {
                                        transport: peer_id,
                                        identity: remote_identity,
                                    })
                                    .await;
                                Ok::<_, Error>(())
                            })
                            .await;
                            if !matches!(result, Ok(Ok(()))) {
                                tracing::debug!(%peer_id, ?result, "outgoing identity binding failed");
                                if !matches!(timeout(Duration::from_secs(1), confirmations.wait_identity(peer_id)).await, Ok(Ok(_))) {
                                    let _ = bind_tx.send(BindOutcome::Failed { transport: peer_id, id: connection_id }).await;
                                }
                            }
                        });
                    }
                    SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => {
                        binding.remove(&peer_id);
                        bindings.remove_transport(peer_id).await;
                        identified.remove(&peer_id);
                        pending.bound(peer_id,None);
                        if let Some(waiting) = pending_transport.remove(&peer_id) {
                            for response in waiting {
                                let _ = response.send(Err(network("connection closed during binding")));
                            }
                        }
                    }
                    SwarmEvent::OutgoingConnectionError {
                        connection_id,
                        peer_id,
                        error,
                    } => {
                        let duplicate_dial = matches!(
                            error,
                            libp2p::swarm::DialError::DialPeerConditionFalse(_)
                        ) || peer_id.is_some_and(|p| swarm.is_connected(&p));
                        if let Some(dial) = pending.0.remove(&connection_id) {
                            if bindings.transport_for(dial.peer).await.is_some() {
                                dial.finish(Ok(()));
                            } else {
                                dial.finish(Err(network(&error)));
                            }
                        }
                        if !duplicate_dial
                            && let Some(peer) = peer_id
                            && let Some(waiting) = pending_transport.remove(&peer)
                        {
                            for response in waiting {
                                let _ = response.send(Err(network(&error)));
                            }
                        }
                        tracing::debug!(?peer_id, %error, "connection failed");
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        if info.protocol_version != namespace.node_protocol() {
                            compatible_peers.remove(&peer_id);
                            lan_peers.remove(&peer_id);
                            identified.remove(&peer_id);
                            swarm.behaviour_mut().inner.kad.remove_peer(&peer_id);
                            continue;
                        }
                        compatible_peers.insert(peer_id);
                        let mut routes = info.listen_addrs;
                        policy.order(&mut routes);
                        if let Some(previous) = identified.get(&peer_id) {
                            for old in previous.iter().filter(|addr| !routes.contains(addr)) {
                                swarm.behaviour_mut().inner.kad.remove_address(&peer_id,old);
                            }
                        }
                        let kad = info.protocols.iter().any(|p|p.as_ref()==namespace.kad_protocol());
                        for address in &routes {
                            swarm.add_peer_address(peer_id, address.clone());
                            if kad {swarm.behaviour_mut().inner.kad.add_address(&peer_id,address.clone());}
                        }
                        identified.insert(peer_id,routes);
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(peers)))=>{
                        let mut discovered = HashSet::new();
                        for (peer,address) in peers {
                            if !policy.allows(&address) {continue;}
                            let routes = lan_peers.entry(peer).or_default();
                            if !routes.contains(&address) {
                                swarm.add_peer_address(peer,address.clone());
                                routes.push(address);
                                discovered.insert(peer);
                            }
                        }
                        for peer in discovered {
                            if !swarm.is_connected(&peer) {
                                let _=swarm.dial(libp2p::swarm::dial_opts::DialOpts::peer_id(peer).build());
                            }
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(peers)))=>{
                        for (peer,address) in peers{swarm.behaviour_mut().inner.kad.remove_address(&peer,&address);if let Some(all)=lan_peers.get_mut(&peer){all.retain(|a|a!=&address);if all.is_empty(){lan_peers.remove(&peer);}}}
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed{id,result:kad::QueryResult::GetProviders(result),step,..}))=>{
                        if let Some((_,peers))=queries.get_mut(&id) && let Ok(kad::GetProvidersOk::FoundProviders{providers,..})=&result {
                            peers.extend(providers.iter().copied().take(128usize.saturating_sub(peers.len())));
                        }
                        if step.last && let Some((sender,peers))=queries.remove(&id){
                            let result=if result.is_err()&&peers.is_empty(){Err(Error::Timeout)}else{Ok(peers.into_iter().collect())};
                            let _=sender.send(result);
                        }
                    }
                    SwarmEvent::ListenerError { error, .. } => tracing::warn!(%error, "listener failed"),
                    SwarmEvent::Behaviour(event) => tracing::trace!(?event, "network event"),
                    _ => {}
                }
            }
        }
    }
}

async fn accept_session(
    peer: PeerId,
    local: PeerId,
    mut stream: Stream,
    catalog: Catalog,
    incoming: mpsc::Sender<IncomingSession>,
    permits: Arc<Semaphore>,
    policies: SessionPolicies,
) -> Result<()> {
    let request: OpenRequest = read_frame(&mut stream).await?;
    let id: ServiceId = request.service_id.parse()?;
    let services = catalog.read().await;
    let Some(service) = services.get(&id) else {
        return write_frame(
            &mut stream,
            &OpenResponse {
                status: Status::NotFound as i32,
            },
        )
        .await;
    };
    let mut session_binding = None;
    let authorization: Result<Option<Vec<u8>>> = match &service.access {
        AccessPolicy::Trust { view, .. } | AccessPolicy::TrustAny { view, .. } => service
            .access
            .authorize_member(peer, local, id)
            .and_then(|member| {
                let state = view.state()?;
                session_binding =
                    session_attribute_binding(policies.extension.as_ref(), &state, &member)?;
                let claims = crate::protocol::TrustAdmission {
                    clubs: state.clubs(&member),
                    attributes: state.attributes(&member),
                    member,
                };
                Ok(Some(serde_json::to_vec(&claims).map_err(network)?))
            }),
        access => access.authorize(peer, local, id).map(|()| None),
    };
    let claims = match authorization {
        Ok(claims) => claims,
        Err(error) => {
            return write_frame(
                &mut stream,
                &OpenResponse {
                    status: if matches!(error, Error::AuthorityUnavailable) {
                        Status::AuthorityUnavailable
                    } else {
                        Status::Denied
                    } as i32,
                },
            )
            .await;
        }
    };
    let guard = if matches!(
        service.access,
        AccessPolicy::Trust { .. } | AccessPolicy::TrustAny { .. }
    ) {
        Some(trust_guard(
            peer,
            local,
            id,
            catalog.clone(),
            policies,
            session_binding,
        ))
    } else {
        None
    };
    drop(services);
    let Ok(permit) = permits.try_acquire_owned() else {
        return write_frame(
            &mut stream,
            &OpenResponse {
                status: Status::Busy as i32,
            },
        )
        .await;
    };
    let Ok(slot) = incoming.try_reserve() else {
        return write_frame(
            &mut stream,
            &OpenResponse {
                status: Status::Busy as i32,
            },
        )
        .await;
    };
    write_frame(
        &mut stream,
        &OpenResponse {
            status: Status::Accepted as i32,
        },
    )
    .await?;
    slot.send(IncomingSession {
        peer,
        service: id,
        stream: SessionStream {
            inner: Some(stream),
            guard,
        },
        claims,
        _permit: permit,
    });
    Ok(())
}

fn protocol_key(namespace: &Namespace, protocol: &str) -> kad::RecordKey {
    kad::RecordKey::new(&namespace.protocol_key(protocol))
}

fn provider_key(namespace: &Namespace, service: ServiceId) -> kad::RecordKey {
    kad::RecordKey::new(&namespace.service_key(&service.to_string()))
}

/// A session stream whose authorization remains subject to live governance and policy.
/// The raw stream is private so applications cannot bypass the guard.
pub struct SessionStream {
    inner: Option<Stream>,
    guard: Option<AuthorizationGuard>,
}

fn session_attribute_binding(
    policy: Option<&SessionPolicy>,
    state: &identity::trust::TrustState,
    member: &str,
) -> Result<Option<String>> {
    match policy {
        Some(policy) => policy(state, member).map(Some).ok_or(Error::Denied),
        None => Ok(None),
    }
}

fn trust_guard(
    peer: PeerId,
    local: PeerId,
    id: ServiceId,
    catalog: Catalog,
    policies: SessionPolicies,
    expected_binding: Option<String>,
) -> AuthorizationGuard {
    let SessionPolicies {
        mut changes,
        extension: session_policy,
    } = policies;
    let allowed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let permit = allowed.clone();
    let future = Box::pin(async move {
        loop {
            permit.store(false, std::sync::atomic::Ordering::Relaxed);
            let mut view = {
                let services = catalog.read().await;
                let Some(service) = services.get(&id) else {
                    return;
                };
                let (view, requirements) = match &service.access {
                    AccessPolicy::Trust { view, requirement } => {
                        (view.clone(), vec![requirement.clone()])
                    }
                    AccessPolicy::TrustAny { view, requirements } => {
                        (view.clone(), requirements.clone())
                    }
                    _ => return,
                };
                let mut view = view;
                view.mark_seen();
                let Ok(state) = view.state() else {
                    return;
                };
                let Some(member) = state.member_for_device(&peer.to_string()) else {
                    return;
                };
                if !matches!(
                    session_attribute_binding(session_policy.as_ref(), &state, member),
                    Ok(binding) if binding == expected_binding
                ) {
                    return;
                }
                if !requirements.iter().any(|requirement| {
                    view.authorize(
                        &peer.to_string(),
                        &local.to_string(),
                        &id.to_string(),
                        requirement,
                    )
                    .is_ok()
                }) {
                    return;
                }
                view
            };
            permit.store(true, std::sync::atomic::Ordering::Relaxed);
            tokio::select! {
                _ = tokio::time::sleep(view.remaining()) => {},
                changed = view.changed() => { if changed.is_err() { return; } },
                changed = changes.changed() => { if changed.is_err() { return; } },
            }
        }
    });
    AuthorizationGuard { future, allowed }
}

struct AuthorizationGuard {
    future: futures::future::BoxFuture<'static, ()>,
    allowed: Arc<std::sync::atomic::AtomicBool>,
}

impl SessionStream {
    fn checked(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&mut Stream>> {
        if self
            .guard
            .as_mut()
            .is_some_and(|guard| guard.future.as_mut().poll(cx).is_ready())
        {
            self.inner.take();
            self.guard.take();
        }
        if self
            .guard
            .as_ref()
            .is_some_and(|guard| !guard.allowed.load(std::sync::atomic::Ordering::Relaxed))
        {
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(self.inner.as_mut().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "session authorization revoked",
            )
        }))
    }
}
impl futures::AsyncRead for SessionStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(std::task::ready!(self.checked(cx))?).poll_read(cx, buf)
    }
}
impl futures::AsyncWrite for SessionStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(std::task::ready!(self.checked(cx))?).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(std::task::ready!(self.checked(cx))?).poll_flush(cx)
    }
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(std::task::ready!(self.checked(cx))?).poll_close(cx)
    }
}

#[tokio::test]
async fn peer_listing_tracks_live_bindings_across_disconnected_cache_eviction() {
    let bindings = SharedBindings::new();
    let active = PeerId::random();
    let identity = PeerId::random();
    let departed = PeerId::random();
    let previous = PeerId::random();
    let candidates = [active, departed, PeerId::random()];
    bindings.insert(active, identity).await;
    bindings.insert(departed, previous).await;
    bindings.remove_transport(departed).await;
    assert_eq!(bindings.known_identity_for(departed).await, Some(previous));
    assert_eq!(
        bindings.map.read().await.verified_peers(candidates.iter()),
        vec![identity]
    );

    for _ in 0..DISCONNECTED_IDENTITY_CAPACITY {
        let transport = PeerId::random();
        bindings.insert(transport, previous).await;
        bindings.remove_transport(transport).await;
    }
    assert_eq!(bindings.known_identity_for(departed).await, None);
    assert_eq!(bindings.transport_for(identity).await, Some(active));
    assert_eq!(bindings.known_identity_for(active).await, Some(identity));
}

#[cfg(test)]
mod session_policy_tests {
    use super::*;
    use identity::trust::{self, TrustAction, TrustFounder, TrustGenesis, TrustState};
    use journal::trust::TrustLog;
    use std::{path::PathBuf, sync::atomic::Ordering, task::Context};

    struct LogDirectory(PathBuf);

    impl Drop for LogDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Fixture {
        log: TrustLog,
        key: Identity,
        local: PeerId,
        id: ServiceId,
        catalog: Catalog,
        changes: watch::Sender<()>,
        _directory: LogDirectory,
    }

    impl Fixture {
        async fn new(any: bool) -> Self {
            let key = Identity::generate();
            let genesis = TrustGenesis {
                namespace: protocol::Namespace::builtin(),
                quorum: 1,
                founders: vec![TrustFounder {
                    member: "member".into(),
                    club: "club".into(),
                    public_key: key.public_key().to_bytes(),
                }],
            };
            let directory = LogDirectory(
                std::env::temp_dir().join(format!("mistletoe-session-policy-{}", ServiceId::new())),
            );
            std::fs::create_dir(&directory.0).unwrap();
            let log = TrustLog::open_with_namespace(
                &directory.0.join("identity.jsonl"),
                &genesis,
                &TrustState::genesis_digest(&genesis).unwrap(),
                protocol::Namespace::builtin(),
            )
            .unwrap();
            log.mark_current().unwrap();
            let view = log.view(Duration::from_secs(60)).unwrap();
            let requirement = crate::protocol::TrustRequirement {
                clubs: ["club".into()].into(),
                permission: None,
            };
            let access = if any {
                AccessPolicy::TrustAny {
                    view,
                    requirements: vec![
                        crate::protocol::TrustRequirement {
                            clubs: ["other-club".into()].into(),
                            permission: None,
                        },
                        requirement,
                    ],
                }
            } else {
                AccessPolicy::Trust { view, requirement }
            };
            let id = ServiceId::new();
            let catalog = Arc::new(RwLock::new(HashMap::from([(
                id,
                Service {
                    id,
                    name: "generic-member-service".into(),
                    protocol: "/test/session-policy/1".into(),
                    metadata: vec![],
                    access,
                },
            )])));
            let (changes, _) = watch::channel(());
            Self {
                log,
                key,
                local: Identity::generate().peer_id(),
                id,
                catalog,
                changes,
                _directory: directory,
            }
        }

        fn append(&mut self, action: TrustAction) {
            let mut record = self.log.state().draft(action);
            trust::sign_with_namespace(&mut record, &self.key, &protocol::Namespace::builtin())
                .unwrap();
            self.log.append(record).unwrap();
        }

        fn attribute(&mut self, value: &str) {
            self.append(TrustAction::BindAttribute {
                member: "member".into(),
                club: "club".into(),
                kind: "badge".into(),
                value: value.into(),
            });
        }

        fn guard(&self, policy: Option<SessionPolicy>) -> AuthorizationGuard {
            trust_guard(
                self.key.peer_id(),
                self.local,
                self.id,
                self.catalog.clone(),
                SessionPolicies {
                    changes: self.changes.subscribe(),
                    extension: policy.clone(),
                },
                policy.and_then(|binding| binding(self.log.state(), "member")),
            )
        }
    }

    fn active(guard: &mut AuthorizationGuard) {
        let waker = futures::task::noop_waker();
        assert!(
            guard
                .future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(guard.allowed.load(Ordering::Relaxed));
    }

    fn revoked(guard: &mut AuthorizationGuard) {
        let waker = futures::task::noop_waker();
        assert!(
            guard
                .future
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_ready()
        );
        assert!(!guard.allowed.load(Ordering::Relaxed));
    }

    #[test]
    fn new_node_config_has_no_session_policy() {
        assert!(
            NodeConfig::new(protocol::Namespace::builtin())
                .session_policy
                .is_none()
        );
    }

    #[tokio::test]
    async fn attribute_policy_requires_binding_and_closes_sessions_on_change() {
        for any in [false, true] {
            let mut fixture = Fixture::new(any).await;
            let policy = attribute_session("badge");
            assert!(
                session_attribute_binding(Some(&policy), fixture.log.state(), "member").is_err()
            );
            let mut missing = fixture.guard(Some(policy.clone()));
            revoked(&mut missing);
            let mut generic = fixture.guard(None);
            active(&mut generic);

            fixture.attribute("first");
            let mut bound = fixture.guard(Some(policy.clone()));
            active(&mut bound);
            fixture.append(TrustAction::BindAttribute {
                member: "member".into(),
                club: "club".into(),
                kind: "contact".into(),
                value: "office".into(),
            });
            fixture.changes.send_replace(());
            active(&mut generic);
            active(&mut bound);

            fixture.attribute("second");
            active(&mut generic);
            revoked(&mut bound);
            let mut rebound = fixture.guard(Some(policy.clone()));
            active(&mut rebound);
            fixture.append(TrustAction::UnbindAttribute {
                member: "member".into(),
                kind: "badge".into(),
            });
            revoked(&mut rebound);
            active(&mut generic);
            assert!(
                session_attribute_binding(Some(&policy), fixture.log.state(), "member").is_err()
            );

            fixture.append(TrustAction::RevokeMembership {
                member: "member".into(),
                club: "club".into(),
            });
            revoked(&mut generic);
        }
    }

    #[tokio::test]
    async fn injected_session_binding_can_track_members_independently_of_attributes() {
        let mut fixture = Fixture::new(false).await;
        let prefix = String::from("members");
        let mut guard = fixture.guard(Some(Arc::new(move |state, _member| {
            Some(format!("{prefix}:{}", state.members().len()))
        })));
        active(&mut guard);
        fixture.attribute("first");
        active(&mut guard);
        let other = Identity::generate();
        let mut record = fixture.log.state().draft(TrustAction::ConfirmMember {
            member: "other-member".into(),
            club: "club".into(),
            device: Some(other.peer_id().to_string()),
            evidence: "manual".into(),
            verifier: None,
        });
        trust::sign_with_namespace(&mut record, &fixture.key, &protocol::Namespace::builtin())
            .unwrap();
        trust::sign_with_namespace(&mut record, &other, &protocol::Namespace::builtin()).unwrap();
        fixture.log.append(record).unwrap();
        // Generic authorization still permits the caller, but the injected binding changes.
        let services = fixture.catalog.read().await;
        services[&fixture.id]
            .access
            .authorize(fixture.key.peer_id(), fixture.local, fixture.id)
            .unwrap();
        revoked(&mut guard);
    }

    #[tokio::test]
    async fn disabled_extension_still_rejects_revoked_devices_and_stale_authority() {
        for any in [false, true] {
            for stale in [false, true] {
                let mut fixture = Fixture::new(any).await;
                let mut guard = fixture.guard(None);
                active(&mut guard);
                if stale {
                    fixture.log.mark_stale();
                } else {
                    fixture.append(TrustAction::RevokeDevice {
                        member: "member".into(),
                        device: fixture.key.peer_id().to_string(),
                    });
                }
                revoked(&mut guard);
            }
        }
    }
}
