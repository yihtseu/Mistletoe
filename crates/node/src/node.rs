use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use futures::StreamExt;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent, behaviour::toggle::Toggle};
use libp2p::{
    Multiaddr, PeerId, Stream, StreamProtocol, Swarm, SwarmBuilder, autonat, dcutr, identify, kad,
    mdns, noise, ping, relay, tcp, yamux,
};
use tokio::{
    sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{AccessPolicy, Error, Identity, Result, Service, ServiceId, protocol::*};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_CAPACITY: usize = 64;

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
    /// Addresses known by the operator to be reachable. No reachability is inferred.
    pub external_addresses: Vec<Multiaddr>,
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
            .field("external_addresses", &self.external_addresses)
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
            external_addresses: Vec::new(),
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

#[derive(NetworkBehaviour)]
struct Behaviour {
    // Reject excess connections before protocol handlers record them.
    limits: libp2p::connection_limits::Behaviour,
    kad: kad::Behaviour<kad::store::MemoryStore>,
    mdns: Toggle<mdns::tokio::Behaviour>,
    autonat: autonat::Behaviour,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    streams: libp2p_stream::Behaviour,
    relay_client: relay::client::Behaviour,
    relay_server: Toggle<relay::Behaviour>,
    dcutr: Toggle<dcutr::Behaviour>,
}

type Catalog = Arc<RwLock<HashMap<ServiceId, Service>>>;

enum Command {
    Dial(Multiaddr, oneshot::Sender<Result<()>>),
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
    namespace: Namespace,
    peer: PeerId,
    commands: mpsc::Sender<Command>,
    control: libp2p_stream::Control,
    catalog: Catalog,
    policy_changes: watch::Sender<()>,
    addresses: watch::Receiver<Vec<Multiaddr>>,
    incoming: Option<mpsc::Receiver<IncomingSession>>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl Node {
    /// Application protocols must authenticate/authorize every operation themselves.
    pub fn accept_protocol(&self, protocol: &str) -> Result<libp2p_stream::IncomingStreams> {
        self.control
            .clone()
            .accept(
                StreamProtocol::try_from_owned(self.namespace.resolve_protocol(protocol))
                    .map_err(network)?,
            )
            .map_err(network)
    }

    pub async fn open_protocol(&self, peer: PeerId, protocol: &str) -> Result<Stream> {
        timeout(
            REQUEST_TIMEOUT,
            self.control.clone().open_stream(
                peer,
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
        let peer = identity.peer_id();
        let relay_config = config.relay.clone();
        if config.bootstrap.len() > 16 {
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
            Some(mdns::tokio::Behaviour::new(mdns::Config::default(), peer).map_err(network)?)
        } else {
            None
        };
        let mut swarm = SwarmBuilder::with_existing_identity(identity.into_keypair())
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
            .with_behaviour(|key, relay_client| Behaviour {
                kad,
                mdns: mdns.into(),
                autonat: autonat::Behaviour::new(peer, autonat::Config::default()),
                identify: identify::Behaviour::new(identify::Config::new(
                    namespace.node_protocol(),
                    key.public(),
                )),
                ping: ping::Behaviour::default(),
                streams: libp2p_stream::Behaviour::new(),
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
                limits: libp2p::connection_limits::Behaviour::new(
                    libp2p::connection_limits::ConnectionLimits::default()
                        .with_max_pending_incoming(Some(64))
                        .with_max_pending_outgoing(Some(64))
                        .with_max_established(Some(512))
                        .with_max_established_per_peer(Some(4)),
                ),
            })
            .map_err(network)?
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(120)))
            .build();

        for address in config.listen {
            swarm.listen_on(address).map_err(network)?;
        }
        for address in config.external_addresses {
            swarm.add_external_address(address);
        }
        let mut control = swarm.behaviour().streams.new_control();
        let directories = control
            .accept(
                StreamProtocol::try_from_owned(namespace.directory_protocol()).map_err(network)?,
            )
            .map_err(network)?;
        let sessions = control
            .accept(StreamProtocol::try_from_owned(namespace.session_protocol()).map_err(network)?)
            .map_err(network)?;
        let (commands, rx) = mpsc::channel(COMMAND_CAPACITY);
        let (addresses_tx, addresses) = watch::channel(Vec::new());
        let (incoming_tx, incoming) = mpsc::channel(config.max_sessions);
        let catalog = Arc::new(RwLock::new(HashMap::new()));
        let (policy_changes, changes) = watch::channel(());
        let task = tokio::spawn(
            NodeRuntime {
                swarm,
                commands: rx,
                addresses: addresses_tx,
                directories,
                sessions,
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
            namespace,
            peer,
            commands,
            control,
            catalog,
            policy_changes,
            addresses,
            incoming: Some(incoming),
            task: tokio::sync::Mutex::new(Some(task)),
        };
        timeout(REQUEST_TIMEOUT, async {
            while node.addresses.borrow().is_empty() {
                node.addresses.changed().await.map_err(|_| Error::Stopped)?;
            }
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

    /// DHT provider claims are hints. Confirm the authenticated host directory and
    /// service authorization before using a returned peer; discovery grants no authority.
    pub async fn discover(&self, service: ServiceId) -> Result<Vec<PeerId>> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Discover(
                provider_key(&self.namespace, service),
                tx,
            ))
            .await
            .map_err(|_| Error::Stopped)?;
        timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Stopped)?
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
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Discover(
                protocol_key(&self.namespace, &protocol),
                tx,
            ))
            .await
            .map_err(|_| Error::Stopped)?;
        timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::Stopped)?
    }

    pub async fn dial(&self, address: Multiaddr) -> Result<()> {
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

    /// To reserve a relay: listen on /.../p2p/RELAY/p2p-circuit, then wait for
    /// the circuit address in watch_addresses before publishing it to clients.
    pub async fn listen_on(&self, address: Multiaddr) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Command::Listen(address, tx))
            .await
            .map_err(|_| Error::Stopped)?;
        rx.await.map_err(|_| Error::Stopped)?
    }

    pub async fn add_external_address(&self, address: Multiaddr) -> Result<()> {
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
        timeout(REQUEST_TIMEOUT, async {
            let mut stream = self
                .control
                .clone()
                .open_stream(peer, StreamProtocol::try_from_owned(self.namespace.directory_protocol()).map_err(network)?)
                .await
                .map_err(network)?;
            write_frame(&mut stream, &DirectoryRequest {}).await?;
            let response: DirectoryResponse = read_frame(&mut stream).await?;
            if response.services.len() > MAX_SERVICES || response.addresses.len() > MAX_DIRECTORY_ADDRESSES {
                return Err(Error::Capacity);
            }
            for address in &response.addresses {
                let parsed: Multiaddr = address.parse().map_err(network)?;
                if address.len() > MAX_DIRECTORY_ADDRESS_BYTES || !matches!(parsed.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(id)) if id == peer) {
                    return Err(Error::Protocol("invalid directory address".into()));
                }
            }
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
        timeout(REQUEST_TIMEOUT, async {
            let mut stream = self
                .control
                .clone()
                .open_stream(
                    peer,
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

fn reachable_hint(address: &Multiaddr) -> bool {
    let text = address.to_string();
    !text.starts_with("/ip4/127.")
        && !text.starts_with("/ip6/::1")
        && !text.starts_with("/ip4/169.254.")
        && !text.starts_with("/ip6/fe80")
}

fn qualified_address(address: Multiaddr, local: PeerId) -> Multiaddr {
    // Relay transports already include the destination PeerId in listen events.
    if matches!(address.iter().last(), Some(libp2p::multiaddr::Protocol::P2p(peer)) if peer == local)
    {
        address
    } else {
        address.with(libp2p::multiaddr::Protocol::P2p(local))
    }
}

struct NodeRuntime {
    swarm: Swarm<Behaviour>,
    commands: mpsc::Receiver<Command>,
    addresses: watch::Sender<Vec<Multiaddr>>,
    directories: libp2p_stream::IncomingStreams,
    sessions: libp2p_stream::IncomingStreams,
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
            mut commands,
            addresses,
            mut directories,
            mut sessions,
            catalog,
            incoming,
            max_sessions,
            bootstrap,
            policy_changes,
            session_policy,
            namespace,
        } = self;
        let local = *swarm.local_peer_id();
        let permits = Arc::new(Semaphore::new(max_sessions));
        let handlers = Arc::new(Semaphore::new(max_sessions));
        let mut tasks = JoinSet::new();
        let mut pending: HashMap<PeerId, Vec<oneshot::Sender<Result<()>>>> = HashMap::new();
        type DiscoveryQuery = (oneshot::Sender<Result<Vec<PeerId>>>, HashSet<PeerId>);
        let mut queries: HashMap<kad::QueryId, DiscoveryQuery> = HashMap::new();
        let mut advertised: HashMap<ServiceId, String> = HashMap::new();
        let mut lan_peers: std::collections::BTreeMap<PeerId, Vec<Multiaddr>> =
            std::collections::BTreeMap::new();
        let mut compatible_peers = HashSet::new();
        let mut maintenance = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _=maintenance.tick()=>{
                    queries.retain(|_,(sender,_)|!sender.is_closed());
                    for address in &bootstrap {
                        if let Some(libp2p::multiaddr::Protocol::P2p(peer))=address.iter().last() {
                            swarm.behaviour_mut().kad.add_address(&peer,address.clone());
                            if !swarm.is_connected(&peer){let _=swarm.dial(address.clone());}
                        }
                    }
                    if !bootstrap.is_empty(){let _=swarm.behaviour_mut().kad.bootstrap();}
                },
                command = commands.recv() => match command {
                    Some(Command::Dial(address, response)) => {
                        pending.retain(|_, senders| { senders.retain(|s| !s.is_closed()); !senders.is_empty() });
                        let Some(libp2p::multiaddr::Protocol::P2p(peer)) = address.iter().last() else {
                            let _ = response.send(Err(Error::Protocol("dial address must end with /p2p/PEER".into())));
                            continue;
                        };
                        swarm.behaviour_mut().kad.add_address(&peer,address.clone());
                        if swarm.is_connected(&peer) { let _ = response.send(Ok(())); continue; }
                        if pending.values().map(Vec::len).sum::<usize>() >= COMMAND_CAPACITY {
                            let _ = response.send(Err(Error::Capacity)); continue;
                        }
                        if let Some(waiting) = pending.get_mut(&peer) { waiting.push(response); continue; }
                        match swarm.dial(address) {
                            Ok(()) => { pending.insert(peer, vec![response]); },
                            Err(error) => { let _ = response.send(Err(network(error))); },
                        }
                    }
                    Some(Command::Provide(service,response))=>{
                        let protocol = catalog.read().await.get(&service).map(|s| s.protocol.clone());
                        let result = if let Some(protocol) = protocol {
                            if let Some(old) = advertised.insert(service, protocol.clone())
                                && old != protocol && !advertised.values().any(|p| p == &old) {
                                swarm.behaviour_mut().kad.stop_providing(&protocol_key(&namespace, &old));
                            }
                            swarm.behaviour_mut().kad.start_providing(provider_key(&namespace, service))
                                .and_then(|_| swarm.behaviour_mut().kad.start_providing(protocol_key(&namespace, &protocol)))
                                .map(|_| ()).map_err(network)
                        } else { Err(Error::NotFound) };
                        let _=response.send(result);
                    }
                    Some(Command::Withdraw(service))=>{
                        swarm.behaviour_mut().kad.stop_providing(&provider_key(&namespace, service));
                        if let Some(protocol) = advertised.remove(&service)
                            && !advertised.values().any(|p| p == &protocol) {
                            swarm.behaviour_mut().kad.stop_providing(&protocol_key(&namespace, &protocol));
                        }
                    }
                    Some(Command::Discover(service,response))=>{
                        queries.retain(|_,(sender,_)|!sender.is_closed());
                        if queries.len()>=COMMAND_CAPACITY{let _=response.send(Err(Error::Capacity));continue;}
                        let query=swarm.behaviour_mut().kad.get_providers(service);
                        queries.insert(query,(response,HashSet::new()));
                    }
                    Some(Command::Peers(response)) => { let _ = response.send(lan_peers.keys().filter(|p| compatible_peers.contains(*p)).copied().collect()); }
                    Some(Command::PeerAddresses(peer, response)) => { let mut all = if compatible_peers.contains(&peer) { lan_peers.get(&peer).cloned().unwrap_or_default() } else { Vec::new() }; all.sort_by_key(|a| !reachable_hint(a)); let _ = response.send(all); }
                    Some(Command::DialPeer(peer, response)) => {
                        if swarm.is_connected(&peer) { let _ = response.send(Ok(())); continue; }
                        match swarm.dial(libp2p::swarm::dial_opts::DialOpts::peer_id(peer).build()) {
                            Ok(()) => { pending.entry(peer).or_default().push(response); }
                            Err(error) => { let _ = response.send(Err(network(error))); }
                        }
                    }
                    Some(Command::Listen(address, response)) => { let _ = response.send(swarm.listen_on(address).map(|_| ()).map_err(network)); }
                    Some(Command::External(address)) => { swarm.add_external_address(address); }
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
                    host_addresses.sort_by_key(|a| !a.contains("/p2p-circuit/"));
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
                Some((peer, stream)) = sessions.next() => {
                    let Ok(permit) = handlers.clone().try_acquire_owned() else { continue; };
                    let (catalog, incoming, permits) = (catalog.clone(), incoming.clone(), permits.clone());
                    let policies = SessionPolicies { changes: policy_changes.clone(), extension: session_policy.clone() };
                    tasks.spawn(async move {
                        let _permit = permit;
                        let result = timeout(REQUEST_TIMEOUT, accept_session(peer, local, stream, catalog, incoming, permits, policies)).await;
                        if !matches!(result, Ok(Ok(()))) { tracing::debug!(%peer, "session negotiation failed"); }
                    });
                }
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Err(error) = result { tracing::error!(%error, "protocol task failed"); }
                }
                event = swarm.select_next_some() => match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let address = qualified_address(address, local);
                        addresses.send_modify(|all| { if !all.contains(&address) { all.push(address.clone()); } });
                        tracing::info!(%address, "listening");
                    }
                    SwarmEvent::ExpiredListenAddr { address, .. } => {
                        let address = qualified_address(address, local);
                        addresses.send_modify(|all| all.retain(|a| a != &address));
                    }
                    SwarmEvent::ListenerClosed { addresses: expired, reason, .. } => {
                        let expired: Vec<_> = expired.into_iter().map(|a| qualified_address(a, local)).collect();
                        addresses.send_modify(|all| all.retain(|a| !expired.contains(a)));
                        if let Err(error) = reason { tracing::warn!(%error, "listener closed"); }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        if let Some(waiting) = pending.remove(&peer_id) {
                            for response in waiting { let _ = response.send(Ok(())); }
                        }
                    }
                    SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), error, .. } => {
                        if let Some(waiting) = pending.remove(&peer) {
                            for response in waiting { let _ = response.send(Err(network(&error))); }
                        }
                        tracing::debug!(%peer, %error, "connection failed");
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                        if info.protocol_version != namespace.node_protocol() {
                            compatible_peers.remove(&peer_id);
                            lan_peers.remove(&peer_id);
                            swarm.behaviour_mut().kad.remove_peer(&peer_id);
                            continue;
                        }
                        compatible_peers.insert(peer_id);
                        // Addresses are authenticated claims, not proof of reachability.
                        for address in info.listen_addrs.into_iter().take(16) {
                            swarm.add_peer_address(peer_id, address.clone());
                            if info.protocols.iter().any(|p|p.as_ref()==namespace.kad_protocol()) {swarm.behaviour_mut().kad.add_address(&peer_id,address);}
                        }
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Discovered(peers)))=>{
                        for (peer,address) in peers.into_iter().take(64){swarm.add_peer_address(peer,address.clone());lan_peers.entry(peer).or_default().push(address);if !swarm.is_connected(&peer) {let _=swarm.dial(libp2p::swarm::dial_opts::DialOpts::peer_id(peer).build());}}
                    }
                    SwarmEvent::Behaviour(BehaviourEvent::Mdns(mdns::Event::Expired(peers)))=>{
                        for (peer,address) in peers{swarm.behaviour_mut().kad.remove_address(&peer,&address);if let Some(all)=lan_peers.get_mut(&peer){all.retain(|a|a!=&address);if all.is_empty(){lan_peers.remove(&peer);}}}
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
                    public_key: key.public_key().encode_protobuf(),
                }],
            };
            let directory = LogDirectory(std::env::temp_dir().join(format!(
                "federated-core-session-policy-{}",
                ServiceId::new()
            )));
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
