#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![doc = include_str!("../../../README.md")]
//! Library assembly for identity and local or replicated governance.
//!
use std::{
    collections::BTreeMap, future::Future, path::PathBuf, sync::Arc, task::Poll, time::Duration,
};

pub use authority::{
    authority::Authority,
    consensus::{Cluster, consensus_payload_bytes},
};
pub use identity::{
    Identity,
    trust::{GenesisBuilder, RecordBuilder, TrustState},
};
pub use journal::{journal::Journal, trust::TrustView};
pub use node::{AccessPolicy, NodeConfig, RoutingPolicy, SessionPolicy, attribute_session};
pub use protocol::{Error, Namespace, Result, TrustGenesis};
pub use state::{Domain, EmptyDomain};
mod identity_sync;
pub mod routing;
pub mod workers;
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinSet,
};

/// Required durable files. Their parent directories must already exist.
#[derive(Clone, Debug)]
pub struct Storage {
    pub trust: PathBuf,
    pub journal: PathBuf,
}

/// Enabled wire services. Identity serving accepts signed identity records.
#[derive(Clone, Copy, Debug)]
pub struct Services {
    pub identity: bool,
    pub governance: bool,
    pub events: bool,
}
impl Default for Services {
    fn default() -> Self {
        Self {
            identity: true,
            governance: true,
            events: true,
        }
    }
}

/// Common imports for applications building a federation.
pub mod prelude {
    pub use crate::{
        AccessPolicy, Config, ConsensusConfig, Domain, EmptyDomain, Federation, GenesisBuilder,
        Identity, Namespace, NodeConfig, RecordBuilder, Result, Services, Storage, TrustGenesis,
        TrustState,
    };
}

pub const DEFAULT_MAX_STALENESS: Duration = Duration::from_secs(300);

/// Initial voters as complete multiaddresses ending in `/p2p/<peer>`.
/// The same set is required on every replica. IDs follow sorted PeerId strings.
#[derive(Clone, Debug)]
pub struct ConsensusConfig {
    pub members: Vec<String>,
}
impl ConsensusConfig {
    pub fn peers(&self) -> Result<std::collections::BTreeMap<u64, authority::consensus::Peer>> {
        let mut members = std::collections::BTreeMap::new();
        for address in &self.members {
            let addr: node::Multiaddr = address.parse().map_err(Error::protocol)?;
            let Some(node::AddressProtocol::P2p(peer)) = addr.iter().last() else {
                return Err(Error::protocol(
                    "consensus members require addresses ending in /p2p/<peer>",
                ));
            };
            if !members
                .entry(peer.to_string())
                .or_insert_with(std::collections::BTreeSet::new)
                .insert(addr.to_string())
            {
                return Err(Error::protocol("duplicate consensus address"));
            }
        }
        let peers = members
            .into_iter()
            .enumerate()
            .map(|(index, (peer, addresses))| {
                (
                    (index + 1) as u64,
                    authority::consensus::Peer {
                        peer,
                        addresses: addresses.into_iter().collect(),
                    },
                )
            })
            .collect();
        state::governance::validate_consensus_members(&peers)
            .map_err(|_| Error::protocol("consensus requires 1, 3, 5, or 7 valid members"))?;
        Ok(peers)
    }
}

/// Configuration contains no implicit identity root or storage location.
/// `namespace` and `session_policy` override their counterparts in `network`.
pub struct Config<D: Domain = EmptyDomain> {
    pub namespace: protocol::Namespace,
    pub identity: Identity,
    pub network: node::NodeConfig,
    pub genesis: protocol::TrustGenesis,
    pub storage: Storage,
    pub services: Services,
    /// Default admission for business services registered with `publish_service`.
    /// Raw authority protocols enforce their own identity and governance checks.
    pub access: node::AccessPolicy,
    pub session_policy: Option<SessionPolicy>,
    /// None selects a local single writer. Some selects replicated governance.
    pub consensus: Option<ConsensusConfig>,
    /// Authorization expires unless refreshed or synchronized.
    pub max_staleness: Duration,
    /// Governance authorization scope; register this service in identity history.
    pub binding: protocol::TrustBusinessBinding,
    /// Initial business state. Business transitions are supplied by `D`.
    pub domain: D::State,
}

impl<D: Domain> Config<D> {
    /// Required inputs cannot be omitted. Empty paths and invalid roots return errors.
    ///
    /// ```compile_fail
    /// use federation::{Config, EmptyDomain, Identity};
    /// let config = Config::<EmptyDomain>::new(Identity::generate());
    /// ```
    ///
    /// ```compile_fail
    /// use federation::{Config, EmptyDomain, Identity};
    /// fn missing_storage(genesis: protocol::TrustGenesis) {
    ///     let config = Config::<EmptyDomain>::new(Identity::generate(), genesis);
    /// }
    /// ```
    pub fn new(
        identity: Identity,
        genesis: protocol::TrustGenesis,
        storage: Storage,
    ) -> Result<Self> {
        let pin = validate_genesis(&genesis, &genesis.namespace)?;
        let club = genesis
            .founders
            .first()
            .ok_or_else(|| Error::protocol("genesis requires founders"))?
            .club
            .clone();
        let config = Self {
            namespace: genesis.namespace.clone(),
            binding: protocol::TrustBusinessBinding {
                genesis: pin,
                namespace: "governance".into(),
                audience: identity.peer_id().to_string(),
                service: "governance".into(),
                club,
            },
            identity,
            network: node::NodeConfig::new(genesis.namespace.clone()),
            genesis,
            storage,
            services: Services::default(),
            access: node::AccessPolicy::Deny,
            session_policy: None,
            consensus: None,
            max_staleness: DEFAULT_MAX_STALENESS,
            domain: D::State::default(),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_replica(None)
    }

    fn validate_replica(&self, joining: Option<&Joining>) -> Result<()> {
        self.namespace.validate()?;
        if self.max_staleness.is_zero() || self.max_staleness == Duration::MAX {
            return Err(Error::protocol("max_staleness must be finite and positive"));
        }
        if let Some(consensus) = &self.consensus {
            let peers = consensus.peers()?;
            let local = self.identity.peer_id().to_string();
            let initial = peers.values().any(|p| p.peer == local);
            if let Some((id, seeds)) = joining {
                state::governance::validate_consensus_members(seeds)?;
                if *id == 0
                    || initial
                    || peers.contains_key(id)
                    || seeds.iter().any(|(other, seed)| {
                        (other == id) != (seed.peer == local)
                            || peers.get(other).is_some_and(|p| p.peer != seed.peer)
                    })
                {
                    return Err(Error::protocol(
                        "joining voter requires a fresh id and matching peer identity",
                    ));
                }
            } else if !initial {
                return Err(Error::protocol("local identity must be a consensus member"));
            }
        } else if joining.is_some() {
            return Err(Error::protocol(
                "joining requires the original consensus configuration",
            ));
        }
        let pin = validate_genesis(&self.genesis, &self.namespace)?;
        let mut durable_paths = std::collections::HashSet::new();
        for (name, path) in [
            ("trust", &self.storage.trust),
            ("journal", &self.storage.journal),
        ] {
            if path.as_os_str().is_empty() || path.file_name().is_none() {
                return Err(Error::protocol(format!(
                    "storage.{name} requires a file path"
                )));
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new("."));
            if !parent.is_dir() {
                return Err(Error::protocol(format!(
                    "storage.{name} parent directory does not exist: {}",
                    parent.display()
                )));
            }
            if path.is_dir() {
                return Err(Error::protocol(format!(
                    "storage.{name} requires a file path"
                )));
            }
            let absolute =
                std::fs::canonicalize(parent)?.join(path.file_name().ok_or_else(|| {
                    Error::protocol(format!("storage.{name} requires a file path"))
                })?);
            let mut paths = vec![absolute.clone()];
            if name == "trust" {
                paths.push(absolute.with_extension("trust-lock"));
                paths.push(absolute.with_extension("trust-checkpoint"));
                paths.push(absolute.with_extension("trust-segments"));
            } else {
                paths.push(absolute.with_extension("lock"));
            }
            for path in paths {
                if !durable_paths.insert(path) {
                    return Err(Error::protocol(
                        "storage.trust, storage.journal, and their sidecars must be different files",
                    ));
                }
            }
        }
        if self.binding.genesis != pin
            || (self.consensus.is_none()
                && self.binding.audience != self.identity.peer_id().to_string())
        {
            return Err(Error::protocol(
                "binding must match genesis and local identity",
            ));
        }
        state::State::<D>::new(self.binding.clone())
            .map_err(|e| Error::protocol(format!("invalid governance binding: {e}")))?;
        Ok(())
    }
}

fn validate_genesis(
    genesis: &protocol::TrustGenesis,
    namespace: &protocol::Namespace,
) -> Result<String> {
    let pin = TrustState::genesis_digest(genesis)?;
    TrustState::new_with_namespace(genesis, &pin, namespace.clone())
        .map_err(|e| Error::protocol(format!("invalid genesis: {e}")))?;
    Ok(pin)
}

/// Owns every assembly task. `shutdown` cancels and awaits services and Raft.
/// `join` waits for termination and releases the assembly's node and storage owners.
/// Dropping the federation cancels its tasks and stops its node.
pub struct Federation<D: Domain = EmptyDomain> {
    node: Arc<node::Node>,
    log: Arc<Mutex<journal::trust::TrustLog>>,
    view: TrustView,
    identity_updates: Arc<Mutex<()>>,
    authority: Authority<D>,
    access: node::AccessPolicy,
    incoming: Option<mpsc::Receiver<node::IncomingSession>>,
    stop: watch::Sender<bool>,
    lifecycle: Mutex<Lifecycle>,
}

struct Lifecycle {
    tasks: JoinSet<Result<()>>,
    // This task also observes sender drop, so dropping the assembly stops Raft.
    raft_task: Option<tokio::task::JoinHandle<Result<()>>>,
    failure: Option<Error>,
}

impl Lifecycle {
    async fn drain(&mut self, stop: &watch::Sender<bool>) {
        while let Some(result) = self.tasks.join_next().await {
            let result = result.map_err(Error::protocol).and_then(|result| result);
            let result = if result.is_ok() && !*stop.borrow() {
                Err(Error::Stopped)
            } else {
                result
            };
            if let Err(error) = result {
                if self.failure.is_none() {
                    self.failure = Some(error);
                }
                stop.send_replace(true);
            }
        }
        if let Some(task) = self.raft_task.as_mut() {
            stop.send_replace(true);
            let result = task
                .await
                .map_err(Error::protocol)
                .and_then(|result| result);
            self.raft_task = None;
            if let Err(error) = result
                && self.failure.is_none()
            {
                self.failure = Some(error);
            }
        }
    }
}

async fn cancelled(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

type Joining = (u64, BTreeMap<u64, authority::consensus::Peer>);

impl<D: Domain> Federation<D> {
    pub async fn start(config: Config<D>) -> Result<Self> {
        Box::pin(Self::start_replica(config, None)).await
    }

    /// Start or restart a non-genesis replica, without initializing a new cluster.
    /// Keep the original consensus configuration for the genesis commitment.
    /// Pin the current voters independently. Governance must admit this id and
    /// peer before the leader will replicate to it. Never reuse retired IDs.
    pub async fn start_joining(
        config: Config<D>,
        id: u64,
        seeds: BTreeMap<u64, authority::consensus::Peer>,
    ) -> Result<Self> {
        Box::pin(Self::start_replica(config, Some((id, seeds)))).await
    }

    async fn start_replica(mut config: Config<D>, joining: Option<Joining>) -> Result<Self> {
        config.validate_replica(joining.as_ref())?;
        let pin = TrustState::genesis_digest(&config.genesis)?;
        let log = journal::trust::TrustLog::open_with_namespace(
            &config.storage.trust,
            &config.genesis,
            &pin,
            config.namespace.clone(),
        )?;
        // Starting the host confirms its locally verified head for one lease.
        log.mark_current()?;
        let view = log.view(config.max_staleness)?;
        let mut genesis = state::State::<D>::new(config.binding)?;
        genesis.domain = config.domain;
        config.network.namespace = config.namespace.clone();
        config.network.session_policy = config.session_policy;
        if let Some(consensus) = &config.consensus {
            let addresses = match &joining {
                Some((_, seeds)) => seeds
                    .values()
                    .flat_map(|p| p.addresses.iter())
                    .collect::<Vec<_>>(),
                None => consensus.members.iter().collect(),
            };
            for address in addresses {
                let addr: node::Multiaddr = address.parse().map_err(Error::protocol)?;
                if !matches!(addr.iter().last(), Some(node::AddressProtocol::P2p(peer)) if peer == config.identity.peer_id())
                {
                    config.network.bootstrap.push(addr);
                }
            }
        }
        let mut node = node::Node::start(config.identity, config.network).await?;
        let incoming = match node.take_incoming() {
            Ok(incoming) => Some(incoming),
            Err(error) => {
                let _ = node.shutdown().await;
                return Err(error);
            }
        };
        let node = Arc::new(node);
        let log = Arc::new(Mutex::new(log));
        let authority = async {
            Ok::<_, Error>(if let Some(consensus) = &config.consensus {
                let peers = consensus.peers()?;
                let id = joining
                    .as_ref()
                    .map(|(id, _)| *id)
                    .or_else(|| {
                        peers
                            .iter()
                            .find(|(_, p)| p.peer == node.peer_id().to_string())
                            .map(|(id, _)| *id)
                    })
                    .ok_or(Error::Denied)?;
                Authority::Replicated(
                    Cluster::start_with_seeds(
                        id,
                        node.clone(),
                        &config.storage.journal,
                        genesis,
                        peers,
                        (log.clone(), view.clone()),
                        joining.map(|(_, seeds)| seeds),
                    )
                    .await?,
                )
            } else {
                Authority::Local {
                    journal: Arc::new(Mutex::new(Journal::open_with_namespace(
                        &config.storage.journal,
                        genesis,
                        config.namespace,
                    )?)),
                    log: log.clone(),
                    view: view.clone(),
                }
            })
        }
        .await;
        let authority = match authority {
            Ok(authority) => authority,
            Err(error) => {
                if let Ok(node) = Arc::try_unwrap(node) {
                    let _ = node.shutdown().await;
                }
                return Err(error);
            }
        };
        let (stop, _) = watch::channel(false);
        let raft_task = match &authority {
            Authority::Replicated(cluster) => {
                let cluster = cluster.clone();
                let mut stopped = stop.subscribe();
                Some(tokio::spawn(async move {
                    let _ = stopped.changed().await;
                    cluster.shutdown().await
                }))
            }
            Authority::Local { .. } => None,
        };
        let mut federation = Self {
            node,
            log,
            view,
            identity_updates: Arc::new(Mutex::new(())),
            authority,
            access: config.access,
            incoming,
            stop,
            lifecycle: Mutex::new(Lifecycle {
                tasks: JoinSet::new(),
                raft_task,
                failure: None,
            }),
        };

        let startup = async {
            // Keep join pending with all services disabled and observe swarm failure.
            let mut addresses = federation.node.watch_addresses();
            federation
                .launch(|stop| async move {
                    tokio::select! {
                        biased;
                        _ = cancelled(stop) => Ok(()),
                        result = async {
                            loop {
                                addresses.changed().await.map_err(|_| Error::Stopped)?;
                            }
                        } => result,
                    }
                })
                .await?;
            if config.services.identity {
                let node = federation.node.clone();
                let log = federation.log.clone();
                let view = federation.view.clone();
                federation
                    .launch(|stop| async move {
                        authority::trust::serve_current_until(
                            &node,
                            log,
                            true,
                            view,
                            cancelled(stop),
                        )
                        .await
                    })
                    .await?;
            }
            if config.services.governance || config.consensus.is_some() {
                let node = federation.node.clone();
                let authority = federation.authority.clone();
                federation
                    .launch(|stop| async move {
                        authority
                            .serve_until(node, protocol::GOVERNANCE_PROTOCOL, cancelled(stop))
                            .await
                    })
                    .await?;
            }
            if config.services.events {
                let node = federation.node.clone();
                let authority = federation.authority.clone();
                federation
                    .launch(|stop| async move {
                        authority::events::serve_authority_until(
                            node,
                            authority,
                            protocol::EVENTS_PROTOCOL,
                            cancelled(stop),
                        )
                        .await
                    })
                    .await?;
            }
            Ok::<(), Error>(())
        }
        .await;
        if let Err(error) = startup {
            federation.shutdown().await;
            let _ = federation.join().await;
            return Err(error);
        }
        Ok(federation)
    }

    // Each authority registers its protocol before its first pending poll. Wait
    // for that poll so start returns with enabled protocols already registered.
    // The service itself handles cancellation and awaits its child tasks.
    async fn launch<F: Future<Output = Result<()>> + Send + 'static>(
        &mut self,
        service: impl FnOnce(watch::Receiver<bool>) -> F,
    ) -> Result<()> {
        let future = service(self.stop.subscribe());
        let (ready, started) = oneshot::channel();
        self.lifecycle.get_mut().tasks.spawn(async move {
            let mut future = std::pin::pin!(future);
            let mut ready = Some(ready);
            std::future::poll_fn(|cx| {
                let poll = future.as_mut().poll(cx);
                if let Some(ready) = ready.take() {
                    let result = match &poll {
                        Poll::Ready(Err(error)) => {
                            Err(Error::protocol(format!("service startup failed: {error}")))
                        }
                        _ => Ok(()),
                    };
                    let _ = ready.send(result);
                }
                poll
            })
            .await
        });
        started.await.map_err(|_| Error::Stopped)?
    }

    pub fn node(&self) -> &node::Node {
        &self.node
    }
    pub fn trust_view(&self) -> &TrustView {
        &self.view
    }
    /// The local journal exists only in single-writer mode.
    pub fn journal(&self) -> Option<Arc<Mutex<Journal<D>>>> {
        match &self.authority {
            Authority::Local { journal, .. } => Some(journal.clone()),
            Authority::Replicated(_) => None,
        }
    }
    pub fn authority(&self) -> &Authority<D> {
        &self.authority
    }
    pub fn cluster(&self) -> Option<&Arc<Cluster<D>>> {
        match &self.authority {
            Authority::Replicated(cluster) => Some(cluster),
            Authority::Local { .. } => None,
        }
    }
    /// Explicit host confirmation of the locally verified identity head, including after expiry.
    /// The host must establish that this head is current; prefer synchronize for remote sources.
    pub async fn refresh(&self) -> Result<()> {
        let _guard = self.identity_updates.lock().await;
        let log = self.log.lock().await;
        if *self.stop.borrow() {
            return Err(Error::Stopped);
        }
        log.mark_current()
    }
    /// Read locally verified history for host administration, including while stale.
    /// Network callers require the host's own authentication policy.
    pub async fn local_identity_history(&self) -> Result<journal::journal::TrustHistory> {
        self.log.lock().await.history_since(None)
    }
    /// A bounded signed delta after an authenticated local prefix.
    pub async fn identity_page(
        &self,
        from: &protocol::TrustCheckpoint,
    ) -> Result<Vec<protocol::TrustRecord>> {
        self.log.lock().await.page(from)
    }
    /// Confirm an operator-reviewed identity checkpoint without a concurrent head change.
    pub async fn confirm_identity(&self, checkpoint: &protocol::TrustCheckpoint) -> Result<()> {
        let _guard = self.identity_updates.lock().await;
        let log = self.log.lock().await;
        if *self.stop.borrow() {
            return Err(Error::Stopped);
        }
        if log.state().checkpoint() != checkpoint {
            return Err(Error::Conflict);
        }
        log.mark_current()
    }
    /// Append a fully signed identity record only while authorization is current.
    pub async fn append_identity(&self, record: protocol::TrustRecord) -> Result<()> {
        let _guard = self.identity_updates.lock().await;
        let mut log = self.log.lock().await;
        if *self.stop.borrow() {
            return Err(Error::Stopped);
        }
        self.view.state()?;
        log.append(record)
    }

    /// Pull and verify signed history from an authenticated peer with the same root.
    pub async fn synchronize(&self, peer: node::PeerId) -> Result<()> {
        let _guard = self.identity_updates.lock().await;
        if *self.stop.borrow() {
            return Err(Error::Stopped);
        }
        let result = authority::trust::synchronize(self.node(), peer, &self.log).await;
        if *self.stop.borrow() {
            self.log.lock().await.mark_stale();
            return Err(Error::Stopped);
        }
        result
    }

    /// Advertise a business hook with the configured default admission policy.
    pub async fn publish_service(&self, mut service: node::Service) -> Result<()> {
        if *self.stop.borrow() {
            return Err(Error::Stopped);
        }
        service.access = self.access.clone();
        self.node().publish(service).await
    }
    pub fn take_incoming(&mut self) -> Result<mpsc::Receiver<node::IncomingSession>> {
        self.incoming
            .take()
            .ok_or_else(|| Error::protocol("incoming receiver already taken"))
    }

    /// Cancel admission and await every service handler and Raft task.
    /// Repeated or concurrent calls share the same drain. `join` releases owners.
    pub async fn shutdown(&self) {
        self.stop.send_replace(true);
        self.log.lock().await.mark_stale();
        self.drain().await;
    }

    async fn drain(&self) {
        self.lifecycle.lock().await.drain(&self.stop).await;
        self.log.lock().await.mark_stale();
    }

    /// Wait for all tasks; the first failure cancels the remaining services.
    /// After `shutdown`, this only releases owners and stops the transport.
    pub async fn join(self) -> Result<()> {
        self.drain().await;
        let mut failure = self.lifecycle.lock().await.failure.take();
        drop(self.authority);
        if let Err(error) = self.node.shutdown().await
            && failure.is_none()
        {
            failure = Some(error);
        }
        failure.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lifecycle_drain_waits_for_tasks_and_is_repeatable() {
        let (stop, _) = watch::channel(false);
        let resource = Arc::new(());
        let mut lifecycle = Lifecycle {
            tasks: JoinSet::new(),
            raft_task: None,
            failure: None,
        };
        for _ in 0..3 {
            let stop = stop.subscribe();
            let resource = resource.clone();
            lifecycle.tasks.spawn(async move {
                cancelled(stop).await;
                tokio::task::yield_now().await;
                drop(resource);
                Ok(())
            });
        }
        let stopped = stop.subscribe();
        let raft_resource = resource.clone();
        lifecycle.raft_task = Some(tokio::spawn(async move {
            cancelled(stopped).await;
            tokio::task::yield_now().await;
            drop(raft_resource);
            Ok(())
        }));
        // Cancellation must also reach tasks that have not been polled yet.
        stop.send_replace(true);
        lifecycle.drain(&stop).await;
        assert_eq!(Arc::strong_count(&resource), 1);
        assert!(lifecycle.tasks.is_empty());
        assert!(lifecycle.raft_task.is_none());
        assert!(lifecycle.failure.is_none());
        lifecycle.drain(&stop).await;
        assert!(lifecycle.failure.is_none());
    }

    #[tokio::test]
    async fn lifecycle_failure_cancels_and_awaits_other_tasks() {
        let (stop, _) = watch::channel(false);
        let resource = Arc::new(());
        let mut lifecycle = Lifecycle {
            tasks: JoinSet::new(),
            raft_task: None,
            failure: None,
        };
        lifecycle.tasks.spawn(async { Err(Error::Denied) });
        let stopped = stop.subscribe();
        let owned = resource.clone();
        lifecycle.tasks.spawn(async move {
            cancelled(stopped).await;
            tokio::task::yield_now().await;
            drop(owned);
            Ok(())
        });
        tokio::time::timeout(Duration::from_secs(1), lifecycle.drain(&stop))
            .await
            .unwrap();
        assert!(*stop.borrow());
        assert_eq!(Arc::strong_count(&resource), 1);
        assert!(matches!(lifecycle.failure, Some(Error::Denied)));
        lifecycle.drain(&stop).await;
        assert!(matches!(lifecycle.failure, Some(Error::Denied)));
    }

    #[tokio::test]
    async fn interrupted_drain_keeps_the_raft_handle_for_the_next_waiter() {
        let (stop, _) = watch::channel(true);
        let (release, released) = oneshot::channel();
        let resource = Arc::new(());
        let owned = resource.clone();
        let mut lifecycle = Lifecycle {
            tasks: JoinSet::new(),
            raft_task: Some(tokio::spawn(async move {
                let _ = released.await;
                drop(owned);
                Ok(())
            })),
            failure: None,
        };
        {
            let drain = lifecycle.drain(&stop);
            tokio::pin!(drain);
            std::future::poll_fn(|cx| {
                assert!(drain.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert!(lifecycle.raft_task.is_some());
        release.send(()).unwrap();
        lifecycle.drain(&stop).await;
        assert_eq!(Arc::strong_count(&resource), 1);
        assert!(lifecycle.raft_task.is_none());
        assert!(lifecycle.failure.is_none());
    }

    #[test]
    fn consensus_configuration_is_order_independent_and_rejects_invalid_members() {
        let identities: Vec<_> = (0..3).map(|_| Identity::generate()).collect();
        let members: Vec<_> = identities
            .iter()
            .enumerate()
            .map(|(i, key)| format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", 20000 + i, key.peer_id()))
            .collect();
        let a = ConsensusConfig {
            members: members.clone(),
        }
        .peers()
        .unwrap();
        let b = ConsensusConfig {
            members: members.iter().rev().cloned().collect(),
        }
        .peers()
        .unwrap();
        assert_eq!(a, b);
        for invalid in [
            vec![],
            members[..2].to_vec(),
            vec![members[0].clone(); 3],
            vec!["/ip4/127.0.0.1/tcp/20000".into()],
        ] {
            assert!(ConsensusConfig { members: invalid }.peers().is_err());
        }
        let dir = tempfile::tempdir().unwrap();
        let (genesis, _) = GenesisBuilder::new(Namespace::new("outside", 1).unwrap(), 1)
            .founder(
                identities[0].peer_id(),
                "office",
                identities[0].public_key(),
            )
            .build()
            .unwrap();
        let mut config: Config = Config::new(
            identities[0].clone(),
            genesis,
            Storage {
                trust: dir.path().join("trust"),
                journal: dir.path().join("journal"),
            },
        )
        .unwrap();
        assert_eq!(config.max_staleness, DEFAULT_MAX_STALENESS);
        config.consensus = Some(ConsensusConfig { members });
        config.validate().unwrap();
        config.identity = Identity::generate();
        assert!(
            config
                .validate()
                .unwrap_err()
                .to_string()
                .contains("local identity")
        );
        config.identity = identities[0].clone();
        for invalid in [Duration::ZERO, Duration::MAX] {
            config.max_staleness = invalid;
            assert!(
                config
                    .validate()
                    .unwrap_err()
                    .to_string()
                    .contains("max_staleness")
            );
        }
    }

    #[tokio::test]
    async fn bounded_identity_view_rejects_authority_reads_and_writes_after_expiry() {
        let key = Identity::generate();
        let (genesis, pin) = GenesisBuilder::new(Namespace::new("outside", 1).unwrap(), 1)
            .founder(key.peer_id(), "office", key.public_key())
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut log = journal::trust::TrustLog::open_with_namespace(
            &dir.path().join("trust"),
            &genesis,
            &pin,
            genesis.namespace.clone(),
        )
        .unwrap();
        let view = log.view(Duration::from_millis(100)).unwrap();
        let actions = [
            protocol::TrustAction::RegisterService {
                service: "governance".into(),
                audience: key.peer_id().to_string(),
                club: "office".into(),
            },
            protocol::TrustAction::GrantPermission {
                id: "admin".into(),
                member: key.peer_id().to_string(),
                service: "governance".into(),
                permission: "admin".into(),
            },
        ];
        for action in actions {
            let mut builder = RecordBuilder::new(log.state(), action);
            builder.sign(&key).unwrap();
            log.append(builder.finish().unwrap()).unwrap();
        }
        let config: Config = Config::new(
            key.clone(),
            genesis,
            Storage {
                trust: dir.path().join("other"),
                journal: dir.path().join("journal"),
            },
        )
        .unwrap();
        let authority = Authority::Local {
            journal: Arc::new(Mutex::new(
                Journal::<EmptyDomain>::open_with_namespace(
                    &config.storage.journal,
                    state::State::new(config.binding).unwrap(),
                    config.namespace,
                )
                .unwrap(),
            )),
            log: Arc::new(Mutex::new(log)),
            view: view.clone(),
        };
        let action = || state::governance::Action::<EmptyDomain>::AnchorDigest {
            id: "report".into(),
            digest: "a".repeat(64),
        };
        let Authority::Local { log, .. } = &authority else {
            unreachable!()
        };
        log.lock().await.mark_current().unwrap();
        authority.state(key.peer_id()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(matches!(
            authority.state(key.peer_id()).await,
            Err(Error::AuthorityUnavailable)
        ));
        assert!(matches!(
            authority.apply(&key, action()).await,
            Err(Error::AuthorityUnavailable)
        ));
        log.lock().await.mark_current().unwrap();
        authority.apply(&key, action()).await.unwrap();
        assert_eq!(authority.state(key.peer_id()).await.unwrap().revision, 1);
        log.lock().await.mark_stale();
        assert!(matches!(view.state(), Err(Error::AuthorityUnavailable)));
    }
}
