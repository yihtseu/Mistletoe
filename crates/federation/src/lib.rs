#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Library assembly for a local identity and governance authority.
//!
//! ```no_run
//! use federation::{Config, Federation, Identity, Result, Storage};
//! async fn run(identity: Identity, genesis: protocol::TrustGenesis, storage: Storage) -> Result<()> {
//!     let config: Config = Config::new(identity, genesis, storage)?;
//!     let federation = Federation::start(config).await?;
//!     federation.shutdown().await?;
//!     federation.join().await
//! }
//! ```
use std::{future::Future, path::PathBuf, sync::Arc, task::Poll, time::Duration};

pub use identity::{Identity, trust::TrustState};
pub use journal::{journal::Journal, trust::TrustView};
pub use protocol::{Error, Result};
pub use state::{Domain, EmptyDomain};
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

pub type SessionPolicy = fn(&TrustState, &str) -> Option<String>;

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
            domain: D::State::default(),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.namespace.validate()?;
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
            || self.binding.audience != self.identity.peer_id().to_string()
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

/// Owns every assembly task. Call `shutdown().await` then `join().await` to drain.
/// Dropping the federation cancels its tasks and stops its node.
pub struct Federation<D: Domain = EmptyDomain> {
    node: Arc<node::Node>,
    log: Arc<Mutex<journal::trust::TrustLog>>,
    view: TrustView,
    journal: Arc<Mutex<Journal<D>>>,
    access: node::AccessPolicy,
    incoming: Option<mpsc::Receiver<node::IncomingSession>>,
    stop: watch::Sender<bool>,
    tasks: JoinSet<Result<()>>,
}

impl<D: Domain> Federation<D> {
    pub async fn start(mut config: Config<D>) -> Result<Self> {
        config.validate()?;
        let pin = TrustState::genesis_digest(&config.genesis)?;
        let log = journal::trust::TrustLog::open_with_namespace(
            &config.storage.trust,
            &config.genesis,
            &pin,
            config.namespace.clone(),
        )?;
        // This assembly owns a local writer, so freshness lasts until shutdown or
        // a failed explicit synchronization. No remote snapshot is trusted.
        log.mark_current()?;
        let view = log.view(Duration::MAX)?;
        let mut genesis = state::State::<D>::new(config.binding)?;
        genesis.domain = config.domain;
        let journal = Arc::new(Mutex::new(Journal::open_with_namespace(
            &config.storage.journal,
            genesis,
            config.namespace.clone(),
        )?));
        config.network.namespace = config.namespace;
        config.network.session_policy = config.session_policy;
        let mut node = node::Node::start(config.identity, config.network).await?;
        let incoming = Some(node.take_incoming()?);
        let node = Arc::new(node);
        let log = Arc::new(Mutex::new(log));
        let (stop, _) = watch::channel(false);
        let mut federation = Self {
            node: node.clone(),
            log: log.clone(),
            view: view.clone(),
            journal: journal.clone(),
            access: config.access,
            incoming,
            stop,
            tasks: JoinSet::new(),
        };

        // Keep join pending even when every application service is disabled, and
        // report unexpected swarm termination through the same task group.
        let mut addresses = node.watch_addresses();
        federation
            .launch(async move {
                loop {
                    addresses.changed().await.map_err(|_| Error::Stopped)?;
                }
            })
            .await?;
        if config.services.identity {
            let node = node.clone();
            let log = log.clone();
            let view = view.clone();
            federation
                .launch(
                    async move { authority::trust::serve_with_view(&node, log, true, view).await },
                )
                .await?;
        }
        if config.services.governance {
            let node = node.clone();
            let journal = journal.clone();
            let view = view.clone();
            federation
                .launch(async move {
                    authority::journal::serve(&node, journal, view, protocol::GOVERNANCE_PROTOCOL)
                        .await
                })
                .await?;
        }
        if config.services.events {
            let authority = authority::authority::Authority::Local { journal, log, view };
            federation
                .launch(async move {
                    authority::events::serve_authority(node, authority, protocol::EVENTS_PROTOCOL)
                        .await
                })
                .await?;
        }
        Ok(federation)
    }

    // Each authority registers its protocol before its first pending poll. Wait
    // for that poll so start returns with enabled protocols already registered.
    async fn launch(
        &mut self,
        future: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<()> {
        let mut stop = self.stop.subscribe();
        let (ready, started) = oneshot::channel();
        self.tasks.spawn(async move {
            let mut future = std::pin::pin!(future);
            let mut ready = Some(ready);
            tokio::select! {
                biased;
                _ = stop.changed() => Ok(()),
                result = std::future::poll_fn(|cx| {
                    let poll = future.as_mut().poll(cx);
                    if let Some(ready) = ready.take() {
                        let result = match &poll {
                            Poll::Ready(Err(error)) => Err(Error::protocol(format!("service startup failed: {error}"))),
                            _ => Ok(()),
                        };
                        let _ = ready.send(result);
                    }
                    poll
                }) => result,
            }
        });
        started.await.map_err(|_| Error::Stopped)?
    }

    pub fn node(&self) -> &node::Node {
        &self.node
    }
    pub fn trust_view(&self) -> &TrustView {
        &self.view
    }
    pub fn journal(&self) -> Arc<Mutex<Journal<D>>> {
        self.journal.clone()
    }

    /// Pull and verify signed history from an authenticated peer with the same root.
    pub async fn synchronize(&self, peer: node::PeerId) -> Result<()> {
        authority::trust::synchronize(self.node(), peer, &self.log).await
    }

    /// Advertise a business hook with the configured default admission policy.
    pub async fn publish_service(&self, mut service: node::Service) -> Result<()> {
        service.access = self.access.clone();
        self.node().publish(service).await
    }
    pub fn take_incoming(&mut self) -> Result<mpsc::Receiver<node::IncomingSession>> {
        self.incoming
            .take()
            .ok_or_else(|| Error::protocol("incoming receiver already taken"))
    }

    /// Signal cancellation; `join` waits for handlers and the node to stop.
    pub async fn shutdown(&self) -> Result<()> {
        self.stop.send_replace(true);
        self.log.lock().await.mark_stale();
        Ok(())
    }

    /// Wait for all services. The first service failure stops the remaining tasks.
    pub async fn join(mut self) -> Result<()> {
        let mut failure = None;
        while let Some(result) = self.tasks.join_next().await {
            let result = result.map_err(Error::protocol).and_then(|result| result);
            let result = if result.is_ok() && !*self.stop.borrow() {
                Err(Error::Stopped)
            } else {
                result
            };
            if let Err(error) = result {
                if failure.is_none() {
                    failure = Some(error);
                }
                self.stop.send_replace(true);
            }
        }
        self.log.lock().await.mark_stale();
        match Arc::try_unwrap(self.node) {
            Ok(node) => {
                if let Err(error) = node.shutdown().await
                    && failure.is_none()
                {
                    failure = Some(error);
                }
            }
            Err(_) => {
                if failure.is_none() {
                    failure = Some(Error::protocol("node still held by a service task"));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}
