//! One application interface for local journals and replicated governance.
use crate::{
    Identity, Result,
    governance::{Action, State},
    journal::{Command, Journal, SignedCommand, now_ms},
};
use state::Domain;
use std::sync::Arc;
use tokio::sync::Mutex;
#[derive(Clone)]
pub enum Authority<D: Domain> {
    Local {
        journal: Arc<Mutex<Journal<D>>>,
        log: Arc<Mutex<crate::trust::TrustLog>>,
        view: crate::trust::TrustView,
    },
    #[cfg(feature = "consensus")]
    Replicated(Arc<crate::consensus::Cluster<D>>),
}
impl<D: Domain> Authority<D> {
    pub async fn serve(self, node: Arc<crate::Node>, protocol: &str) -> Result<()> {
        self.serve_until(node, protocol, std::future::pending())
            .await
    }
    /// Stop accepting streams and await all request handlers before returning.
    pub async fn serve_until(
        self,
        node: Arc<crate::Node>,
        protocol: &str,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        match self {
            Self::Local { journal, view, .. } => {
                crate::journal::serve_until(&node, journal, view, protocol, stop).await
            }
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.serve_until(protocol, stop).await,
        }
    }
    /// Only the elected replica runs external side effects; commits still require quorum.
    pub fn effect_epoch(&self) -> Option<u64> {
        match self {
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => {
                let metrics = cluster.raft.metrics().borrow().clone();
                (metrics.state == openraft::ServerState::Leader).then_some(metrics.current_term)
            }
            _ => Some(0),
        }
    }
    /// Local durable state for host assembly; network callers must use state/response authorization.
    pub async fn stored_state(&self) -> State<D> {
        match self {
            Self::Local { journal, .. } => journal.lock().await.state().clone(),
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.store.state().await,
        }
    }
    pub fn identity_view(&self) -> crate::trust::TrustView {
        match self {
            Self::Local { view, .. } => view.clone(),
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.identity.1.clone(),
        }
    }
    pub async fn genesis_hash(&self) -> String {
        match self {
            Self::Local { journal, .. } => journal.lock().await.genesis_hash().to_owned(),
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.cluster.clone(),
        }
    }
    pub async fn watch(&self) -> tokio::sync::watch::Receiver<crate::events::Event> {
        match self {
            Self::Local { journal, .. } => journal.lock().await.watch(),
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.store.watch(),
        }
    }
    pub async fn state(&self, actor: crate::PeerId) -> Result<State<D>> {
        match self {
            Self::Local { journal, view, .. } => {
                let trust = view.state()?;
                let journal = journal.lock().await;
                if !journal.state().can_read(&actor.to_string(), &trust) {
                    return Err(crate::Error::Denied);
                }
                Ok(journal.state().clone())
            }
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.snapshot(actor).await,
        }
    }
    /// Authorized snapshot with the durable head needed for local caller signing.
    pub async fn response(&self, actor: crate::PeerId) -> Result<crate::journal::Response<D>> {
        match self {
            Self::Local { journal, view, .. } => {
                let current = view.state()?;
                let journal = journal.lock().await;
                if !journal.state().can_read(&actor.to_string(), &current) {
                    return Err(crate::Error::Denied);
                }
                journal.snapshot()
            }
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => cluster.response(actor).await,
        }
    }
    /// Signed identity history for a caller already admitted to this authority.
    pub async fn identity_history(
        &self,
        actor: crate::PeerId,
    ) -> Result<crate::journal::TrustHistory> {
        self.state(actor).await?;
        let log = match self {
            Self::Local { log, .. } => log,
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => &cluster.identity.0,
        };
        log.lock().await.history_since(None)
    }
    /// Accept a caller-signed command without loading the caller's private key.
    pub async fn execute_signed(&self, actor: crate::PeerId, command: SignedCommand) -> Result<()> {
        match self {
            Self::Local { journal, log, view } => {
                let mut journal = journal.lock().await;
                let log = log.lock().await;
                let current = view.state()?;
                let (signer, _) = command.verify_with_namespace::<D>(journal.namespace())?;
                if signer != actor.to_string() {
                    return Err(crate::Error::Denied);
                }
                let history = log.history_since(journal.identity_checkpoint())?;
                journal.execute(command, history, &current, now_ms()?)
            }
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => {
                let (signer, _) = command.verify_with_namespace::<D>(cluster.node.namespace())?;
                if signer != actor.to_string() {
                    return Err(crate::Error::Denied);
                }
                let response = cluster.response(actor).await?;
                let proof = response.proof.ok_or(crate::Error::Denied)?;
                let history = cluster
                    .identity
                    .0
                    .lock()
                    .await
                    .consensus_delta(proof.identity.as_ref())?;
                let result = cluster
                    .execute(
                        actor,
                        crate::journal::Exchange {
                            genesis_hash: cluster.cluster.clone(),
                            delegation: None,
                            request: crate::journal::Request::Execute { command, history },
                        },
                        &cluster.node.namespace().governance_protocol(),
                    )
                    .await?;
                match result.error {
                    None => Ok(()),
                    Some(error) => Err(crate::Error::Protocol(error)),
                }
            }
        }
    }
    /// Verified local projection for service runtimes; never use this as a persisted snapshot.
    pub async fn operational_state(&self, actor: crate::PeerId) -> Result<State<D>> {
        let mut state = self.state(actor).await?;
        state.core = state.identity_core(self.identity_view().state()?.as_ref())?;
        Ok(state)
    }
    /// Local effects must only follow a successful durable commit.
    pub async fn apply(&self, identity: &Identity, action: Action<D>) -> Result<()> {
        match self {
            Self::Local { journal, log, view } => {
                let mut journal = journal.lock().await;
                let log = log.lock().await;
                let current = view.state()?;
                let now = now_ms()?;
                let command = SignedCommand::sign_with_namespace(
                    identity,
                    crate::journal::TrustedCommand {
                        genesis: journal.genesis_hash().into(),
                        previous: journal.head()?,
                        identity: current.checkpoint().clone(),
                        command: Command {
                            revision: journal.state().revision,
                            expires_ms: now.saturating_add(30_000),
                            action,
                        },
                    },
                    journal.namespace(),
                )?;
                let history = log.history_since(journal.identity_checkpoint())?;
                journal.execute(command, history, &current, now)
            }
            #[cfg(feature = "consensus")]
            Self::Replicated(cluster) => {
                let (log, view) = &cluster.identity;
                let response = cluster.response(identity.peer_id()).await?;
                let state = response.state.ok_or(crate::Error::Denied)?;
                let proof = response.proof.ok_or(crate::Error::Denied)?;
                let (command, history) = {
                    let log = log.lock().await;
                    let current = view.state()?;
                    let command = SignedCommand::sign_with_namespace(
                        identity,
                        crate::journal::TrustedCommand {
                            genesis: cluster.cluster.clone(),
                            previous: proof.head.ok_or(crate::Error::Denied)?,
                            identity: current.checkpoint().clone(),
                            command: Command {
                                revision: state.revision,
                                expires_ms: now_ms()?.saturating_add(30_000),
                                action,
                            },
                        },
                        cluster.node.namespace(),
                    )?;
                    (command, log.consensus_delta(proof.identity.as_ref())?)
                };
                let result = cluster
                    .execute(
                        identity.peer_id(),
                        crate::journal::Exchange {
                            genesis_hash: cluster.cluster.clone(),
                            delegation: None,
                            request: crate::journal::Request::Execute { command, history },
                        },
                        &cluster.node.namespace().governance_protocol(),
                    )
                    .await?;
                match result.error {
                    Some(e) => Err(crate::Error::Protocol(e)),
                    None => Ok(()),
                }
            }
        }
    }
}
