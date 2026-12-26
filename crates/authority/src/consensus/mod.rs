//! Crash-fault consensus over authenticated Mistletoe streams. No HTTP control plane.
use state::Domain;
mod network;
use crate::{
    Error, Node, Result,
    governance::State,
    journal::{Acceptance, Exchange, Request},
};
pub use network::consensus_payload_bytes;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::Arc,
};

pub use journal::consensus::{Applied, Peer, Replicated, Store, TypeConfig};
pub type Raft = openraft::Raft<TypeConfig>;

fn raft_config() -> Result<openraft::Config> {
    openraft::Config {
        heartbeat_interval: 500,
        election_timeout_min: 1500,
        election_timeout_max: 3000,
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(256),
        max_in_snapshot_log_to_keep: 64,
        max_payload_entries: 16,
        // OpenRaft uses this deadline for every chunk, including the final
        // acknowledgement after the store verifies and persists the audit.
        install_snapshot_timeout: network::INSTALL_RPC_MS,
        snapshot_max_chunk_size: network::SNAPSHOT_CHUNK as u64,
        ..Default::default()
    }
    .validate()
    .map_err(err)
}

pub struct Cluster<D: Domain> {
    replay_cache: identity::mcp_envelope::ReplayCache,
    submissions: tokio::sync::Mutex<()>,
    pub raft: Raft,
    pub store: Store<D>,
    pub node: Arc<Node>,
    pub peers: BTreeMap<u64, Peer>,
    seeds: Option<BTreeMap<u64, Peer>>,
    pub id: u64,
    pub cluster: String,
    pub identity: (
        Arc<tokio::sync::Mutex<crate::trust::TrustLog>>,
        crate::trust::TrustView,
    ),
}
impl<D: Domain> Cluster<D> {
    pub async fn start(
        id: u64,
        node: Arc<Node>,
        path: &Path,
        genesis: State<D>,
        peers: BTreeMap<u64, Peer>,
        identity: (
            Arc<tokio::sync::Mutex<crate::trust::TrustLog>>,
            crate::trust::TrustView,
        ),
    ) -> Result<Arc<Self>> {
        Self::start_with_seeds(id, node, path, genesis, peers, identity, None).await
    }

    /// Additional pretrusted voters are used only while bootstrapping a fresh learner.
    pub async fn start_with_seeds(
        id: u64,
        node: Arc<Node>,
        path: &Path,
        genesis: State<D>,
        peers: BTreeMap<u64, Peer>,
        identity: (
            Arc<tokio::sync::Mutex<crate::trust::TrustLog>>,
            crate::trust::TrustView,
        ),
        seeds: Option<BTreeMap<u64, Peer>>,
    ) -> Result<Arc<Self>> {
        if let Some(active) = &seeds {
            crate::governance::validate_consensus_members(active)?;
            if peers.contains_key(&id)
                || active
                    .iter()
                    .any(|(i, p)| (*i == id) != (p.peer == node.peer_id().to_string()))
            {
                return Err(Error::Denied);
            }
        }
        crate::governance::validate_consensus_members(&peers)?;
        if id == 0
            || peers
                .get(&id)
                .is_some_and(|p| p.peer != node.peer_id().to_string())
        {
            return Err(Error::Denied);
        }
        let genesis = Self::genesis(genesis, &peers)?;
        let store =
            Store::open_with_log(path, genesis, node.namespace().clone(), identity.0.clone())
                .await?;
        let persisted = store.state().await.core;
        if persisted
            .consensus_members
            .iter()
            .any(|(i, p)| (*i == id) != (p.peer == node.peer_id().to_string()))
        {
            return Err(Error::Denied);
        }
        let cluster = store.cluster_id().await;
        let config = raft_config()?;
        let network = network::Network {
            node: node.clone(),
            cluster: cluster.clone(),
        };
        let raft = Raft::new(id, Arc::new(config), network, store.clone(), store.clone())
            .await
            .map_err(err)?;
        Ok(Arc::new(Self {
            replay_cache: Default::default(),
            submissions: tokio::sync::Mutex::new(()),
            raft,
            store,
            node,
            peers,
            seeds,
            id,
            cluster,
            identity,
        }))
    }
    pub fn genesis(mut state: State<D>, peers: &BTreeMap<u64, Peer>) -> Result<State<D>> {
        crate::governance::validate_consensus_members(peers)?;
        if state.revision != 0
            || (!state.consensus_members.is_empty() && state.consensus_members != *peers)
        {
            return Err(Error::Denied);
        }
        state.consensus_members = peers.clone();
        Ok(state)
    }
    /// Effective Raft voters, including both sets during joint consensus.
    pub fn voters(&self) -> BTreeMap<u64, Peer> {
        Self::voter_map(self.raft.metrics().borrow().membership_config.membership())
    }

    fn voter_map(members: &openraft::Membership<u64, Peer>) -> BTreeMap<u64, Peer> {
        members
            .voter_ids()
            .filter_map(|id| members.get_node(&id).cloned().map(|peer| (id, peer)))
            .collect()
    }

    /// A fresh replica may be replaying historical voter sets that no longer
    /// include any active voter. Use pinned seeds until its own admission.
    async fn bootstrap_for(
        &self,
        members: &openraft::Membership<u64, Peer>,
    ) -> Option<&BTreeMap<u64, Peer>> {
        if members.get_node(&self.id).is_some() {
            return None;
        }
        if let Some(seeds) = &self.seeds {
            let state = self.store.state().await;
            return (!state.retired_consensus_ids.contains(&self.id)).then_some(seeds);
        }
        members.get_joint_config().is_empty().then_some(&self.peers)
    }

    /// Identity history may come from pinned bootstrap peers or current voters only.
    pub async fn identity_voters(&self) -> BTreeMap<u64, Peer> {
        let metrics = self.raft.metrics().borrow().membership_config.clone();
        let members = metrics.membership();
        match self.bootstrap_for(members).await {
            Some(seeds) => seeds.clone(),
            None => Self::voter_map(members),
        }
    }

    /// Bootstrap is explicit, once, on the chosen initial node. Restarts never reinitialize.
    pub async fn initialize(&self) -> Result<()> {
        if !self.peers.contains_key(&self.id) {
            return Err(Error::Denied);
        }
        self.raft.initialize(self.peers.clone()).await.map_err(err)
    }
    pub async fn execute(
        &self,
        peer: crate::PeerId,
        exchange: Exchange,
        protocol: &str,
    ) -> Result<Applied> {
        let actor = self.actor(peer, &exchange, protocol).await?;
        let Request::Execute { command, history } = exchange.request else {
            return Err(Error::Denied);
        };
        let (signer, bound) = command.verify_with_namespace::<D>(self.node.namespace())?;
        if signer != actor.to_string() {
            return Err(Error::Denied);
        }
        // Every entry point, including a follower, requires a current independently verified identity view.
        let view = &self.identity.1;
        let current = view.state()?;
        if bound.identity != *current.checkpoint() {
            return Err(Error::Denied);
        }
        if let Some((_, peer)) = self.remote_leader() {
            return network::forward_request(
                self,
                peer,
                network::Rpc::Execute { command, history },
            )
            .await;
        }
        let _submission = self.submissions.lock().await;
        self.raft.ensure_linearizable().await.map_err(err)?;
        let now = crate::journal::now_ms()?;
        network::validate_clock(self, now).await?;
        if view.state()?.checkpoint() != current.checkpoint() {
            return Err(Error::Denied);
        }
        let request = Replicated {
            cluster: self.cluster.clone(),
            command,
            time_ms: now,
            identity: history,
        };
        self.store.preflight(&request).await?;
        self.raft
            .client_write(request)
            .await
            .map(|r| r.data)
            .map_err(err)
    }
    pub(super) async fn actor(
        &self,
        peer: crate::PeerId,
        exchange: &Exchange,
        protocol: &str,
    ) -> Result<crate::PeerId> {
        if !matches!(exchange.request, Request::Genesis) && exchange.genesis_hash != self.cluster {
            return Err(Error::Denied);
        }
        let genesis = self.store.genesis().await;
        Acceptance {
            peer,
            local_peer: self.node.peer_id(),
            identity: &self.identity.1,
            protocol,
            replay_cache: &self.replay_cache,
        }
        .actor(
            exchange,
            &self.cluster,
            &genesis.core.identity,
            crate::journal::now_ms()?,
        )
    }
    pub async fn response(&self, actor: crate::PeerId) -> Result<crate::journal::Response<D>> {
        if let Some((_, peer)) = self.remote_leader() {
            self.authorize(actor, &self.store.state().await)?;
            return network::forward_request(
                self,
                peer,
                network::Rpc::Response {
                    actor: actor.to_string(),
                },
            )
            .await;
        }
        self.raft.ensure_linearizable().await.map_err(err)?;
        let response = self.store.response().await?;
        self.authorize(actor, response.state.as_ref().ok_or(Error::Denied)?)?;
        Ok(response)
    }
    fn authorize(&self, actor: crate::PeerId, state: &State<D>) -> Result<()> {
        let current = self.identity.1.state()?;
        let allowed = state.can_read(&actor.to_string(), &current);
        if allowed { Ok(()) } else { Err(Error::Denied) }
    }
    fn remote_leader(&self) -> Option<(u64, Peer)> {
        let metrics = self.raft.metrics().borrow().clone();
        let id = metrics.current_leader.filter(|id| *id != self.id)?;
        metrics
            .membership_config
            .membership()
            .get_node(&id)
            .cloned()
            .map(|peer| (id, peer))
    }
    pub async fn snapshot(&self, actor: crate::PeerId) -> Result<State<D>> {
        self.response(actor).await?.state.ok_or(Error::Denied)
    }
    pub async fn serve(self: Arc<Self>, protocol: &str) -> Result<()> {
        self.serve_until(protocol, std::future::pending()).await
    }
    /// Await network handlers even when cancellation or membership maintenance ends first.
    pub async fn serve_until(
        self: Arc<Self>,
        protocol: &str,
        stop: impl std::future::Future<Output = ()>,
    ) -> Result<()> {
        let (cancel, cancelled) = tokio::sync::oneshot::channel();
        let serving = network::serve_until(self.clone(), protocol, async {
            let _ = cancelled.await;
        });
        tokio::pin!(serving);
        let result = tokio::select! {
            biased;
            // Register protocols before polling membership maintenance.
            result = &mut serving => return result,
            _ = stop => Ok(()),
            result = self.maintain_membership() => result,
        };
        let _ = cancel.send(());
        let drained = serving.await;
        result.and(drained)
    }

    pub(crate) async fn accepts(&self, id: u64, peer: crate::PeerId) -> bool {
        let actual = peer.to_string();
        let metrics = self.raft.metrics().borrow().membership_config.clone();
        let members = metrics.membership();
        if let Some(seeds) = self.bootstrap_for(members).await {
            return seeds.get(&id).is_some_and(|p| p.peer == actual);
        }
        members.get_node(&id).is_some_and(|p| p.peer == actual)
    }

    async fn reconcile(&self) -> Result<()> {
        // Serialize admission and promotion with signed changes, including
        // cancellations. A learner that is still catching up never holds this lock.
        let _submission = self.submissions.lock().await;
        let desired = self.store.state().await.core.consensus_members;
        let metrics = self.raft.metrics().borrow().clone();
        let membership = metrics.membership_config.membership();
        let target: BTreeSet<_> = desired.keys().copied().collect();
        let active: BTreeSet<_> = membership.voter_ids().collect();
        let obsolete = membership
            .learner_ids()
            .filter(|id| !target.contains(id))
            .collect::<BTreeSet<_>>();
        if !obsolete.is_empty() {
            self.raft
                .change_membership(openraft::ChangeMembers::RemoveNodes(obsolete), false)
                .await
                .map_err(err)?;
            return Ok(());
        }

        let mut updates = BTreeMap::new();
        for (id, peer) in &desired {
            if let Some(old) = membership.get_node(id) {
                // SetNodes must never rebind an id to another transport identity.
                if old.peer != peer.peer {
                    return Err(Error::Denied);
                }
                if old == peer {
                    continue;
                }
            }
            updates.insert(*id, peer.clone());
        }
        if !updates.is_empty() {
            // New nodes enter as learners. SetNodes also refreshes addresses
            // for existing peers, which add_learner deliberately ignores.
            self.raft
                .change_membership(openraft::ChangeMembers::SetNodes(updates), true)
                .await
                .map_err(err)?;
            return Ok(());
        }
        if active == target && membership.get_joint_config().len() == 1 {
            return Ok(());
        }

        // A learner entry alone does not imply successful replication. Check
        // every learner again on each retry and after leadership changes.
        let Some(barrier) = metrics.membership_config.log_id() else {
            return Ok(());
        };
        let Some(replication) = metrics.replication.as_ref() else {
            return Ok(());
        };
        // Require the membership entry and stay within one replication batch
        // of the current log head even if admission was pending for a long time.
        let minimum = barrier.index.max(
            metrics
                .last_log_index
                .unwrap_or_default()
                .saturating_sub(self.raft.config().max_payload_entries),
        );
        if target.difference(&active).any(|id| {
            replication
                .get(id)
                .and_then(Option::as_ref)
                .is_none_or(|matched| matched.index < minimum)
        }) {
            return Ok(());
        }
        self.raft
            .change_membership(target, false)
            .await
            .map_err(err)?;
        Ok(())
    }

    async fn maintain_membership(&self) -> Result<()> {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            tick.tick().await;
            if self.raft.metrics().borrow().current_leader != Some(self.id) {
                continue;
            }
            match tokio::time::timeout(std::time::Duration::from_secs(30), self.reconcile()).await {
                Ok(Ok(())) => {}
                result => tracing::warn!(?result, "consensus membership reconciliation will retry"),
            }
        }
    }
    pub async fn shutdown(&self) -> Result<()> {
        self.raft.shutdown().await.map_err(err)
    }
}
fn err(e: impl std::fmt::Display) -> Error {
    Error::Network(e.to_string())
}
