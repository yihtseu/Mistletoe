//! Poll one authenticated voter per interval. Identity records are verified by
//! the same paged synchronization path used for an explicit repair.
use crate::{Cluster, Domain, Error, Federation, Result, cancelled};
use node::PeerId;
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

async fn sources<D: Domain>(cluster: &Cluster<D>) -> Vec<PeerId> {
    cluster
        .identity_voters()
        .await
        .values()
        .filter_map(|peer| peer.peer.parse().ok())
        .filter(|peer| peer != &cluster.node.peer_id())
        .collect()
}

/// A renewal requires one stable, applied membership throughout the round.
/// Pinned seeds, learners and single-voter configurations cannot renew leases.
async fn renew<D: Domain>(cluster: &Cluster<D>, timeout: Duration) -> Result<()> {
    let metrics = cluster.raft.metrics();
    let membership = metrics.borrow().membership_config.clone();
    let voters = membership.membership();
    let Some(change) = *membership.log_id() else {
        return Ok(());
    };
    let [ids] = voters.get_joint_config().as_slice() else {
        return Ok(());
    };
    if ids.len() < 2
        || !ids.contains(&cluster.id)
        || metrics
            .borrow()
            .last_applied
            .is_none_or(|last| last.index < change.index)
    {
        return Ok(());
    }
    let mut peers = BTreeSet::new();
    for id in ids {
        let peer: PeerId = voters
            .get_node(id)
            .ok_or(Error::Denied)?
            .peer
            .parse()
            .map_err(Error::protocol)?;
        if (peer == cluster.node.peer_id()) != (*id == cluster.id) || !peers.insert(peer) {
            return Err(Error::Denied);
        }
    }
    peers.remove(&cluster.node.peer_id());
    let (log, view) = &cluster.identity;
    let checkpoint = view.state()?.checkpoint().clone();
    let started = Instant::now();
    let probes = peers.into_iter().map(|peer| {
        tokio::time::timeout(
            timeout,
            authority::trust::confirms_head(&cluster.node, peer, &checkpoint),
        )
    });
    let mut matching = 1; // This voter also has a current view.
    for response in futures::future::join_all(probes).await {
        match response {
            Ok(Ok(true)) => matching += 1,
            Ok(Err(Error::Conflict)) => return Err(Error::Conflict),
            _ => {}
        }
    }
    if matching <= ids.len() / 2 {
        return Ok(());
    }
    // No network waits under the log lock. Expiry, a new identity record,
    // or a membership change while replies were in flight cancels the round.
    let log = log.lock().await;
    let current = metrics.borrow();
    if current.membership_config == membership
        && view.state()?.checkpoint() == &checkpoint
        && log.state().checkpoint() == &checkpoint
    {
        log.mark_current_at(started)?;
    }
    Ok(())
}

impl<D: Domain> Federation<D> {
    /// Remote voters eligible to supply identity history.
    pub async fn identity_sources(&self) -> Vec<PeerId> {
        match self.cluster() {
            Some(cluster) => sources(cluster).await,
            None => Vec::new(),
        }
    }

    /// Follow signed updates and opt into lease renewal by matching voter quorum.
    /// Expired heads still require a newer signed history or explicit recovery.
    pub async fn follow_identity_with_quorum(&mut self) -> Result<()> {
        self.follow_identity().await?;
        let cluster = self.cluster().ok_or(Error::Denied)?.clone();
        let interval =
            (self.view.remaining() / 4).clamp(Duration::from_millis(100), Duration::from_secs(30));
        let timeout = interval.min(Duration::from_secs(3));
        self.launch(|stop| async move {
            let rounds = async {
                loop {
                    tokio::time::sleep(interval).await;
                    // A failed round leaves the original expiry in force.
                    let _ = renew(&cluster, timeout).await;
                }
            };
            tokio::select! {
                biased;
                _ = cancelled(stop) => Ok(()),
                result = rounds => result,
            }
        })
        .await
    }

    /// Start the supervised voter follower. No changes to the service lease
    /// occur until the follower receives a newer signed history.
    pub async fn follow_identity(&mut self) -> Result<()> {
        let cluster = self.cluster().ok_or(Error::Denied)?.clone();
        let updates = self.identity_updates.clone();
        self.launch(|stop| async move {
            let poll = async {
                let mut cursor = 0;
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let Ok(_guard) = updates.try_lock() else {
                        continue;
                    };
                    let peers = sources(&cluster).await;
                    if peers.is_empty() {
                        continue;
                    }
                    let index = cursor % peers.len();
                    cursor = index + 1;
                    // A failed probe (offline, lagging or stale source) must
                    // not block the next voter or hold up operator repairs.
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        authority::trust::catch_up(
                            &cluster.node,
                            peers[index],
                            &cluster.identity.0,
                        ),
                    )
                    .await;
                }
            };
            tokio::select! {
                _ = cancelled(stop) => Ok(()),
                result = poll => result,
            }
        })
        .await
    }
}
