mod support;

use agentic::{Error, Result};
use std::time::Duration;
use support::Net;
use tokio::time::sleep;

#[tokio::test]
async fn a_single_voter_cannot_renew_itself() -> Result<()> {
    let mut net = Net::start("renew-one", 1, 0, Default::default()).await?;
    let mut cfg = net.stop(0).await?;
    cfg.identity_quorum_renewal = true;
    cfg.identity_lease_ms = 1_500;
    net.resume(0, cfg).await?;
    sleep(Duration::from_secs(2)).await;
    assert!(
        net.host(0)?
            .runtime
            .federation
            .trust_view()
            .state()
            .is_err()
    );
    net.close().await
}

#[tokio::test]
async fn matching_quorum_renews_but_stale_sources_and_expired_views_do_not() -> Result<()> {
    let mut net = Net::start("renew-three", 3, 0, Default::default()).await?;
    let mut cfg = net.stop(1).await?;
    cfg.identity_quorum_renewal = true;
    cfg.identity_lease_ms = 4_000;
    net.resume(1, cfg).await?;
    net.stop(2).await?;
    let source = &net.host(0)?.runtime.federation;
    let target = &net.host(1)?.runtime.federation;
    let checkpoint = source.trust_view().state()?.checkpoint().clone();
    sleep(Duration::from_secs(5)).await;
    // One unreachable voter. The local vote and one live peer suffice.
    assert_eq!(target.trust_view().state()?.checkpoint(), &checkpoint);
    let source_cluster = source.cluster().ok_or(Error::Denied)?;
    source_cluster.identity.0.lock().await.mark_stale();
    sleep(Duration::from_secs(5)).await;
    assert!(source.trust_view().state().is_err());
    assert!(target.trust_view().state().is_err());
    // Returning a fresh peer to service must not revive an expired local lease.
    source.confirm_identity(&checkpoint).await?;
    sleep(Duration::from_secs(3)).await;
    assert!(target.trust_view().state().is_err());
    target.synchronize(net.keys[0].peer_id()).await?;
    assert_eq!(target.trust_view().state()?.checkpoint(), &checkpoint);
    net.close().await
}
