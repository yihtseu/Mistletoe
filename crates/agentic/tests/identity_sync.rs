mod support;

use agentic::{Error, Result, SERVICE};
use protocol::TrustAction;
use std::time::Duration;
use support::{Net, append};

async fn wait_for_head(net: &Net, index: usize, head: &protocol::TrustCheckpoint) -> Result<()> {
    let view = net.host(index)?.runtime.federation.trust_view();
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            if view.state().is_ok_and(|state| state.checkpoint() == head) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .map_err(Error::protocol)
}

#[tokio::test]
async fn live_voters_and_restarting_voter_follow_signed_revocation() -> Result<()> {
    let mut net = Net::start("follow", 3, 1, Default::default()).await?;
    let mut manifest = net.manifest.clone();
    let owner = net.client(0, 0)?;
    // An enrolled member is not an eligible identity source.
    assert!(
        owner
            .call("identity_sync", serde_json::json!({"peer":net.peer(3)}))
            .await
            .is_err()
    );
    let stopped = net.stop(2).await?;
    append(
        &mut manifest,
        &net.keys[0],
        None,
        TrustAction::RevokePermission {
            id: "access-3".into(),
        },
    )?;
    let head = manifest.trust()?.checkpoint().clone();
    owner
        .call(
            "identity_append",
            serde_json::to_value(manifest.records.last().ok_or(Error::Denied)?)
                .map_err(Error::protocol)?,
        )
        .await?;
    wait_for_head(&net, 1, &head).await?;
    net.resume(2, stopped).await?;
    wait_for_head(&net, 2, &head).await?;
    for index in 0..3 {
        let state = net.host(index)?.runtime.federation.trust_view().state()?;
        assert!(!state.permits(&net.peer(3), &manifest.audience, SERVICE, "write"));
        assert_eq!(state.checkpoint(), &head);
        assert!(net.client(3, index)?.snapshot().await.is_err());
    }
    net.close().await
}
