mod support;

use agentic::{Error, Result, bridge::Bridge};
use serde_json::json;
use support::Net;

#[tokio::test]
async fn bridge_checks_admission_before_signing_and_pins_the_reviewed_roster() -> Result<()> {
    let net = Net::start("voter-admission", 1, 0, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let status = owner.call("consensus_status", json!({})).await?;
    assert_eq!(status["learners"], json!([]));
    assert_eq!(status["leader"], "1");
    assert!(status["last_log_index"].is_u64());
    assert_eq!(status["running"], true);
    assert_eq!(status["local_id"], status["leader"]);
    assert!(status["applied_index"].is_u64());
    assert_eq!(status.get("snapshot_index"), Some(&serde_json::Value::Null));
    assert_eq!(status.get("purged_index"), Some(&serde_json::Value::Null));
    let peer = identity::Identity::generate().peer_id().to_string();
    let candidate = json!({
        "id":"2",
        "peer":peer,
        "addresses":[format!("/ip4/127.0.0.1/tcp/4102/p2p/{peer}")]
    });
    let change = json!({"revision":status["revision"],"members":[candidate]});
    assert!(matches!(
        owner.call("consensus_set_members", change).await,
        Err(Error::Protocol(reason)) if reason.contains("enroll")
    ));
    assert_eq!(
        owner.call("consensus_status", json!({})).await?["members"],
        status["members"]
    );

    let mut config = owner.config.clone();
    config.pinned_voters = Some(Default::default());
    assert!(Bridge::new(config.clone()).is_err());
    config.pinned_voters = Some(
        federation::ConsensusConfig {
            members: vec![format!("/ip4/127.0.0.1/tcp/4102/p2p/{peer}")],
        }
        .peers()?,
    );
    // Even a genesis voter must appear in an explicitly pinned replacement roster.
    assert!(Bridge::new(config).is_err());
    net.close().await
}
