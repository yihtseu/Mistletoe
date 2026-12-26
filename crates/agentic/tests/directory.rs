//! The directory is local and short-lived, and follows live authorization.
mod support;
use agentic::{Error, Result};
use protocol::{TrustAction, agentic::Action};
use serde_json::json;
use std::time::Duration;
use support::{Net, append, snapshot, tool};

#[tokio::test]
async fn reports_only_live_authorized_workers_without_committing_heartbeats() -> Result<()> {
    let net = Net::start("directory", 1, 2, Default::default()).await?;
    let admin = net.client(0, 0)?;
    let first = net.client(1, 0)?;
    let second = net.client(2, 0)?;
    let registration = || Action::RegisterTool {
        tool: tool(
            "echo",
            "local",
            [net.peer(1), net.peer(2)].into(),
            &net.peer(0),
        ),
    };
    admin.apply(registration()).await?;
    let revision = snapshot(&admin).await?.revision;
    let announce = json!({"tools":["echo","unregistered"],"slots":2,"ttl_ms":120000});
    for invalid in [
        json!({"peer":net.peer(2)}),
        json!({"endpoint":"http://localhost:8000"}),
        json!({"ttl_ms":120001}),
        json!({"ttl_ms":0}),
        json!({"slots":257}),
        json!({"tools":vec!["echo";65]}),
    ] {
        let mut input = announce.clone();
        input
            .as_object_mut()
            .ok_or(Error::Denied)?
            .extend(invalid.as_object().ok_or(Error::Denied)?.clone());
        assert!(first.call("worker_heartbeat", input).await.is_err());
    }
    assert_eq!(
        admin.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    // The administrator can register this tool but cannot advertise it as an executor.
    assert_eq!(
        admin.call("worker_heartbeat", announce.clone()).await?["slots"],
        0
    );
    let ack = first.call("worker_heartbeat", announce.clone()).await?;
    assert_eq!(ack["revision"], revision);
    assert_eq!(
        ack["identity_head"],
        net.manifest.trust()?.checkpoint().head
    );
    assert_eq!(ack["peer"], net.peer(1));
    let listing = admin.call("worker_list", json!({})).await?;
    assert_eq!(listing["workers"][0]["tools"], json!(["echo"]));
    assert_eq!(listing["workers"][0]["slots"], 2);
    assert_eq!(
        first.call("worker_list", json!({"tool":"unknown"})).await?["workers"],
        json!([])
    );
    second.call("worker_heartbeat", announce.clone()).await?;
    let page = admin.call("worker_list", json!({"limit":1})).await?;
    assert_eq!(page["next_after"], page["workers"][0]["peer"]);
    let next = admin
        .call("worker_list", json!({"limit":1,"after":page["next_after"]}))
        .await?;
    assert_ne!(next["workers"][0]["peer"], page["workers"][0]["peer"]);
    assert_eq!(next["next_after"], json!(null));
    first
        .call(
            "worker_heartbeat",
            json!({"tools":[],"slots":0,"ttl_ms":1000}),
        )
        .await?;
    assert_eq!(
        admin.call("worker_list", json!({})).await?["workers"][0]["peer"],
        net.peer(2)
    );
    second
        .call(
            "worker_heartbeat",
            json!({"tools":["echo"],"slots":1,"ttl_ms":5}),
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        admin.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    assert_eq!(snapshot(&admin).await?.revision, revision);
    first.call("worker_heartbeat", announce.clone()).await?;
    admin.apply(registration()).await?;
    assert_eq!(
        admin.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    first.call("worker_heartbeat", announce.clone()).await?;
    let mut manifest = net.manifest.clone();
    append(
        &mut manifest,
        &net.keys[0],
        None,
        TrustAction::RevokePermission {
            id: "access-1".into(),
        },
    )?;
    admin
        .call(
            "identity_append",
            json!(manifest.records.last().ok_or(Error::Denied)?),
        )
        .await?;
    assert_eq!(
        admin.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    assert!(first.call("worker_heartbeat", announce).await.is_err());
    net.close().await
}
