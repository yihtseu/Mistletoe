//! Independent local directories, real MCP envelopes and a single application pin.
mod support;
use agentic::{Error, Result};
use protocol::agentic::Action;
use serde_json::json;
use support::{Net, tool, upstream};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovers_across_voters_and_merges_duplicates_without_summing_slots() -> Result<()> {
    let net = Net::start(
        "discovery",
        3,
        1,
        [(
            "local".into(),
            upstream("http://127.0.0.1:1/mcp".into(), &["echo"]),
        )]
        .into(),
    )
    .await?;
    let admin = net.client(0, 0)?;
    let mut candidates = (0..3)
        .map(|i| net.client(0, i).map(|b| b.config))
        .collect::<Result<Vec<_>>>()?;
    for name in ["echo", "other"] {
        admin
            .apply(Action::RegisterTool {
                tool: tool(
                    name,
                    "local",
                    [net.peer(1), net.peer(3)].into(),
                    &net.peer(0),
                ),
            })
            .await?;
    }
    for (index, slots, tools) in [(0, 3, vec!["echo", "other"]), (1, 1, vec!["echo"])] {
        net.client(3, index)?
            .call(
                "worker_heartbeat",
                json!({"ttl_ms":120000,"slots":slots,"tools":tools}),
            )
            .await?;
    }
    let automatic = admin.discover_network().await?;
    assert_eq!(automatic["failures"], json!([]));
    assert_eq!(
        automatic["voters"].as_array().ok_or(Error::Denied)?.len(),
        3
    );
    assert_eq!(automatic["workers"][0]["slots"], 1);
    // Simulate a missing MCP route without disrupting consensus.
    candidates[2].endpoint.push_str("/missing");
    let report = admin.discover_workers(candidates.clone()).await?;
    assert_eq!(report["revision"], 2);
    assert_eq!(
        report["failures"],
        json!([{"peer":net.peer(2),"reason":"unavailable"}])
    );
    let voters = report["voters"].as_array().ok_or(Error::Denied)?;
    assert_eq!(voters.len(), 2);
    let executor = voters
        .iter()
        .find(|v| v["peer"] == net.peer(1))
        .ok_or(Error::Denied)?;
    assert_eq!(executor["tools"], json!({"echo":"execution"}));
    let workers = report["workers"].as_array().ok_or(Error::Denied)?;
    assert_eq!(workers.len(), 1);
    assert_eq!(workers[0]["peer"], net.peer(3));
    assert_eq!(workers[0]["slots"], 1);
    assert_eq!(workers[0]["tools"], json!(["echo"]));
    assert_eq!(
        workers[0]["sources"].as_array().ok_or(Error::Denied)?.len(),
        2
    );
    assert!((1..=120_000).contains(&workers[0]["remaining_ms"].as_u64().ok_or(Error::Denied)?));
    // A generation change invalidates both directory entries.
    admin
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(1)].into(), &net.peer(0)),
        })
        .await?;
    assert_eq!(
        admin.discover_workers(vec![candidates[1].clone()]).await?["workers"],
        json!([])
    );
    assert!(matches!(
        admin.discover_workers(vec![candidates[2].clone()]).await,
        Err(Error::AuthorityUnavailable)
    ));

    let bad = |config| admin.discover_workers(vec![candidates[0].clone(), config]);
    assert!(bad(candidates[0].clone()).await.is_err());
    let mut ambiguous = candidates[1].clone();
    ambiguous.endpoint = candidates[0].endpoint.replace("/mcp", "/./mcp");
    assert!(bad(ambiguous).await.is_err());
    assert!(bad(net.client(1, 1)?.config).await.is_err());
    let mut foreign = candidates[1].clone();
    foreign.manifest.group = "another".into();
    assert!(bad(foreign).await.is_err());
    net.close().await
}
