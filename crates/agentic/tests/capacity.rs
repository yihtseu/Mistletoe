mod support;

use agentic::{Result, config};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, ToolId, task_id};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_capacity_shrinks_and_recovers_without_restarting_or_claiming_early() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let service = Router::new().route(
        "/mcp",
        post(|Json(request): Json<Value>| async move {
            Json(protocol::mcp_success(
                request["id"].clone(),
                json!({"content":[]}),
            ))
        }),
    );
    let external = tokio::spawn(async move { axum::serve(listener, service).await });
    let mut net = Net::start(
        "capacity",
        1,
        1,
        BTreeMap::from([("local".into(), upstream(url, &["verify"]))]),
    )
    .await?;
    let mut config = net.stop(0).await?;
    let file = net.directory.path().join("heartbeat.json");
    config.resources.heartbeat_file = Some(file.clone());
    config
        .resources
        .verification_tools
        .insert(ToolId("verify".into()));
    net.resume(0, config).await?;
    let admin = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    snapshot(&admin).await?;
    let write = |slots: u64| -> Result<()> {
        config::atomic_json(
            &file,
            &json!({"observed_ms":journal::journal::now_ms()?,
            "healthy":true,"capacity":{"verification":slots,"gateway":1}}),
        )
    };
    write(0)?;
    admin
        .apply(Action::RegisterTool {
            tool: tool("verify", "local", [net.peer(0)].into(), &net.peer(0)),
        })
        .await?;
    admin
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "verify", 1),
        })
        .await?;
    agent.apply(submit("job", "budget", "verify")).await?;
    let id = task_id(&net.peer(1), "job");
    let status = agent.call("node_capacity", json!({})).await?;
    assert_eq!(status["plan"]["verification"]["reason"], "no_capacity");
    assert_eq!(status["tools"]["verify"], "verification");
    assert_eq!(status["voting"], true);
    assert!(
        agent
            .call("task_execute", json!({"task":id}))
            .await
            .is_err()
    );
    assert_eq!(snapshot(&admin).await?.domain.agentic.tasks[&id].attempt, 0);
    write(2)?;
    let status = agent.call("node_capacity", json!({})).await?;
    assert_eq!(status["plan"]["verification"]["available"], 1);
    let outcome = agent.call("task_execute", json!({"task":id})).await?;
    assert_eq!(outcome["task"]["state"]["state"], "succeeded");
    assert_eq!(
        agent.call("node_capacity", json!({})).await?["plan"]["verification"]["reason"],
        "no_demand"
    );
    net.close().await?;
    external.abort();
    Ok(())
}
