//! Exercise selection and single dispatch across live MCP voters.
mod support;
use agentic::{Error, Result};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, task_id};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routes_only_to_an_eligible_available_executor() -> Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            seen.fetch_add(1, Ordering::SeqCst);
            async move {
                Json(protocol::mcp_success(
                    request["id"].clone(),
                    json!({"content":[{"type":"text","text":"done"}]}),
                ))
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", socket.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(socket, router).await });
    let net = Net::start(
        "dispatch",
        3,
        1,
        BTreeMap::from([("local".into(), upstream(url, &["echo"]))]),
    )
    .await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(3, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool(
                "echo",
                "local",
                [net.peer(1), net.peer(2)].into(),
                &net.peer(0),
            ),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(3), "echo", 2),
        })
        .await?;
    agent.apply(submit("once", "budget", "echo")).await?;
    let task = task_id(&net.peer(3), "once");
    let excluded = agent.config.clone();
    let mut offline = net.client(3, 1)?.config;
    let unused = std::net::TcpListener::bind("127.0.0.1:0")?;
    offline.endpoint = format!("http://{}/mcp", unused.local_addr()?);
    drop(unused);
    let live = net.client(3, 2)?.config;
    let mut other = live.clone();
    other.manifest.group = "foreign".into();
    assert!(matches!(
        agent.dispatch_once(task.clone(), vec![other]).await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        agent
            .dispatch_once(task.clone(), vec![owner.config.clone()])
            .await,
        Err(Error::Denied)
    ));
    assert!(matches!(
        agent
            .dispatch_once(task.clone(), vec![excluded.clone(), offline.clone()])
            .await,
        Err(Error::Capacity)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let result = agent
        .dispatch_once(task.clone(), vec![excluded, offline, live.clone()])
        .await?;
    assert_eq!(result["executor"], net.peer(2));
    assert!(result["contribution_revision"].is_null());
    assert_eq!(result["result"]["task"]["state"]["state"], "succeeded");
    assert!(agent.dispatch_once(task, vec![live]).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // With two eligible, authenticated peers, the source can include
    // the just-committed execution in the signed reliability projection.
    agent.apply(submit("balanced", "budget", "echo")).await?;
    let revision = snapshot(&agent).await?.revision;
    let task = task_id(&net.peer(3), "balanced");
    let result = agent
        .dispatch_once(
            task,
            vec![net.client(3, 1)?.config, net.client(3, 2)?.config],
        )
        .await?;
    assert_eq!(result["contribution_revision"], revision);
    assert_eq!(result["result"]["task"]["state"]["state"], "succeeded");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    net.close().await?;
    external.abort();
    Ok(())
}
