//! Executor behavior under contention.
mod support;
use agentic::{Error, Result};
use axum::{Json, Router, routing::post};
use protocol::agentic::*;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_executions_publish_every_receipt() -> Result<()> {
    const TASKS: usize = 12;
    let calls = Arc::new(AtomicUsize::new(0));
    // Release every request together so that receipts also race for the head.
    let barrier = Arc::new(tokio::sync::Barrier::new(TASKS));
    let (seen, gate) = (calls.clone(), barrier.clone());
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            let (seen, gate) = (seen.clone(), gate.clone());
            async move {
                seen.fetch_add(1, Ordering::SeqCst);
                gate.wait().await;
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
        "burst",
        1,
        1,
        BTreeMap::from([("local".into(), upstream(url, &["echo"]))]),
    )
    .await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", BTreeSet::from([net.peer(0)]), &net.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "echo", TASKS as u64),
        })
        .await?;
    let mut tasks = Vec::new();
    for index in 0..TASKS {
        let key = format!("task-{index}");
        agent.apply(submit(&key, "budget", "echo")).await?;
        tasks.push(task_id(&net.peer(1), &key));
    }
    let outcomes = futures::future::join_all(
        tasks
            .iter()
            .map(|task| agent.call("task_execute", json!({"task":task}))),
    )
    .await;
    for outcome in outcomes {
        let outcome = outcome?;
        assert_eq!(outcome["task"]["state"]["state"], "succeeded", "{outcome}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), TASKS);
    let state = snapshot(&owner).await?;
    let budget = &state.domain.agentic.capabilities[&CapabilityId("budget".into())];
    assert_eq!(
        (budget.used_calls, budget.reserved_calls),
        (TASKS as u64, 0)
    );
    drop((owner, agent));
    net.close().await?;
    external.abort();
    match external.await {
        Err(error) if error.is_cancelled() => Ok(()),
        other => Err(Error::protocol(format!("{other:?}"))),
    }
}
