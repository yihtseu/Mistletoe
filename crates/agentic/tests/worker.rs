//! A member device can contribute compute without joining the voter set.
mod support;

use agentic::{
    Error, Result,
    adaptive::Function,
    worker::{WorkerConfig, work_once},
};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, CapabilityId, TaskState, task_id};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::{Net, grant, snapshot, submit, tool, upstream};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nonvoting_worker_obeys_owner_limits_and_executes_once() -> Result<()> {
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

    let net = Net::start("worker", 1, 2, Default::default()).await?;
    let voter = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    let voters = net.manifest.consensus().peers()?;
    voter
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(2)].into(), &net.peer(0)),
        })
        .await?;
    voter
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "echo", 1),
        })
        .await?;
    agent.apply(submit("once", "budget", "echo")).await?;
    let id = task_id(&net.peer(1), "once");
    let config = |limit| -> Result<WorkerConfig> {
        let mut worker = WorkerConfig {
            bridge: net.client(2, 0)?.config,
            data_dir: net.directory.path().join("nonvoting-worker"),
            upstreams: BTreeMap::from([("local".into(), upstream(url.clone(), &["echo"]))]),
            resources: Default::default(),
        };
        worker
            .resources
            .owner_limits
            .insert(Function::Execution, limit);
        Ok(worker)
    };

    assert!(matches!(
        work_once(config(0)?, Some(id.clone())).await,
        Err(Error::Capacity)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let before = snapshot(&voter).await?;
    assert_eq!(before.domain.agentic.tasks[&id].state, TaskState::Queued);
    assert_eq!(before.domain.agentic.tasks[&id].attempt, 0);

    let path = net.directory.path().join("worker.json");
    agentic::config::atomic_json(&path, &config(1)?)?;
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["work", "--config"])
        .arg(&path)
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).map_err(Error::protocol)?;
    assert_eq!(result["task"]["id"], json!(id));
    assert_eq!(result["task"]["state"]["state"], "succeeded");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Directly requesting the completed task must never repeat the effect.
    assert!(matches!(
        work_once(config(1)?, Some(id.clone())).await,
        Err(Error::NotFound)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let after = snapshot(&voter).await?;
    let committed = &after.domain.agentic.tasks[&id];
    assert!(matches!(committed.state, TaskState::Succeeded { .. }));
    assert_eq!(committed.attempt, 1);
    let budget = &after.domain.agentic.capabilities[&CapabilityId("budget".into())];
    assert_eq!((budget.used_calls, budget.reserved_calls), (1, 0));
    assert_eq!(after.consensus_members, voters);
    assert_eq!(
        voter.call("consensus_status", json!({})).await?["voters"],
        json!(voters)
    );
    net.close().await?;
    external.abort();
    Ok(())
}
