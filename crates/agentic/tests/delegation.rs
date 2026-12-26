mod support;
use agentic::{
    Error, Result,
    delegation::{Route, delegate},
};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, CapabilityId, TaskState, ToolId, task_id};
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
async fn two_federations_authorize_and_debit_independently_and_quarantine_ambiguity() -> Result<()>
{
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            let index = seen.fetch_add(1, Ordering::SeqCst);
            async move {
                assert_eq!(request["params"]["name"], "compute");
                assert_eq!(request["params"]["arguments"], json!({}));
                if index == 0 {
                    Json(protocol::mcp_success(
                        request["id"].clone(),
                        json!({"content":[{"type":"text","text":"done"}]}),
                    ))
                } else {
                    // Upstream took effect but its reply cannot be verified.
                    Json(json!({}))
                }
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", socket.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(socket, router).await });
    let a = Net::start("lab-a", 1, 2, Default::default()).await?;
    let b = Net::start(
        "lab-b",
        1,
        1,
        BTreeMap::from([("local".into(), upstream(url, &["compute"]))]),
    )
    .await?;
    let owner = a.client(0, 0)?;
    let remote = b.client(0, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool("outbound", "partner", [a.peer(2)].into(), &a.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("source-budget", &a.peer(1), "outbound", 2),
        })
        .await?;
    remote
        .apply(Action::RegisterTool {
            tool: tool("compute", "local", [b.peer(0)].into(), &b.peer(0)),
        })
        .await?;
    remote
        .apply(Action::Grant {
            grant: grant("target-budget", &b.peer(1), "compute", 2),
        })
        .await?;
    let actor = a.client(1, 0)?;
    let id = task_id(&a.peer(1), "first");
    actor
        .apply(submit("first", "source-budget", "outbound"))
        .await?;
    let mut route = Route {
        source: a.client(2, 0)?.config,
        target: b.client(1, 0)?.config,
        data_dir: a.directory.path().join("outbox"),
        source_tool: ToolId("outbound".into()),
        source_generation: 1,
        source_capability: CapabilityId("source-budget".into()),
        target_tool: ToolId("compute".into()),
        target_generation: 1,
        target_capability: CapabilityId("target-budget".into()),
        max_target_units: 1,
        ttl_ms: 60_000,
    };
    for invalid in [
        Route {
            target: route.source.clone(),
            ..route.clone()
        },
        Route {
            target_generation: 2,
            ..route.clone()
        },
        Route {
            max_target_units: 0,
            ..route.clone()
        },
        Route {
            target_capability: CapabilityId("unknown".into()),
            ..route.clone()
        },
        Route {
            source: a.client(1, 0)?.config,
            ..route.clone()
        },
    ] {
        assert!(Box::pin(delegate(invalid, id.clone())).await.is_err());
    }
    assert_eq!(
        snapshot(&owner).await?.domain.agentic.tasks[&id].state,
        TaskState::Queued
    );
    assert!(snapshot(&remote).await?.domain.agentic.tasks.is_empty());
    let file = a.directory.path().join("route.json");
    agentic::config::create_json(&file, &route)?;
    let command = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["delegate", "--config"])
        .arg(&file)
        .args(["--task", &id.0])
        .output()
        .await?;
    assert!(
        command.status.success(),
        "{}",
        String::from_utf8_lossy(&command.stderr)
    );
    let result: Value = serde_json::from_slice(&command.stdout).map_err(Error::protocol)?;
    assert_eq!(result["receipt"]["is_error"], false);
    let duplicate = Box::pin(delegate(route.clone(), id.clone())).await?;
    assert_eq!(duplicate, result);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let local = snapshot(&owner).await?;
    let foreign = snapshot(&remote).await?;
    let other = foreign
        .domain
        .agentic
        .tasks
        .values()
        .next()
        .ok_or(Error::NotFound)?;
    assert_eq!(other.state, local.domain.agentic.tasks[&id].state);
    assert_eq!(other.actor, b.peer(1));
    assert_eq!(other.attempt, 1);
    assert_eq!(
        local.domain.agentic.capabilities[&route.source_capability].used_calls,
        1
    );
    assert_eq!(
        foreign.domain.agentic.capabilities[&route.target_capability].used_calls,
        1
    );

    actor
        .apply(submit("ambiguous", "source-budget", "outbound"))
        .await?;
    let second = task_id(&a.peer(1), "ambiguous");
    assert!(
        Box::pin(delegate(route.clone(), second.clone()))
            .await
            .is_err()
    );
    assert!(matches!(
        snapshot(&owner).await?.domain.agentic.tasks[&second].state,
        TaskState::Uncertain { .. }
    ));
    route.data_dir = a.directory.path().join("empty");
    assert!(Box::pin(delegate(route, second)).await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    a.close().await?;
    b.close().await?;
    external.abort();
    Ok(())
}
