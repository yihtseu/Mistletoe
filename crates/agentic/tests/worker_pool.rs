//! Stall real upstream calls while inspecting the worker's remaining capacity.
mod support;

use agentic::{
    Error, Result,
    adaptive::Function,
    bridge::Bridge,
    config,
    resources::Policy,
    worker::{WorkerConfig, work_pool_until},
};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, CapabilityId, TaskState, ToolId, task_id};
use serde_json::{Value, json};
use std::{collections::BTreeSet, time::Duration};
use support::{Net, grant, snapshot, submit, tool, upstream};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

const POLL: Duration = Duration::from_millis(200);
const WAIT: Duration = Duration::from_secs(20);

async fn free(owner: &Bridge, slots: usize, tools: &[&str]) -> Result<()> {
    timeout(WAIT, async {
        loop {
            let list = owner.call("worker_list", json!({})).await?;
            let workers = &list["workers"];
            if (slots == 0 && workers == &json!([]))
                || (workers[0]["slots"] == slots && workers[0]["tools"] == json!(tools))
            {
                return Ok(());
            }
            sleep(POLL).await;
        }
    })
    .await
    .map_err(Error::protocol)?
}

type Call = (String, String, oneshot::Sender<()>);
async fn receive(
    calls: &mut mpsc::UnboundedReceiver<Call>,
    expected: &mut BTreeSet<String>,
) -> Result<(String, oneshot::Sender<()>)> {
    let (name, operation, release) = timeout(WAIT, calls.recv())
        .await
        .map_err(Error::protocol)?
        .ok_or(Error::Stopped)?;
    assert!(
        expected.remove(&operation),
        "unexpected or repeated operation {operation}"
    );
    Ok((name, release))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_worker_adapts_shared_and_class_slots_and_drains_every_receipt() -> Result<()> {
    let (send, mut calls) = mpsc::unbounded_channel::<Call>();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            let send = send.clone();
            async move {
                let (release, wait) = oneshot::channel();
                let _ = send.send((
                    request["params"]["name"]
                        .as_str()
                        .unwrap_or_default()
                        .into(),
                    request["id"].as_str().unwrap_or_default().into(),
                    release,
                ));
                let _ = wait.await;
                Json(protocol::mcp_success(
                    request["id"].clone(),
                    json!({"content":[]}),
                ))
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", socket.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(socket, router).await });
    let net = Net::start("pool", 1, 2, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    let actor = net.peer(1);
    let mut expected = BTreeSet::new();
    for name in ["echo", "verify"] {
        owner
            .apply(Action::RegisterTool {
                tool: tool(name, "local", [net.peer(2)].into(), &net.peer(0)),
            })
            .await?;
        owner
            .apply(Action::Grant {
                grant: grant(name, &actor, name, 2),
            })
            .await?;
        for n in 0..2 {
            let key = format!("{name}-{n}");
            expected.insert(format!("{}-1", task_id(&actor, &key).0));
            if name == "echo" {
                agent.apply(submit(&key, name, name)).await?;
            }
        }
    }
    let heartbeat = net.directory.path().join("heartbeat.json");
    let capacity = |execution: usize, verification: usize| {
        config::atomic_json(
            &heartbeat,
            &json!({
                "observed_ms":journal::journal::now_ms()?,
                "healthy":true,
                "capacity":{"execution":execution,"verification":verification}
            }),
        )
    };
    let cfg = WorkerConfig {
        bridge: net.client(2, 0)?.config,
        data_dir: net.directory.path().join("pool"),
        upstreams: [("local".into(), upstream(url, &["echo", "verify"]))].into(),
        resources: Policy {
            owner_limits: [(Function::Execution, 1), (Function::Verification, 2)].into(),
            verification_tools: [ToolId("verify".into())].into(),
            heartbeat_file: Some(heartbeat.clone()),
            max_age_ms: 120_000,
        },
    };
    for invalid in [0, 17] {
        assert!(
            work_pool_until(cfg.clone(), POLL, invalid, async {})
                .await
                .is_err()
        );
    }
    // More execution capacity than the owner permits. No verification yet.
    capacity(8, 0)?;
    let (stop, stopped) = oneshot::channel::<()>();
    let mut runner = tokio::spawn(work_pool_until(cfg, POLL, 2, async {
        let _ = stopped.await;
    }));
    let (name, first) = receive(&mut calls, &mut expected).await?;
    assert_eq!(name, "echo");
    free(&owner, 0, &[]).await?;
    assert!(timeout(POLL * 2, calls.recv()).await.is_err());
    // One verification can run alongside the outstanding execution. The shared
    // limit must keep the other verification queued even though its class has room.
    capacity(8, 2)?;
    free(&owner, 1, &["verify"]).await?;
    agent.apply(submit("verify-0", "verify", "verify")).await?;
    let (name, second) = receive(&mut calls, &mut expected).await?;
    assert_eq!(name, "verify");
    agent.apply(submit("verify-1", "verify", "verify")).await?;
    free(&owner, 0, &[]).await?;
    assert!(timeout(POLL * 2, calls.recv()).await.is_err());
    capacity(0, 0)?;
    first.send(()).map_err(|_| Error::Stopped)?;
    second.send(()).map_err(|_| Error::Stopped)?;
    timeout(WAIT, async {
        loop {
            let current = snapshot(&owner).await?;
            if current
                .domain
                .agentic
                .tasks
                .values()
                .filter(|job| matches!(job.state, TaskState::Succeeded { .. }))
                .count()
                == 2
            {
                return Ok::<(), Error>(());
            }
            sleep(POLL).await;
        }
    })
    .await
    .map_err(Error::protocol)??;
    free(&owner, 0, &[]).await?;
    capacity(8, 0)?;
    let (name, third) = receive(&mut calls, &mut expected).await?;
    assert_eq!(name, "echo");
    capacity(8, 2)?;
    let (name, fourth) = receive(&mut calls, &mut expected).await?;
    assert_eq!(name, "verify");
    assert!(expected.is_empty());
    stop.send(()).map_err(|_| Error::Stopped)?;
    assert!(timeout(POLL, &mut runner).await.is_err());
    third.send(()).map_err(|_| Error::Stopped)?;
    fourth.send(()).map_err(|_| Error::Stopped)?;
    timeout(WAIT, runner)
        .await
        .map_err(Error::protocol)?
        .map_err(Error::protocol)??;
    assert!(calls.try_recv().is_err());
    free(&owner, 0, &[]).await?;
    let current = snapshot(&owner).await?;
    for task in current.domain.agentic.tasks.values() {
        assert!(matches!(task.state, TaskState::Succeeded { .. }));
        assert_eq!(task.attempt, 1);
    }
    for name in ["echo", "verify"] {
        let budget = &current.domain.agentic.capabilities[&CapabilityId(name.into())];
        assert_eq!((budget.used_calls, budget.reserved_calls), (2, 0));
    }
    external.abort();
    net.close().await
}
