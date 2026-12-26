//! An outbound worker advertises a single slot and drains it on shutdown.
mod support;

use agentic::{
    Error, Result,
    bridge::Bridge,
    worker::{WorkerConfig, work_until},
};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, CapabilityId, TaskState, task_id};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use support::{Net, grant, snapshot, submit, tool, upstream};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

const POLL: Duration = Duration::from_millis(200);
const WAIT: Duration = Duration::from_secs(20);

async fn advertised(owner: &Bridge, peer: &str) -> Result<Duration> {
    timeout(WAIT, async {
        loop {
            let list = owner.call("worker_list", json!({})).await?;
            let workers = list["workers"].as_array().ok_or(Error::Denied)?;
            if let Some(worker) = workers.first() {
                assert_eq!(workers.len(), 1);
                assert_eq!(worker["peer"], peer);
                assert_eq!(worker["tools"], json!(["echo"]));
                assert_eq!(worker["slots"], 1);
                let ttl = worker["remaining_ms"].as_u64().ok_or(Error::Denied)?;
                assert!((1..=30_000).contains(&ttl));
                return Ok(Duration::from_millis(ttl));
            }
            sleep(POLL).await;
        }
    })
    .await
    .map_err(Error::protocol)?
}

async fn upstream_request(
    requests: &mut mpsc::UnboundedReceiver<(Value, oneshot::Sender<()>)>,
    owner: &Bridge,
    actor: &str,
    key: &str,
) -> Result<oneshot::Sender<()>> {
    let (operation, release) = timeout(WAIT, requests.recv())
        .await
        .map_err(Error::protocol)?
        .ok_or(Error::Stopped)?;
    let id = task_id(actor, key);
    assert_eq!(operation, format!("{}-1", id.0));
    assert_eq!(
        owner.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    Ok(release)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_heartbeat_serial_execution_and_graceful_drain() -> Result<()> {
    // Hold each upstream response until the test explicitly releases it.
    let (calls, mut requests) = mpsc::unbounded_channel();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(request): Json<Value>| {
            let calls = calls.clone();
            async move {
                let (release, released) = oneshot::channel::<()>();
                let _ = calls.send((request["id"].clone(), release));
                let _ = released.await;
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
    let net = Net::start("continuous", 1, 2, Default::default()).await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    let peer = net.peer(2);
    let voters = net.manifest.consensus().peers()?;
    owner
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [peer.clone()].into(), &net.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "echo", 3),
        })
        .await?;
    let config = WorkerConfig {
        bridge: net.client(2, 0)?.config,
        data_dir: net.directory.path().join("outbound"),
        upstreams: BTreeMap::from([("local".into(), upstream(url, &["echo"]))]),
        resources: Default::default(),
    };

    let start = || {
        let (stop, stopped) = oneshot::channel::<()>();
        let worker = tokio::spawn(work_until(config.clone(), POLL, async {
            let _ = stopped.await;
        }));
        (stop, worker)
    };
    let before = snapshot(&owner).await?.revision;
    let (stop, worker) = start();
    let ttl = advertised(&owner, &peer).await?;
    // Compare bounds on the expiration instant, allowing for the HTTP round trip
    // and millisecond rounding. A single advertisement must not pass this check.
    let expires_by = Instant::now() + ttl + Duration::from_millis(1);
    timeout(WAIT, async {
        loop {
            sleep(POLL).await;
            let started = Instant::now();
            if started + advertised(&owner, &peer).await? > expires_by {
                return Ok::<(), Error>(());
            }
        }
    })
    .await
    .map_err(Error::protocol)??;
    stop.send(()).map_err(|_| Error::Stopped)?;
    timeout(WAIT, worker)
        .await
        .map_err(Error::protocol)?
        .map_err(Error::protocol)??;
    assert_eq!(
        owner.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    assert_eq!(snapshot(&owner).await?.revision, before);

    let (stop, mut worker) = start();
    advertised(&owner, &peer).await?;
    agent.apply(submit("first", "budget", "echo")).await?;
    let first = upstream_request(&mut requests, &owner, &net.peer(1), "first").await?;
    agent.apply(submit("second", "budget", "echo")).await?;
    assert!(timeout(POLL * 2, requests.recv()).await.is_err());
    first.send(()).map_err(|_| Error::Stopped)?;

    let second = upstream_request(&mut requests, &owner, &net.peer(1), "second").await?;
    agent.apply(submit("after-stop", "budget", "echo")).await?;
    stop.send(()).map_err(|_| Error::Stopped)?;
    assert!(timeout(POLL, &mut worker).await.is_err());
    second.send(()).map_err(|_| Error::Stopped)?;
    timeout(WAIT, worker)
        .await
        .map_err(Error::protocol)?
        .map_err(Error::protocol)??;
    assert!(requests.try_recv().is_err());
    assert_eq!(
        owner.call("worker_list", json!({})).await?["workers"],
        json!([])
    );
    let after = snapshot(&owner).await?;
    for key in ["first", "second"] {
        let task = &after.domain.agentic.tasks[&task_id(&net.peer(1), key)];
        assert_eq!(task.attempt, 1);
        assert!(matches!(task.state, TaskState::Succeeded { .. }));
    }
    let pending = &after.domain.agentic.tasks[&task_id(&net.peer(1), "after-stop")];
    assert_eq!(pending.attempt, 0);
    assert_eq!(pending.state, TaskState::Queued);
    let budget = &after.domain.agentic.capabilities[&CapabilityId("budget".into())];
    assert_eq!((budget.used_calls, budget.reserved_calls), (2, 1));
    assert_eq!(after.consensus_members, voters);
    assert_eq!(
        owner.call("consensus_status", json!({})).await?["voters"],
        json!(voters)
    );
    net.close().await?;
    external.abort();
    Ok(())
}
