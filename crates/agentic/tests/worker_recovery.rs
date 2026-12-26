//! Simulate a worker exit between durable receipt persistence and Complete.
mod support;
use agentic::{
    Error, Result, config,
    worker::{WorkerConfig, work_until},
};
use protocol::agentic::{Action, TaskState, task_id};
use serde_json::json;
use std::time::Duration;
use support::{Net, grant, snapshot, submit, tool};

#[tokio::test]
async fn watch_recovers_only_saved_receipts_without_new_compute() -> Result<()> {
    let net = Net::start("reconcile", 1, 2, Default::default()).await?;
    let admin = net.client(0, 0)?;
    let actor = net.client(1, 0)?;
    let device = net.client(2, 0)?;
    admin
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(2)].into(), &net.peer(0)),
        })
        .await?;
    admin
        .apply(Action::Grant {
            grant: grant("budget", &net.peer(1), "echo", 2),
        })
        .await?;
    for key in ["saved", "interrupted"] {
        actor.apply(submit(key, "budget", "echo")).await?;
        let task = task_id(&net.peer(1), key);
        device
            .apply(Action::Claim {
                task: task.clone(),
                lease_ms: 60_000,
            })
            .await?;
        device.apply(Action::Start { task, attempt: 1 }).await?;
    }
    let mut cfg = WorkerConfig {
        bridge: device.config,
        data_dir: net.directory.path().join("worker"),
        upstreams: Default::default(),
        resources: Default::default(),
    };
    cfg.resources.owner_limits.clear();
    let app = cfg.data_dir.join(net.manifest.application_pin()?);
    let outbox = app.join(net.peer(2));
    for dir in [&cfg.data_dir, &app, &outbox] {
        config::private_dir(dir)?;
    }
    let saved = task_id(&net.peer(1), "saved");
    config::atomic_json(
        &outbox.join(format!("{}-1.json", saved.0)),
        &json!({
            "task":saved,"attempt":1,"receipt":{"is_error":false,"output_json":"{}"}
        }),
    )?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(work_until(cfg, Duration::from_millis(250), async {
        let _ = rx.await;
    }));
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let state = snapshot(&admin).await?;
            if matches!(
                state.domain.agentic.tasks[&saved].state,
                TaskState::Succeeded { .. }
            ) {
                let other = task_id(&net.peer(1), "interrupted");
                assert!(matches!(
                    state.domain.agentic.tasks[&other].state,
                    TaskState::Running { .. }
                ));
                assert_eq!(state.domain.agentic.tasks[&saved].attempt, 1);
                return Ok::<(), Error>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(Error::protocol)??;
    tx.send(()).map_err(|_| Error::Stopped)?;
    handle.await.map_err(Error::protocol)??;
    net.close().await
}
