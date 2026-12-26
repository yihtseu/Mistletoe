//! Interrupt the real executor after two upstream effects. Only one response
//! reaches the executor before SIGKILL, and neither reaches consensus.
mod support;
use agentic::{Error, Result, config};
use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
use protocol::agentic::*;
use serde_json::{Value, json};
use state::agentic::{AgenticState, usage_report};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use support::*;
use tokio::{sync::Notify, time::timeout};

#[derive(Default)]
struct Ledger {
    effects: Mutex<Vec<(String, Receipt)>>,
    reply_to: String,
    started: Notify,
    release: Notify,
}

async fn charge_account(
    State(ledger): State<Arc<Ledger>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Json<Value> {
    let operation = headers["Idempotency-Key"].to_str().unwrap();
    assert_eq!(operation, request["id"]);
    let output = json!({"content":[{"type":"text","text":operation}]});
    ledger.effects.lock().unwrap().push((
        operation.to_owned(),
        Receipt {
            output_json: output.to_string(),
            is_error: false,
        },
    ));
    ledger.started.notify_one();
    if operation == ledger.reply_to {
        ledger.release.notified().await;
    } else {
        std::future::pending::<()>().await;
    }
    Json(protocol::mcp_success(request["id"].clone(), output))
}

fn accounting(state: &AgenticState, receipted: u64) {
    let budget = &state.capabilities[&CapabilityId("budget".into())];
    assert_eq!((budget.used_calls, budget.used_units), (2, 6));
    assert_eq!((budget.reserved_calls, budget.reserved_units), (0, 0));
    let usage = usage_report(state);
    assert_eq!(usage.len(), usize::from(receipted > 0));
    if let Some(record) = usage.first() {
        assert_eq!(
            (record.calls, record.units),
            (receipted, 3 * u128::from(receipted))
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigkill_recovers_receipt_and_reconciles_unknown_effect_once() -> Result<()> {
    timeout(Duration::from_secs(90), crash_and_restart())
        .await
        .map_err(Error::protocol)?
}

async fn crash_and_restart() -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let mut upstream = upstream(url, &["charge"]);
    upstream.tools.get_mut("charge").unwrap().lease_ms = 180_000;
    let mut net = Net::start("crash", 1, 1, BTreeMap::from([("local".into(), upstream)])).await?;
    let agent = net.client(1, 0)?;
    let owner = net.client(0, 0)?;
    let mut charge = tool(
        "charge",
        "local",
        BTreeSet::from([net.peer(0)]),
        &net.peer(0),
    );
    charge.units = 3;
    owner.apply(Action::RegisterTool { tool: charge }).await?;
    let mut budget = grant("budget", &net.peer(1), "charge", 2);
    budget.max_units = 6;
    owner.apply(Action::Grant { grant: budget }).await?;
    for key in ["saved", "unknown"] {
        agent.apply(submit(key, "budget", "charge")).await?;
    }
    let [saved, unknown] = ["saved", "unknown"].map(|key| task_id(&net.peer(1), key));
    let [saved_id, unknown_id] = [&saved, &unknown].map(|id| format!("{}-1", id.0));

    // The upstream ledger survives the executor. Count every request, including
    // duplicate keys, so idempotency handling cannot hide a second dispatch.
    let ledger = Arc::new(Ledger {
        reply_to: saved_id.clone(),
        ..Ledger::default()
    });
    let router = Router::new()
        .route("/mcp", post(charge_account))
        .with_state(ledger.clone());
    let external = tokio::spawn(async move { axum::serve(listener, router).await });

    // Expire the child's identity view while both requests are outstanding.
    // This prevents publication after the first response without test hooks.
    let mut node = net.stop(0).await?;
    node.identity_lease_ms = 10_000;
    let path = net.directory.path().join("executor.json");
    config::atomic_json(&path, &node)?;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["serve", "--config"])
        .arg(path)
        .kill_on_drop(true)
        .spawn()?;
    snapshot(&owner).await?;
    let execute = |task: &TaskId| agent.call("task_execute", json!({"task": task}));
    let (saved_result, unknown_result, killed) =
        tokio::join!(execute(&saved), execute(&unknown), async {
            while ledger.effects.lock().unwrap().len() < 2 {
                ledger.started.notified().await;
            }
            loop {
                match owner.rpc("ping", json!({})).await {
                    Ok(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                    Err(error) if error.to_string().contains("503") => break,
                    Err(error) => return Err(error),
                }
            }
            ledger.release.notify_one();
            let outbox = node
                .data_dir
                .join("executions")
                .join(format!("{saved_id}.json"));
            while config::read_json::<Value>(&outbox)?["receipt"].is_null() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            child.kill().await?;
            Ok::<_, Error>(())
        });
    killed?;
    assert!(saved_result.is_err() && unknown_result.is_err());
    node.identity_lease_ms = config::default_identity_lease_ms();
    net.resume(0, node).await?;
    let restarted = snapshot(&owner).await?.domain.agentic;
    accounting(&restarted, 0);
    for id in [&saved, &unknown] {
        assert!(matches!(
            restarted.tasks[id].state,
            TaskState::Running { .. }
        ));
    }

    let receipt_for = |id: &str| {
        ledger
            .effects
            .lock()
            .unwrap()
            .iter()
            .find(|(key, _)| key == id)
            .unwrap()
            .1
            .clone()
    };
    let recovered = execute(&saved).await?;
    assert_eq!(recovered["operation_id"], saved_id);
    assert_eq!(
        recovered["task"]["state"]["receipt"],
        json!(receipt_for(&saved_id))
    );
    let interrupted = execute(&unknown).await?;
    assert_eq!(interrupted["operation_id"], unknown_id);
    assert!(interrupted["saved_receipt"].is_null());
    assert_eq!(interrupted["task"]["state"]["state"], "uncertain");
    accounting(&snapshot(&owner).await?.domain.agentic, 1);

    // A new attempt must reserve fresh budget. Only the owner can reconcile
    // with the result looked up in the upstream's independent ledger.
    assert!(
        owner
            .apply(Action::Resolve {
                task: unknown.clone(),
                outcome: Resolution::Retry,
            })
            .await
            .is_err()
    );
    let record = Action::Resolve {
        task: unknown.clone(),
        outcome: Resolution::Record {
            receipt: receipt_for(&unknown_id),
        },
    };
    assert!(agent.apply(record.clone()).await.is_err());
    owner.apply(record.clone()).await?;
    assert!(owner.apply(record).await.is_err());
    for id in [&saved, &unknown] {
        let repeated = execute(id).await?;
        assert_eq!(repeated["task"]["attempt"], 1);
        assert_eq!(repeated["task"]["state"]["state"], "succeeded");
    }
    accounting(&snapshot(&owner).await?.domain.agentic, 2);
    assert_eq!(ledger.effects.lock().unwrap().len(), 2);
    external.abort();
    net.close().await
}
