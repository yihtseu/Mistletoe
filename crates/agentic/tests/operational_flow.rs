//! From one pinned endpoint to a paid result, using three real MCP voters.
mod support;
use agentic::{
    Error, Result, config,
    settlement::{Book, SettlementConfig, completion_permit},
};
use axum::{Json, Router, routing::post};
use journal::journal::now_ms;
use protocol::agentic::{Action, task_id};
use serde_json::{Value, json};
use state::credits::Action as Credit;
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use support::{Net, grant, submit, tool, upstream};

async fn cli(root: &Path, args: &[&str]) -> Result<Value> {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .current_dir(root)
        .args(args)
        .kill_on_drop(true)
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).map_err(Error::protocol)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_dispatch_and_restarted_settlement_charge_one_delivery() -> Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(req): Json<Value>| {
            seen.fetch_add(1, Ordering::SeqCst);
            async move {
                Json(protocol::mcp_success(
                    req["id"].clone(),
                    json!({"content":[{"type":"text","text":"computed"}]}),
                ))
            }
        }),
    );
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", socket.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(socket, router).await });
    let net = Net::start(
        "automatic",
        3,
        2,
        [("local".into(), upstream(url, &["echo"]))].into(),
    )
    .await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(3, 0)?;
    let payee = net.peer(1);
    owner
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [payee.clone()].into(), &net.peer(0)),
        })
        .await?;
    owner
        .apply(Action::Grant {
            grant: grant("grant", &net.peer(3), "echo", 1),
        })
        .await?;
    let root = net.directory.path();
    let journal = root.join("book");
    let open = || Book::open(&journal, net.manifest.clone(), &net.keys[0]);
    let id = task_id(&net.peer(3), "delivery");
    let mut book = open()?;
    book.submit(
        &net.keys[0],
        Credit::Initialize {
            balances: [(net.peer(0), 100)].into(),
        },
    )?;
    let permit = completion_permit(
        &net.manifest,
        id.0.clone(),
        payee.clone(),
        net.peer(4),
        7,
        now_ms()? + 180_000,
    )?;
    let session = permit.id(&book.state().core.identity, &net.peer(0))?;
    book.submit(&net.keys[0], Credit::Reserve { permit })?;
    drop(book);
    config::atomic_json(
        &root.join("meter.json"),
        &SettlementConfig {
            bridge: net.client(4, 0)?.config,
            journal: journal.clone(),
            sessions: vec![session],
            poll_ms: 1000,
        },
    )?;
    config::atomic_json(&root.join("bridge.json"), &agent.config)?;
    agent.apply(submit("delivery", "grant", "echo")).await?;
    let dispatch = cli(
        root,
        &["dispatch", "--config", "bridge.json", "--task", &id.0],
    )
    .await?;
    assert_eq!(dispatch["executor"], payee);
    assert_eq!(dispatch["result"]["task"]["state"]["state"], "succeeded");
    let report = cli(root, &["contributions", "--config", "bridge.json"]).await?;
    assert_eq!(report["report"]["executors"][&payee]["succeeded"], 1);
    for expected in [1, 0] {
        let result = cli(root, &["settle", "--config", "meter.json", "--once"]).await?;
        assert_eq!(result["updated"], expected);
    }
    let book = open()?;
    assert_eq!(book.state().domain.balance(&payee), 7);
    assert_eq!(book.state().domain.balance(&net.peer(0)), 93);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(book);
    net.close().await?;
    external.abort();
    Ok(())
}
