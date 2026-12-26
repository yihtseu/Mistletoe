//! Exercise the real CLI, including its serialized action and receipt formats.
mod support;

use agentic::{Error, Result, config, partitions::Partitions};
use axum::{Json, Router, routing::post};
use protocol::agentic::{Action, task_id};
use serde_json::{Value, json};
use std::path::Path;
use support::{Net, grant, submit, tool, upstream};

async fn call(dir: &Path, arguments: &[&str]) -> Result<Value> {
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .current_dir(dir)
        .args(arguments)
        .kill_on_drop(true)
        .output()
        .await?;
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).map_err(Error::protocol)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn command_line_routes_the_entire_budget_lifecycle() -> Result<()> {
    let router = Router::new().route(
        "/mcp",
        post(|Json(req): Json<Value>| async move {
            Json(protocol::mcp_success(
                req["id"].clone(),
                json!({"content":[{"type":"text","text":"done"}]}),
            ))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(listener, router).await });
    let net = Net::start(
        "routing-cli",
        1,
        1,
        [("local".into(), upstream(url, &["echo"]))].into(),
    )
    .await?;
    let admin = net.client(0, 0)?;
    admin
        .apply(Action::RegisterTool {
            tool: tool("echo", "local", [net.peer(0)].into(), &net.peer(0)),
        })
        .await?;
    let root = net.directory.path();
    config::atomic_json(&root.join("owners.json"), &[admin.config])?;
    config::atomic_json(&root.join("agents.json"), &[net.client(1, 0)?.config])?;
    let route = call(
        root,
        &["partition-id", "--config", "owners.json", "--name", "test"],
    )
    .await?;
    let id = route["capability"].as_str().ok_or(Error::Denied)?;
    config::atomic_json(
        &root.join("grant.json"),
        &Action::Grant {
            grant: grant(id, &net.peer(1), "echo", 2),
        },
    )?;
    let grant = call(
        root,
        &[
            "partition-apply",
            "--config",
            "owners.json",
            "--action",
            "grant.json",
        ],
    )
    .await?;
    assert_eq!(grant["committed"], true);
    config::atomic_json(
        &root.join("jobs.json"),
        &[submit("a", id, "echo"), submit("b", id, "echo")],
    )?;
    let results = call(
        root,
        &[
            "partition-batch",
            "--config",
            "agents.json",
            "--actions",
            "jobs.json",
        ],
    )
    .await?;
    for (index, key) in ["a", "b"].into_iter().enumerate() {
        assert_eq!(results[index]["task"], json!(task_id(&net.peer(1), key)));
        assert_eq!(results[index]["status"], "committed");
    }
    config::atomic_json(&root.join("query.json"), &json!({}))?;
    let view = call(
        root,
        &[
            "partition-call",
            "--config",
            "agents.json",
            "--capability",
            id,
            "--tool",
            "agent_state",
            "--arguments",
            "query.json",
        ],
    )
    .await?;
    let state: state::State<agentic::Domains> =
        serde_json::from_value(view["snapshot"]["state"].clone()).map_err(Error::protocol)?;
    assert_eq!(state.domain.agentic.tasks.len(), 2);
    assert_eq!(
        state
            .domain
            .agentic
            .capabilities
            .values()
            .next()
            .ok_or(Error::Denied)?
            .reserved_calls,
        2
    );
    let groups = Partitions::new(vec![net.client(1, 0)?.config])?;
    let other = groups.capability("unrelated")?;
    let arguments = json!({"task":results[0]["task"]});
    for tool in ["agent_execute", "agent_dispatch"] {
        assert!(matches!(
            groups.call(&other, tool, arguments.clone()).await,
            Err(Error::Denied)
        ));
    }
    assert!(
        groups
            .call(&other, "agent_apply", json!(submit("a", id, "echo")))
            .await
            .is_err()
    );
    config::atomic_json(&root.join("execute.json"), &arguments)?;
    let executed = call(
        root,
        &[
            "partition-call",
            "--config",
            "agents.json",
            "--capability",
            id,
            "--tool",
            "agent_dispatch",
            "--arguments",
            "execute.json",
        ],
    )
    .await?;
    assert_eq!(executed["executor"], net.peer(0));
    assert_eq!(executed["result"]["task"]["state"]["state"], "succeeded");
    external.abort();
    net.close().await
}
