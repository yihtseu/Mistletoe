mod support;
use agentic::{Error, Result};
use axum::{Json, Router, routing::post};
use protocol::agentic::*;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};
use support::*;

#[tokio::test]
async fn large_arguments_are_verified_before_claim_and_restored_on_retry() -> Result<()> {
    let (seen, mut calls) = tokio::sync::mpsc::unbounded_channel();
    let router = Router::new().route(
        "/mcp",
        post(move |Json(req): Json<Value>| {
            let seen = seen.clone();
            async move {
                seen.send(req["params"]["arguments"].clone()).unwrap();
                Json(protocol::mcp_success(
                    req["id"].clone(),
                    json!({"content":[]}),
                ))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", listener.local_addr()?);
    let external = tokio::spawn(async move { axum::serve(listener, router).await });
    let net = Net::start(
        "arguments",
        1,
        1,
        BTreeMap::from([("service".into(), upstream(url, &["process"]))]),
    )
    .await?;
    let owner = net.client(0, 0)?;
    let agent = net.client(1, 0)?;
    owner
        .apply(Action::RegisterTool {
            tool: tool(
                "process",
                "service",
                BTreeSet::from([net.peer(0)]),
                &net.peer(0),
            ),
        })
        .await?;
    let mut access = grant("grant", &net.peer(1), "process", 2);
    access
        .fixed_arguments
        .insert("scope".into(), json!("allowed"));
    owner.apply(Action::Grant { grant: access }).await?;
    let submit = |key: &str, args: Value| Action::Submit {
        key: key.into(),
        capability: CapabilityId("grant".into()),
        tool: ToolId("process".into()),
        arguments_json: args.to_string(),
        ttl_ms: 600_000,
    };
    let reserved = "$mistletoe.arguments.v1";
    assert!(
        agent
            .apply(submit(
                "bad",
                json!({"scope":"wrong","payload":"x".repeat(8192)})
            ))
            .await
            .is_err()
    );
    assert!(
        agent
            .apply(submit(
                "bad",
                json!({"scope":"allowed",(reserved):"0".repeat(64)})
            ))
            .await
            .is_err()
    );
    for size in [8192, MAX_JSON_BYTES * 2] {
        let key = format!("task-{size}");
        let id = task_id(&net.peer(1), &key);
        let args = json!({"scope":"allowed","payload":"x".repeat(size)});
        let action = submit(&key, args.clone());
        let raw = args.to_string();
        let digest = protocol::digest(raw.as_bytes());
        agent.apply(action.clone()).await?;
        let state = snapshot(&owner).await?.domain.agentic;
        let reference = &state.tasks[&id].arguments_json;
        assert!(reference.len() < 160);
        assert_eq!(
            serde_json::from_str::<Value>(reference).map_err(Error::protocol)?,
            json!({"scope":"allowed",(reserved):digest})
        );
        let store = net
            .host(0)?
            .config
            .data_dir
            .join("arguments")
            .join(protocol::digest(net.peer(1).as_bytes()));
        let path = store.join(format!("{digest}.evidence"));
        assert_eq!(fs::read_to_string(&path)?, raw);
        let upload = |payload: &str| json!({"task":id, "content":multibase::Base::Base64Pad.encode(payload)});
        assert!(
            owner
                .call("task_arguments_put", upload(&raw))
                .await
                .is_err()
        );
        assert!(
            agent
                .call(
                    "task_arguments_put",
                    upload(&raw.replace("allowed", "wrong"))
                )
                .await
                .is_err()
        );
        let execute = || agent.call("task_execute", json!({"task":id}));
        fs::write(&path, b"{}")?;
        assert!(execute().await.is_err());
        fs::remove_file(&path)?;
        assert!(execute().await.is_err());
        let state = snapshot(&owner).await?.domain.agentic;
        assert!(matches!(state.tasks[&id].state, TaskState::Queued));
        assert_eq!(state.tasks[&id].attempt, 0);
        assert!(calls.try_recv().is_err());
        agent.apply(action.clone()).await?;
        assert_eq!(execute().await?["task"]["state"]["state"], "succeeded");
        assert_eq!(calls.try_recv().unwrap(), args);
        fs::remove_file(&path)?;
        agent.apply(action).await?;
        assert_eq!(execute().await?["task"]["state"]["state"], "succeeded");
        assert!(calls.try_recv().is_err());
    }
    let state = snapshot(&owner).await?.domain.agentic;
    let budget = &state.capabilities[&CapabilityId("grant".into())];
    assert_eq!((budget.used_calls, budget.reserved_calls), (2, 0));
    external.abort();
    net.close().await
}
