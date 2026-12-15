use agentic::{
    Domains, Error, Result, SERVICE,
    bridge::{Bridge, ClaimAuthorshipInput},
    config::{self, BridgeConfig, Manifest, NodeConfig, Upstream},
    server::Runtime,
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use federation::{GenesisBuilder, Identity, Namespace, RecordBuilder};
use protocol::{TrustAction, agentic::*};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{io::AsyncWriteExt, sync::oneshot, task::JoinHandle};

const MEMBER_QUOTA: usize = 3;

struct Host {
    config: NodeConfig,
    runtime: Arc<Runtime>,
    stop: oneshot::Sender<()>,
    http: JoinHandle<std::io::Result<()>>,
}
impl Host {
    async fn start(config: NodeConfig) -> Result<Self> {
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let runtime = Runtime::start(config.clone()).await?;
        let router = runtime.router();
        let (stop, stopped) = oneshot::channel();
        let http = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
        });
        Ok(Self {
            config,
            runtime,
            stop,
            http,
        })
    }
    async fn close(self) -> Result<NodeConfig> {
        let _ = self.stop.send(());
        self.http.await.map_err(Error::protocol)??;
        let drained = self.runtime.drain().await;
        let joined = self.runtime.join().await;
        drained?;
        joined?;
        Ok(self.config)
    }
}
fn append(
    manifest: &mut Manifest,
    owner: &Identity,
    member: Option<&Identity>,
    action: TrustAction,
) -> Result<()> {
    let mut trust = identity::trust::TrustState::new_with_namespace(
        &manifest.genesis,
        &manifest.genesis_pin,
        manifest.genesis.namespace.clone(),
    )?;
    for record in &manifest.records {
        trust.apply(record)?;
    }
    let mut draft = RecordBuilder::new(&trust, action);
    draft.sign(owner)?;
    if let Some(key) = member {
        draft.sign(key)?;
    }
    manifest.records.push(draft.finish()?);
    Ok(())
}
fn bridge(manifest: &Manifest, key_file: &Path, host: &Host, peer: &Identity) -> Result<Bridge> {
    Bridge::new(BridgeConfig {
        manifest: manifest.clone(),
        key_file: key_file.into(),
        endpoint: format!("http://{}/mcp", host.config.listen),
        node_peer: peer.peer_id().to_string(),
    })
}
async fn snapshot(client: &Bridge) -> Result<state::State<Domains>> {
    let mut last_error = String::new();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match client.snapshot().await {
                Ok((response, _)) => return response.state.ok_or(Error::Denied),
                Err(error) => last_error = error.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .map_err(|error| {
        Error::protocol(format!(
            "snapshot {}: {error}: {last_error}",
            client.config.node_peer
        ))
    })?
}
async fn settled(client: &Bridge, id: &TaskId) -> Result<TaskState> {
    let mut last_state = None;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let state = snapshot(client).await?;
            last_state = state
                .domain
                .agentic
                .tasks
                .get(id)
                .map(|task| task.state.clone());
            if let Some(task) = state.domain.agentic.tasks.get(id)
                && matches!(
                    task.state,
                    TaskState::Succeeded { .. } | TaskState::Uncertain { .. }
                )
            {
                return Ok::<_, Error>(task.state.clone());
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .map_err(|error| Error::protocol(format!("task {}: {error}: {last_state:?}", id.0)))?
}
async fn upstream(
    State(calls): State<Arc<AtomicUsize>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> axum::response::Response {
    if headers
        .get("Authorization")
        .and_then(|raw| raw.to_str().ok())
        != Some("Bearer integration-token")
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if headers
        .get("Idempotency-Key")
        .and_then(|value| value.to_str().ok())
        != request["id"].as_str()
        || request["id"] != request["params"]["_meta"]["operation_id"]
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    calls.fetch_add(1, Ordering::SeqCst);
    if request["params"]["arguments"]["interrupt"] == true {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({}))).into_response();
    }
    if request["params"]["arguments"]["delay"] == true {
        tokio::time::sleep(Duration::from_secs(32)).await;
    }
    let result = protocol::mcp_success(
        request["id"].clone(),
        json!({"content":[{"type":"text","text":"executed"}],"structuredContent":request["params"]}),
    );
    (
        [("content-type", "text/event-stream")],
        format!("event: message\ndata: {result}\n"),
    )
        .into_response()
}

#[tokio::test]
async fn three_voters_local_agent_and_external_mcp_preserve_authorization_and_recovery()
-> Result<()> {
    let directory = tempfile::tempdir()?;
    let keys = [
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    ];
    let agent = Identity::generate();
    let key_paths = (0..3)
        .map(|i| directory.path().join(format!("node-{i}.key")))
        .collect::<Vec<_>>();
    for (key, path) in keys.iter().zip(&key_paths) {
        key.save_new(path)?;
    }
    let agent_path = directory.path().join("agent.key");
    agent.save_new(&agent_path)?;
    let ports = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0"))
        .collect::<std::io::Result<Vec<_>>>()?;
    let voters = ports
        .iter()
        .zip(&keys)
        .map(|(socket, key)| {
            Ok(format!(
                "/ip4/127.0.0.1/tcp/{}/p2p/{}",
                socket.local_addr()?.port(),
                key.peer_id()
            ))
        })
        .collect::<std::io::Result<Vec<_>>>()?;
    drop(ports);
    let (genesis, genesis_pin) = GenesisBuilder::new(Namespace::new("agents", 1)?, 1)
        .founder(keys[0].peer_id(), "operators", keys[0].public_key())
        .build()?;
    let mut manifest = Manifest {
        genesis,
        genesis_pin,
        audience: keys[0].peer_id().to_string(),
        group: "operators".into(),
        voters,
        records: Vec::new(),
    };
    append(
        &mut manifest,
        &keys[0],
        None,
        TrustAction::RegisterService {
            service: SERVICE.into(),
            audience: keys[0].peer_id().to_string(),
            club: "operators".into(),
        },
    )?;
    for (i, key) in keys.iter().chain(std::iter::once(&agent)).enumerate() {
        if i != 0 {
            append(
                &mut manifest,
                &keys[0],
                Some(key),
                TrustAction::ConfirmMember {
                    member: key.peer_id().to_string(),
                    club: "operators".into(),
                    device: Some(key.peer_id().to_string()),
                    evidence: "manual".into(),
                    verifier: None,
                },
            )?;
        }
        append(
            &mut manifest,
            &keys[0],
            None,
            TrustAction::GrantPermission {
                id: format!("access-{i}"),
                member: key.peer_id().to_string(),
                service: SERVICE.into(),
                permission: if i == 0 { "admin" } else { "write" }.into(),
            },
        )?;
    }
    let upstream_socket = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/mcp", upstream_socket.local_addr()?);
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream_router = Router::new()
        .route("/mcp", post(upstream))
        .with_state(calls.clone());
    let (upstream_stop, upstream_stopped) = oneshot::channel();
    let external = tokio::spawn(async move {
        axum::serve(upstream_socket, upstream_router)
            .with_graceful_shutdown(async {
                let _ = upstream_stopped.await;
            })
            .await
    });
    let mut hosts = Vec::new();
    let bearer_path = directory.path().join("upstream.token");
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&bearer_path)?
            .write_all(b"integration-token")?;
    }
    for (index, key_file) in key_paths.iter().enumerate() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
        let listen = socket.local_addr()?;
        drop(socket);
        let p2p_listen = vec![
            manifest.voters[index]
                .split("/p2p/")
                .next()
                .ok_or(Error::Denied)?
                .into(),
        ];
        hosts.push(
            Host::start(NodeConfig {
                manifest: manifest.clone(),
                key_file: key_file.clone(),
                data_dir: directory.path().join(format!("data-{index}")),
                listen,
                p2p_listen,
                p2p: Default::default(),
                upstreams: if index == 0 {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(
                        "echo-service".into(),
                        Upstream {
                            url: url.clone(),
                            tools: BTreeMap::from([(
                                "echo".into(),
                                config::ToolExecution {
                                    timeout_ms: 45_000,
                                    lease_ms: 600_000,
                                },
                            )]),
                            bearer_file: Some(bearer_path.clone()),
                        },
                    )])
                },
                identity_lease_ms: config::default_identity_lease_ms(),
                replay_member_capacity: config::default_replay_member_capacity(),
            })
            .await?,
        );
    }
    hosts[0]
        .runtime
        .federation
        .cluster()
        .ok_or(Error::Denied)?
        .initialize()
        .await?;
    let owner = bridge(&manifest, &key_paths[0], &hosts[0], &keys[0])?;
    let agent_client = bridge(&manifest, &agent_path, &hosts[1], &keys[1])?;
    let missing = bridge(&manifest, &agent_path, &hosts[0], &keys[0])?;
    let excluded = bridge(&manifest, &agent_path, &hosts[2], &keys[2])?;
    snapshot(&owner).await?;
    snapshot(&agent_client).await?;
    assert_eq!(
        agent_client
            .rpc(
                "initialize",
                protocol::mcp_initialize_params(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
            )
            .await?["protocolVersion"],
        json!(protocol::MCP_PROTOCOL_VERSION)
    );
    let tool = ToolId("echo".into());
    owner
        .apply(Action::RegisterTool {
            tool: Tool {
                id: tool.clone(),
                service: "echo-service".into(),
                name: "echo".into(),
                description: "Scoped echo".into(),
                input_schema: json!({"type":"object"}),
                executors: keys[..2].iter().map(|k| k.peer_id().to_string()).collect(),
                allowed_owners: BTreeSet::from([keys[0].peer_id().to_string()]),
                units: 1,
                requires_approval: true,
                enabled: true,
            },
        })
        .await?;
    let capability = CapabilityId("agent-budget".into());
    let grant = Grant {
        id: capability.clone(),
        agent: agent.peer_id().to_string(),
        tools: BTreeSet::from([tool.clone()]),
        fixed_arguments: BTreeMap::from([("scope".into(), json!("owned"))]),
        max_calls: 4,
        max_units: 4,
        ttl_ms: 240_000,
    };
    assert!(
        agent_client
            .apply(Action::Grant {
                grant: grant.clone()
            })
            .await
            .is_err()
    );
    owner.apply(Action::Grant { grant }).await?;
    let submit = |key: &str, interrupt| Action::Submit {
        key: key.into(),
        capability: capability.clone(),
        tool: tool.clone(),
        arguments_json: json!({"scope":"owned","value":1.5,"interrupt":interrupt}).to_string(),
        ttl_ms: 100_000,
    };
    agent_client.apply(submit("first", false)).await?;
    let first = task_id(&agent.peer_id().to_string(), "first");
    assert!(
        agent_client
            .apply(Action::Approve {
                task: first.clone()
            })
            .await
            .is_err()
    );
    owner
        .apply(Action::Approve {
            task: first.clone(),
        })
        .await?;
    assert!(
        missing
            .call("task_execute", json!({"task":first}))
            .await
            .unwrap_err()
            .to_string()
            .contains("no configured upstream")
    );
    assert!(
        excluded
            .call("task_execute", json!({"task":first}))
            .await
            .unwrap_err()
            .to_string()
            .contains("not a permitted executor")
    );
    assert!(matches!(
        snapshot(&owner).await?.domain.agentic.tasks[&first].state,
        TaskState::Queued
    ));
    let executor = bridge(&manifest, &key_paths[1], &hosts[1], &keys[1])?;
    executor
        .apply(Action::Claim {
            task: first.clone(),
            lease_ms: 1_000,
        })
        .await?;
    let claimed = hosts.remove(1);
    let restart_claimed = claimed.close().await?;
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    hosts.insert(1, Host::start(restart_claimed).await?);
    let owner_at_executor = bridge(&manifest, &key_paths[0], &hosts[1], &keys[1])?;
    let (outcome, result) = tokio::try_join!(
        owner_at_executor.call("task_execute", json!({"task":first})),
        settled(&agent_client, &first)
    )?;
    let TaskState::Succeeded { receipt } = result else {
        return Err(Error::Denied);
    };
    let output = serde_json::from_str::<Value>(&receipt.output_json).map_err(Error::protocol)?;
    let params = &output["structuredContent"];
    assert_eq!(
        params["arguments"],
        json!({"scope":"owned","value":1.5,"interrupt":false})
    );
    assert_eq!(outcome["operation_id"], format!("{}-2", first.0));
    assert_eq!(
        params["_meta"],
        json!({
            "operation_id": outcome["operation_id"], "attempt": 2, "task_id": first,
            "actor": agent.peer_id().to_string(), "owner": keys[0].peer_id().to_string(),
            "caller": keys[0].peer_id().to_string()
        })
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    agent_client.apply(submit("uncertain", true)).await?;
    let uncertain = task_id(&agent.peer_id().to_string(), "uncertain");
    owner
        .apply(Action::Approve {
            task: uncertain.clone(),
        })
        .await?;
    let (_, result) = tokio::try_join!(
        agent_client.call("task_execute", json!({"task":uncertain})),
        settled(&agent_client, &uncertain)
    )?;
    assert!(matches!(result, TaskState::Uncertain { .. }));
    let second = hosts.remove(1);
    let restart = second.close().await?;
    let restarted = Host::start(restart).await?;
    hosts.insert(1, restarted);
    snapshot(&agent_client).await?;
    let reconciled = agent_client
        .call("task_execute", json!({"task":uncertain}))
        .await?;
    assert_eq!(reconciled["operation_id"], format!("{}-1", uncertain.0));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    owner
        .apply(Action::Resolve {
            task: uncertain.clone(),
            outcome: Resolution::Cancel,
        })
        .await?;
    let mut save_action = submit("saved", false);
    if let Action::Submit { arguments_json, .. } = &mut save_action {
        *arguments_json = json!({"scope":"owned","value":1.5,"delay":true}).to_string();
    }
    missing.apply(save_action).await?;
    let saved_task = task_id(&agent.peer_id().to_string(), "saved");
    owner
        .apply(Action::Approve {
            task: saved_task.clone(),
        })
        .await?;
    let before_saved = hosts.remove(1);
    let mut saved_config = before_saved.close().await?;
    saved_config.identity_lease_ms = 20_000;
    hosts.insert(1, Host::start(saved_config).await?);
    snapshot(&owner).await?;
    assert!(
        agent_client
            .call("task_execute", json!({"task":saved_task}))
            .await
            .is_err()
    );
    let saved_host = hosts.remove(1);
    let mut recovered_config = saved_host.close().await?;
    recovered_config.identity_lease_ms = config::default_identity_lease_ms();
    hosts.insert(1, Host::start(recovered_config).await?);
    let running = snapshot(&owner).await?;
    assert!(matches!(
        running.domain.agentic.tasks[&saved_task].state,
        TaskState::Running { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    executor
        .apply(Action::Uncertain {
            task: saved_task.clone(),
            attempt: running.domain.agentic.tasks[&saved_task].attempt,
            reason: "receipt publication interrupted".into(),
        })
        .await?;
    let recovered = agent_client
        .call("task_execute", json!({"task":saved_task}))
        .await?;
    let saved_receipt: Receipt =
        serde_json::from_value(recovered["saved_receipt"].clone()).map_err(Error::protocol)?;
    owner
        .apply(Action::Resolve {
            task: saved_task.clone(),
            outcome: Resolution::Record {
                receipt: saved_receipt,
            },
        })
        .await?;
    assert!(matches!(
        snapshot(&owner).await?.domain.agentic.tasks[&saved_task].state,
        TaskState::Succeeded { .. }
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let mut short = submit("short", false);
    if let Action::Submit { ttl_ms, .. } = &mut short {
        *ttl_ms = 20_000;
    }
    missing.apply(short).await?;
    let short_id = task_id(&agent.peer_id().to_string(), "short");
    owner
        .apply(Action::Approve {
            task: short_id.clone(),
        })
        .await?;
    let error = match agent_client
        .call("task_execute", json!({"task":short_id}))
        .await
    {
        Ok(_) => return Err(Error::Denied),
        Err(error) => error,
    };
    assert!(error.to_string().contains("cannot cover"));
    assert!(matches!(
        snapshot(&owner).await?.domain.agentic.tasks[&short_id].state,
        TaskState::Queued
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    owner.apply(Action::Cancel { task: short_id }).await?;
    owner
        .apply(Action::Revoke {
            capability: capability.clone(),
        })
        .await?;
    assert!(agent_client.apply(submit("revoked", false)).await.is_err());
    let persisted = snapshot(&owner).await?;
    assert!(matches!(
        persisted.domain.agentic.tasks[&uncertain].state,
        TaskState::Cancelled
    ));
    assert_eq!(
        persisted.domain.agentic.capabilities[&capability].used_calls,
        3
    );
    // Run the shipped stdio signing bridge as a separate process.
    let bridge_path = directory.path().join("bridge.json");
    config::atomic_json(&bridge_path, &owner.config)?;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .arg("bridge")
        .arg("--config")
        .arg(&bridge_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let init_id = json!(uuid::Uuid::new_v4().to_string());
    let list_id = json!(uuid::Uuid::new_v4().to_string());
    let call_id = json!(uuid::Uuid::new_v4().to_string());
    let mut input = child.stdin.take().ok_or(Error::Denied)?;
    let session = format!(
        "{}\n{}\n{}\n{}\n",
        protocol::mcp_request(
            init_id.clone(),
            "initialize",
            protocol::mcp_initialize_params(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
        ),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        protocol::mcp_request(list_id.clone(), "tools/list", json!({})),
        protocol::mcp_request(
            call_id.clone(),
            "tools/call",
            json!({"name":"agent_state","arguments":{}}),
        ),
    );
    input.write_all(session.as_bytes()).await?;
    drop(input);
    let output = child.wait_with_output().await?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let replies: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(Error::protocol))
        .collect::<Result<_>>()?;
    let init_reply = replies
        .iter()
        .find(|reply| reply["id"] == init_id)
        .ok_or(Error::NotFound)?;
    assert_eq!(
        init_reply["result"]["protocolVersion"],
        json!(protocol::MCP_PROTOCOL_VERSION)
    );
    let list_reply = replies
        .iter()
        .find(|reply| reply["id"] == list_id)
        .ok_or(Error::NotFound)?;
    let tool_names: Vec<&str> = list_reply["result"]["tools"]
        .as_array()
        .ok_or(Error::Denied)?
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    let registration = list_reply["result"]["tools"]
        .as_array()
        .and_then(|tools| {
            tools
                .iter()
                .find(|tool| tool["name"] == "research_register_artifact")
        })
        .ok_or(Error::NotFound)?;
    let schema = &registration["inputSchema"];
    assert_eq!(
        schema["oneOf"],
        json!([{"required":["nonce_file"]}, {"required":["author_commitment"]}])
    );
    assert!(tool_names.contains(&"research_claim_authorship"));
    assert!(tool_names.contains(&"research_export_receipt_bundle"));
    let call_reply = replies
        .iter()
        .find(|reply| reply["id"] == call_id)
        .ok_or(Error::NotFound)?;
    assert!(call_reply["result"]["structuredContent"]["snapshot"]["state"].is_object());
    let outsider = Identity::generate();
    let ping = protocol::mcp_request(json!(uuid::Uuid::new_v4().to_string()), "ping", json!({}));
    let now = journal::journal::now_ms()?;
    let signed = identity::mcp_envelope::sign_with_namespace(
        protocol::McpClaims {
            signer: outsider.peer_id().to_string(),
            public_key: multibase::Base::Base64Pad.encode(outsider.public_key().to_bytes()),
            aud: protocol::McpAudience {
                gateway: keys[0].peer_id().to_string(),
                peer: keys[0].peer_id().to_string(),
                service: SERVICE.into(),
                tool: "ping".into(),
            },
            iat_ms: now,
            exp_ms: now + agentic::REQUEST_TTL_MS,
            nonce: uuid::Uuid::new_v4().to_string(),
            digest: identity::mcp_envelope::request_digest(
                &mcp::request_commitment(&ping).map_err(Error::protocol)?,
            )
            .map_err(Error::protocol)?,
        },
        &outsider,
        &manifest.genesis.namespace,
    )
    .map_err(Error::protocol)?;
    let header = identity::mcp_envelope::encode_header(&signed).map_err(Error::protocol)?;
    for _ in 0..2 {
        let denied = reqwest::Client::new()
            .post(&owner.config.endpoint)
            .header(protocol::MCP_ENVELOPE_HEADER, &header)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", protocol::MCP_PROTOCOL_VERSION)
            .header("Mcp-Method", "ping")
            .json(&ping)
            .send()
            .await
            .map_err(Error::protocol)?;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    }
    owner.rpc("ping", json!({})).await?;
    let trust = manifest.trust()?;
    let mut draft = RecordBuilder::new(
        &trust,
        TrustAction::GrantPermission {
            id: "agent-read".into(),
            member: agent.peer_id().to_string(),
            service: SERVICE.into(),
            permission: "read".into(),
        },
    );
    draft.sign(&keys[0])?;
    let record = draft.finish()?;
    owner
        .call(
            "identity_append",
            serde_json::to_value(&record).map_err(Error::protocol)?,
        )
        .await?;
    let host_admin = bridge(&manifest, &key_paths[2], &hosts[2], &keys[2])?;
    assert!(
        host_admin
            .call(
                "identity_sync",
                json!({"peer":keys[2].peer_id().to_string()})
            )
            .await
            .is_err()
    );
    host_admin
        .call(
            "identity_sync",
            json!({"peer":keys[0].peer_id().to_string()}),
        )
        .await?;
    let last = hosts.pop().ok_or(Error::Denied)?;
    let mut fresh_config = last.close().await?;
    fresh_config.identity_lease_ms = 10_000;
    fresh_config.replay_member_capacity = MEMBER_QUOTA;
    hosts.push(Host::start(fresh_config).await?);
    for _ in 0..MEMBER_QUOTA {
        excluded.rpc("ping", json!({})).await?;
    }
    let quota_error = match excluded.rpc("ping", json!({})).await {
        Ok(_) => return Err(Error::Denied),
        Err(error) => error,
    };
    assert!(quota_error.to_string().contains("429"));
    let isolated_owner = bridge(&manifest, &key_paths[0], &hosts[2], &keys[2])?;
    isolated_owner.rpc("ping", json!({})).await?;
    tokio::time::sleep(Duration::from_millis(10_100)).await;
    assert!(host_admin.rpc("ping", json!({})).await.is_err());
    let status = host_admin.call("identity_status", json!({})).await?;
    assert_eq!(
        status["checkpoint"]["sequence"].as_u64(),
        Some(manifest.records.len() as u64 + 1)
    );
    host_admin
        .call("identity_confirm", status["checkpoint"].clone())
        .await?;
    host_admin.rpc("ping", json!({})).await?;
    // Research artifacts register through the same locally signed apply flow.
    let bundle = directory.path().join("bundle");
    std::fs::create_dir_all(bundle.join("proof"))?;
    for (name, content) in [
        ("proof/lemma_1.txt", &b"statement"[..]),
        ("proof/lemma_2.txt", &b"proof"[..]),
    ] {
        use std::{io::Write as _, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(bundle.join(name))?
            .write_all(content)?;
    }
    let content_digest = agentic::artifact::bundle_digest(&bundle)?;
    let nonce_file = directory.path().join("artifact-lemma.nonce");
    let nonce = agentic::artifact::create_nonce(&nonce_file)?;
    let author_commitment = protocol::research::attribution::commitment(
        &agent.peer_id().to_string(),
        &nonce,
        "artifact-lemma",
        &content_digest,
    );
    let research = protocol::research::ResearchArtifact {
        artifact_id: protocol::research::ArtifactId("artifact-lemma".into()),
        content_digest,
        kind: protocol::research::ArtifactKind::ProofModule,
        dependencies: Vec::new(),
        author_commitment,
    };
    let registration = tokio::process::Command::new(env!("CARGO_BIN_EXE_mistletoe"))
        .args(["artifact", "--config"])
        .arg(&bridge_path)
        .arg("--bundle")
        .arg(&bundle)
        .args([
            "--id",
            "artifact-lemma",
            "--kind",
            "proof_module",
            "--author-commitment",
        ])
        .arg(&research.author_commitment)
        .output()
        .await?;
    assert!(
        registration.status.success(),
        "{}",
        String::from_utf8_lossy(&registration.stderr)
    );
    let registered = snapshot(&owner).await?;
    let record = registered
        .domain
        .research
        .artifacts
        .get(&protocol::research::ArtifactId("artifact-lemma".into()))
        .ok_or(Error::Denied)?;
    assert_eq!(record.artifact, research);
    assert_eq!(record.consensus, state::research::Consensus::Unverified);
    assert!(
        owner
            .apply(agentic::domains::DomainsAction::Research(
                state::research::Action::Register {
                    artifact: research.clone(),
                },
            ))
            .await
            .is_err()
    );
    let claimant = bridge(&manifest, &agent_path, &hosts[0], &keys[0])?;
    claimant
        .claim_authorship(ClaimAuthorshipInput {
            artifact: research.artifact_id.0.clone(),
            nonce_file,
        })
        .await?;
    let claimed = snapshot(&owner).await?;
    let record = &claimed.domain.research.artifacts[&research.artifact_id];
    assert_eq!(record.registrant, keys[0].peer_id().to_string());
    assert_eq!(
        record.attribution.as_ref().ok_or(Error::Denied)?.author,
        agent.peer_id().to_string()
    );
    drop(owner);
    drop(agent_client);
    for host in hosts {
        host.close().await?;
    }
    let _ = upstream_stop.send(());
    external.await.map_err(Error::protocol)??;
    Ok(())
}
