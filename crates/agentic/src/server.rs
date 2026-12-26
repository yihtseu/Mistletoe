use crate::{
    Domains, Error, MAX_REQUEST_BYTES, Result, SERVICE,
    config::{self, NodeConfig},
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use federation::Federation;
use identity::{
    Identity, PeerId,
    mcp_envelope::{self as envelope, Expected, ReplayCache},
};
use protocol::agentic::TaskId;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    path::PathBuf,
    sync::{Arc, Weak},
};
use tokio::sync::{Mutex, Semaphore};

// Keep a global memory ceiling while the configured member quota spans devices.
const MAX_REPLAY_NONCES: usize = 4 * envelope::REPLAY_CAPACITY;
pub struct Runtime {
    pub config: NodeConfig,
    pub federation: Federation<Domains>,
    pub(crate) key: Identity,
    pub(crate) http: reqwest::Client,
    execution: Mutex<BTreeMap<TaskId, Weak<Mutex<()>>>>,
    pub(crate) commits: Mutex<()>,
    pub(crate) outbox: PathBuf,
    pub(crate) evidence: Arc<Mutex<crate::replication::Transfers>>,
    replay: ReplayCache,
    jobs: Mutex<tokio::task::JoinSet<Result<()>>>,
    pub(crate) permits: Arc<Semaphore>,
    workers: crate::directory::Directory,
    endpoints: crate::discovery::endpoints::Service,
    pub(crate) resources: crate::resources::Admission,
    pub(crate) report_slot: Arc<Semaphore>,
    _lock: fs::File,
}
impl Runtime {
    pub async fn start(config: NodeConfig) -> Result<Arc<Self>> {
        Box::pin(Self::start_with_endpoint(config, None)).await
    }

    pub async fn start_with_endpoint(
        config: NodeConfig,
        advertise_mcp: Option<String>,
    ) -> Result<Arc<Self>> {
        use std::os::unix::fs::OpenOptionsExt;
        config::private_dir(&config.data_dir)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(config.data_dir.join("supervisor.lock"))?;
        lock.try_lock().map_err(Error::protocol)?;
        let key = Identity::load(&config.key_file)?;
        let assembly = config.federation(key.clone())?;
        {
            let mut log = journal::trust::TrustLog::open_with_namespace(
                &assembly.storage.trust,
                &config.manifest.genesis,
                &config.manifest.genesis_pin,
                config.manifest.genesis.namespace.clone(),
            )?;
            log.ensure_prefix(&config.manifest.records)?;
        }
        let outbox = config.data_dir.join("executions");
        config::private_dir(&outbox)?;
        let mut federation = match &config.join_voter {
            Some(join) => Federation::start_joining(assembly, join.id, join.seeds.clone()).await?,
            None => Federation::start(assembly).await?,
        };
        if config.identity_quorum_renewal {
            federation.follow_identity_with_quorum().await?;
        } else {
            federation.follow_identity().await?;
        }
        let endpoints = crate::discovery::endpoints::Service::start(
            &federation,
            &key,
            config.listen,
            advertise_mcp,
        )?;
        Ok(Arc::new(Self {
            endpoints,
            config,
            federation,
            key,
            http: config::http_client()?,
            execution: Mutex::new(BTreeMap::new()),
            commits: Mutex::new(()),
            outbox,
            evidence: Default::default(),
            replay: ReplayCache::new(MAX_REPLAY_NONCES),
            jobs: Mutex::new(tokio::task::JoinSet::new()),
            permits: Arc::new(Semaphore::new(crate::resources::WORKERS)),
            workers: Default::default(),
            resources: Default::default(),
            report_slot: Arc::new(Semaphore::new(1)),
            _lock: lock,
        }))
    }
    // Only admitted jobs hold strong references. Prune completed tasks without
    // dropping the lock shared by a running job and its queued retries.
    pub(crate) async fn lock_execution(&self, id: &TaskId) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.execution.lock().await;
            locks.retain(|_, entry| entry.strong_count() > 0);
            locks.get(id).and_then(Weak::upgrade).unwrap_or_else(|| {
                let lock = Arc::new(Mutex::new(()));
                locks.insert(id.clone(), Arc::downgrade(&lock));
                lock
            })
        };
        lock.lock_owned().await
    }
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/mcp", post(handler))
            .with_state(self.clone())
    }
    pub async fn drain(&self) -> Result<()> {
        self.permits.close();
        self.endpoints.stop().await;
        let result = self.wait_executions().await;
        self.federation.shutdown().await;
        result
    }
    pub async fn wait_executions(&self) -> Result<()> {
        let mut failure = None;
        let mut jobs = self.jobs.lock().await;
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    failure = Some(error);
                }
                Err(error) => {
                    failure = Some(Error::protocol(error));
                }
            }
        }
        drop(jobs);
        failure.map_or(Ok(()), Err)
    }
    pub async fn join(self: Arc<Self>) -> Result<()> {
        // A connection task may signal graceful shutdown just before dropping
        // its last router clone. Bound the wait in case a caller kept a handle.
        use tokio::time::{Duration, Instant, sleep};
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut runtime = self;
        loop {
            match Arc::try_unwrap(runtime) {
                Ok(service) => return service.federation.join().await,
                Err(handle) if Instant::now() < deadline => {
                    runtime = handle;
                    sleep(Duration::from_millis(10)).await;
                }
                Err(_) => return Err(Error::protocol("node service still in use")),
            }
        }
    }
    fn authenticate(&self, headers: &HeaderMap, request: &Value, tool: &str) -> Result<PeerId> {
        let raw = headers
            .get(protocol::MCP_ENVELOPE_HEADER)
            .and_then(|s| s.to_str().ok())
            .ok_or(Error::Denied)?;
        let signed = envelope::decode_header(raw).map_err(Error::protocol)?;
        let commitment = mcp::request_commitment(request).map_err(Error::protocol)?;
        let own = self.key.peer_id().to_string();
        let member = if signed.claims.signer == own
            && matches!(
                tool,
                "identity_status" | "identity_confirm" | "identity_sync"
            ) {
            own.clone()
        } else {
            self.federation
                .trust_view()
                .state()?
                .member_for_device(&signed.claims.signer)
                .ok_or(Error::Denied)?
                .to_owned()
        };
        let now = journal::journal::now_ms()?;
        let replay = self
            .replay
            .for_member(&member, self.config.replay_member_capacity);
        let verified = envelope::verify_with_namespace(
            &signed,
            now,
            &Expected {
                gateway: &own,
                peer: &own,
                service: SERVICE,
                tool,
                allowed_drift_ms: 0,
                request: &commitment,
                replay_cache: &replay,
            },
            &self.config.manifest.genesis.namespace,
        )
        .map_err(|error| match error {
            envelope::Error::CacheFull => Error::Capacity,
            envelope::Error::CacheUnavailable => Error::AuthorityUnavailable,
            error => Error::protocol(error),
        })?;
        verified.claims().signer.parse().map_err(Error::protocol)
    }
    fn authorize(&self, actor: PeerId, permission: &str) -> Result<()> {
        let trust = self.federation.trust_view().state()?;
        let actor = actor.to_string();
        if [permission, "admin"].into_iter().any(|permission| {
            trust.permits(&actor, &self.config.manifest.audience, SERVICE, permission)
        }) {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    async fn call(self: &Arc<Self>, actor: PeerId, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "identity_status" if actor == self.key.peer_id() && arguments == json!({}) => {
                let history = self.federation.local_identity_history().await?;
                let trust = self.config.manifest.verify_history(&history)?;
                Ok(json!({"history":history,"checkpoint":trust.checkpoint()}))
            }
            "identity_confirm" if actor == self.key.peer_id() => {
                let checkpoint = serde_json::from_value(arguments).map_err(Error::protocol)?;
                self.federation.confirm_identity(&checkpoint).await?;
                Ok(json!({"confirmed":checkpoint}))
            }
            "identity_sync" => {
                // A host key can repair a stale identity view; business calls still require freshness.
                if actor != self.key.peer_id() {
                    self.authorize(actor, "admin")?;
                }
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    peer: String,
                }
                let Input { peer } = serde_json::from_value(arguments).map_err(Error::protocol)?;
                if peer == self.key.peer_id().to_string() {
                    return Err(Error::protocol(
                        "identity synchronization requires another voter",
                    ));
                }
                let peer = peer.parse().map_err(Error::protocol)?;
                if !self.federation.identity_sources().await.contains(&peer) {
                    return Err(Error::Denied);
                }
                self.federation.synchronize(peer).await?;
                Ok(json!({"synchronized":peer.to_string()}))
            }
            "identity_append" => {
                self.authorize(actor, "admin")?;
                self.federation
                    .append_identity(serde_json::from_value(arguments).map_err(Error::protocol)?)
                    .await?;
                Ok(json!({"appended":true}))
            }
            "evidence_get" | "evidence_check" | "evidence_put" => {
                self.authorize(actor, "admin")?;
                crate::replication::handle(self, actor, name, arguments).await
            }
            "identity_lookup" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                crate::membership::lookup(self, arguments)
            }
            "voter_endpoints" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                self.endpoints.answer(self, actor, arguments).await
            }
            "consensus_voters" if arguments == json!({}) => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let cluster = self.federation.cluster().ok_or(Error::Denied)?;
                let metrics = cluster.raft.metrics();
                let view = metrics.borrow();
                let membership = view.membership_config.membership();
                let voters: BTreeMap<_, _> = membership
                    .voter_ids()
                    .filter_map(|id| membership.get_node(&id).map(|peer| (id, peer)))
                    .collect();
                // An effective joint membership can already contain the entire
                // target set before the final, uniform membership is applied.
                let stable = membership.get_joint_config().len() == 1
                    && view.membership_config.log_id().is_some_and(|change| {
                        view.last_applied
                            .is_some_and(|last| last.index >= change.index)
                    });
                // Only a leader has replication progress. Report unknown
                // positions explicitly so a follower cannot imply zero lag.
                let learners: Vec<_> = membership
                    .learner_ids()
                    .map(|id| {
                        let matched = view
                            .replication
                            .as_ref()
                            .and_then(|peers| peers.get(&id))
                            .and_then(|position| position.as_ref())
                            .map(|entry| entry.index);
                        json!({"id":id.to_string(),"matched_index":matched})
                    })
                    .collect();
                Ok(json!({
                    "voters": voters,
                    "stable": stable,
                    "learners": learners,
                    "leader": view.current_leader.map(|id| id.to_string()),
                    "local_id": cluster.id.to_string(),
                    "running": view.running_state.is_ok(),
                    "last_log_index": view.last_log_index,
                    "applied_index": view.last_applied.map(|entry| entry.index),
                    "snapshot_index": view.snapshot.map(|entry| entry.index),
                    "purged_index": view.purged.map(|entry| entry.index),
                }))
            }
            "worker_heartbeat" => {
                self.authorize(actor, "write")?;
                let heartbeat = serde_json::from_value(arguments).map_err(Error::protocol)?;
                let state = self.current_state(actor).await?;
                let trust = self.federation.trust_view().state()?;
                self.workers
                    .record(actor.to_string(), heartbeat, &state, &trust)
            }
            "worker_list" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let query = serde_json::from_value(arguments).map_err(Error::protocol)?;
                let state = self.current_state(actor).await?;
                let trust = self.federation.trust_view().state()?;
                if !state.can_read(&actor.to_string(), &trust) {
                    return Err(Error::Denied);
                }
                self.workers.list(query, &state, &trust)
            }
            "contribution_report" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                crate::contributions::report(self, actor, arguments).await
            }
            "node_capacity" if arguments == json!({}) => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let state = self.current_state(actor).await?;
                self.capacity_report(&state).await
            }
            "agent_page" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let request: crate::page::ReadPage =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                let state = self.current_state(actor).await?;
                request.read(&state.domain.agentic, state.revision)
            }
            "application_delta" => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let from: protocol::TrustCheckpoint =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                let records = self.federation.identity_page(&from).await?;
                if !records.is_empty() {
                    return Ok(json!({"records":records}));
                }
                let snapshot = self.federation.authority().response(actor).await?;
                if self.federation.trust_view().state()?.checkpoint() != &from {
                    return Err(Error::Conflict);
                }
                Ok(json!({"snapshot":snapshot,"checkpoint":from}))
            }
            "application_snapshot" if arguments == json!({}) => {
                self.authorize(actor, "read")
                    .or_else(|_| self.authorize(actor, "write"))?;
                let snapshot = self.federation.authority().response(actor).await?;
                let history = self.federation.authority().identity_history(actor).await?;
                Ok(json!({"snapshot":snapshot,"history":history}))
            }
            "application_submit" => {
                self.authorize(actor, "write")?;
                let command = journal::mcp::submit_command(arguments)?;
                let _slot = self.reserve(crate::adaptive::Function::Gateway).await?;
                self.federation
                    .authority()
                    .execute_signed(actor, command)
                    .await?;
                Ok(json!({"committed":true}))
            }
            "task_arguments_put" => {
                self.authorize(actor, "write")?;
                let upload: crate::arguments::Upload =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                let state = self.current_state(actor).await?;
                let slot = self.reserve(crate::adaptive::Function::Storage).await?;
                let data = self.config.data_dir.clone();
                let node = self.key.peer_id().to_string();
                tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    upload.save(&data, &state.domain.agentic, &actor.to_string(), &node)
                })
                .await
                .map_err(Error::protocol)?
            }
            "task_execute" => {
                self.authorize(actor, "write")?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Input {
                    task: TaskId,
                }
                let Input { task } = serde_json::from_value(arguments).map_err(Error::protocol)?;
                let state = self.current_state(actor).await?;
                let pending = state
                    .domain
                    .agentic
                    .tasks
                    .get(&task)
                    .ok_or(Error::NotFound)?;
                let trust = self.federation.trust_view().state()?;
                if pending.actor != actor.to_string()
                    && trust.member_for_device(&actor.to_string()) != Some(pending.owner.as_str())
                {
                    return Err(Error::Denied);
                }
                self.executor()
                    .admit_execution(pending, &state.domain.agentic, actor)?;
                let permit = self
                    .permits
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Capacity)?;
                let mut jobs = self.jobs.lock().await;
                while let Some(result) = jobs.try_join_next() {
                    if !matches!(result, Ok(Ok(()))) {
                        eprintln!("an execution request requires reconciliation");
                    }
                }
                let runtime = self.clone();
                let id = task.clone();
                let (reply, response) = tokio::sync::oneshot::channel();
                jobs.spawn(async move {
                    let _permit = permit;
                    let executor = runtime.executor();
                    let outcome = match executor.execute(id.clone(), actor).await {
                        Ok(()) => executor.execution_outcome(&id).await,
                        Err(error) => Err(error),
                    };
                    match reply.send(outcome) {
                        Ok(()) | Err(Ok(_)) => Ok(()),
                        Err(Err(error)) => Err(error),
                    }
                });
                drop(jobs);
                response.await.map_err(Error::protocol)?
            }
            _ => Err(Error::NotFound),
        }
    }
}

fn header_is(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    headers.get(name).and_then(|s| s.to_str().ok()) == Some(expected)
}
async fn handler(State(runtime): State<Arc<Runtime>>, request: Request) -> Response {
    let headers = request.headers().clone();
    if headers.contains_key("Origin") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let signed = match headers
        .get(protocol::MCP_ENVELOPE_HEADER)
        .and_then(|raw| raw.to_str().ok())
        .and_then(|raw| envelope::decode_header(raw).ok())
    {
        Some(signed) => signed,
        None => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if envelope::verify_signature_with_namespace(
        &signed,
        &runtime.config.manifest.genesis.namespace,
    )
    .is_err()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let actor: PeerId = match signed.claims.signer.parse() {
        Ok(actor) => actor,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let own = runtime.key.peer_id().to_string();
    if signed.claims.aud.gateway != own
        || signed.claims.aud.peer != own
        || signed.claims.aud.service != SERVICE
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let admitted = match signed.claims.aud.tool.as_str() {
        "identity_status" | "identity_confirm" => {
            if actor == runtime.key.peer_id() {
                Ok(())
            } else {
                Err(Error::Denied)
            }
        }
        "identity_sync" if actor == runtime.key.peer_id() => Ok(()),
        "identity_sync" => runtime.authorize(actor, "admin"),
        _ => runtime
            .authorize(actor, "read")
            .or_else(|_| runtime.authorize(actor, "write")),
    };
    if let Err(error) = admitted {
        return if matches!(error, Error::AuthorityUnavailable) {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::FORBIDDEN
        }
        .into_response();
    }
    let body = match to_bytes(request.into_body(), MAX_REQUEST_BYTES).await {
        Ok(body) => body,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(protocol::mcp_failure(Value::Null, -32700, "invalid JSON")),
            )
                .into_response();
        }
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let parsed = (|| {
        let method = protocol::mcp_request_method(&request)?;
        let accepts = headers
            .get("Accept")
            .and_then(|s| s.to_str().ok())
            .is_some_and(|s| s.contains("application/json") && s.contains("text/event-stream"));
        let content = headers
            .get("Content-Type")
            .and_then(|s| s.to_str().ok())
            .is_some_and(|s| s.split(';').next() == Some("application/json"));
        if !accepts
            || !content
            || !header_is(
                &headers,
                "MCP-Protocol-Version",
                protocol::MCP_PROTOCOL_VERSION,
            )
            || !header_is(&headers, "Mcp-Method", method)
        {
            return Err(Error::Denied);
        }
        let tool = if method == "tools/call" {
            request["params"]["name"].as_str().ok_or(Error::Denied)?
        } else {
            method
        };
        if method == "tools/call" && !header_is(&headers, "Mcp-Name", tool) {
            return Err(Error::Denied);
        }
        Ok::<_, Error>((method, tool))
    })();
    let (method, tool) = match parsed {
        Ok(value) => value,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(protocol::mcp_failure(id, -32600, &error.to_string())),
            )
                .into_response();
        }
    };
    let actor = match runtime.authenticate(&headers, &request, tool) {
        Ok(actor) => actor,
        Err(error) => {
            return (
                match error {
                    Error::Capacity => StatusCode::TOO_MANY_REQUESTS,
                    Error::AuthorityUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                    _ => StatusCode::UNAUTHORIZED,
                },
                Json(protocol::mcp_failure(id, -32000, "invalid signed envelope")),
            )
                .into_response();
        }
    };
    if !matches!(
        tool,
        "identity_status" | "identity_confirm" | "identity_sync"
    ) && let Err(error) = runtime
        .authorize(actor, "read")
        .or_else(|_| runtime.authorize(actor, "write"))
    {
        let status = if matches!(error, Error::AuthorityUnavailable) {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::FORBIDDEN
        };
        return (
            status,
            Json(protocol::mcp_failure(id, -32000, &error.to_string())),
        )
            .into_response();
    }
    let result = async {
        match method {
            "initialize" => Ok(protocol::mcp_initialize(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools":[
                protocol::mcp_tool("voter_endpoints", "Challenge voters for signed listener advertisements", json!({"type":"object","properties":{"challenge":{"type":"string"},"application":{"type":"string"},"checkpoint":{"type":"object"}},"required":["challenge","application","checkpoint"],"additionalProperties":false})),
                protocol::mcp_tool("consensus_voters", "Read this node's effective Raft voters and whether the configuration has settled", json!({"type":"object","additionalProperties":false})),
                protocol::mcp_tool("evidence_check", "Admin only. Check local raw evidence integrity without downloading it", crate::replication::read_schema()?),
                protocol::mcp_tool("evidence_get", "Admin only. Read a verified raw evidence blob by digest", crate::replication::read_schema()?),
                protocol::mcp_tool("evidence_put", "Admin only. Stage a bounded evidence chunk and publish only after digest verification", crate::replication::write_schema()?),
                protocol::mcp_tool("identity_lookup", "Sign a device lookup at this voter's current checkpoint", crate::membership::query_schema()),
                protocol::mcp_tool("worker_heartbeat", "Replace or withdraw this device's local capacity advertisement", crate::directory::heartbeat_schema()?),
                protocol::mcp_tool("worker_list", "List active workers known to this voter", crate::directory::list_schema()?),
                protocol::mcp_tool("contribution_report", "Sign outcome counts or evidence for one committed task completion", crate::contributions::query_schema()),
                protocol::mcp_tool("node_capacity", "Inspect local resource availability at the current revision", json!({"type":"object","additionalProperties":false})),
                protocol::mcp_tool("agent_page", "Read a page of live or archived tasks or capabilities at one revision", crate::page::schema()?),
                protocol::mcp_tool("application_delta", "Read a signed identity page or the application snapshot at the current identity head", json!({"type":"object","required":["genesis","sequence","head"],"properties":{"genesis":{"type":"string"},"sequence":{"type":"integer"},"head":{"type":"string"}},"additionalProperties":false})),
                protocol::mcp_tool("application_snapshot", "Read replicated state and signed identity history", json!({"type":"object","additionalProperties":false})),
                protocol::mcp_tool("application_submit", "Commit a caller-signed application command", json!({"type":"object"})),
                protocol::mcp_tool("task_arguments_put", "Store the submitting actor's committed task arguments on this executor", crate::arguments::schema()?),
                protocol::mcp_tool("task_execute", "Execute or reconcile a queued task", json!({"type":"object","properties":{"task":{"type":"string"}},"required":["task"],"additionalProperties":false})),
                protocol::mcp_tool("identity_append", "Append a signed identity record", json!({"type":"object"})),
                protocol::mcp_tool("identity_sync", "Read signed history from a voter", json!({"type":"object"})),
                protocol::mcp_tool("identity_status", "Inspect host identity history with its node key", json!({"type":"object","additionalProperties":false})),
                protocol::mcp_tool("identity_confirm", "Confirm a reviewed host identity checkpoint", json!({"type":"object"}))
            ]})),
            "tools/call" => {
                let (name, arguments) = protocol::mcp_tool_call(&request)?;
                Ok(match runtime.call(actor, name, arguments).await {
                    Ok(value) => protocol::mcp_tool_result(value),
                    Err(error) => json!({"content":[{"type":"text","text":error.to_string()}],"isError":true,"_meta":{"mistletoe/error":error.failure().code}}),
                })
            },
            _ => Err(Error::NotFound),
        }
    }.await;
    match result {
        Ok(value) => Json(protocol::mcp_success(id, value)).into_response(),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(protocol::mcp_failure(id, -32000, &error.to_string())),
        )
            .into_response(),
    }
}
