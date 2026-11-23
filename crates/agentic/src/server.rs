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
    sync::{Arc, Mutex as SyncMutex},
};
use tokio::sync::{Mutex, Semaphore};

const MAX_REPLAY_MEMBERS: usize = 256;
struct MemberReplay {
    cache: Arc<ReplayCache>,
    expires_ms: u64,
}
pub struct Runtime {
    pub config: NodeConfig,
    pub federation: Federation<Domains>,
    pub(crate) key: Identity,
    pub(crate) http: reqwest::Client,
    pub(crate) execution: Mutex<()>,
    pub(crate) outbox: PathBuf,
    replay: SyncMutex<BTreeMap<String, MemberReplay>>,
    identity: Mutex<()>,
    jobs: Mutex<tokio::task::JoinSet<Result<()>>>,
    permits: Arc<Semaphore>,
    _lock: fs::File,
}
impl Runtime {
    pub async fn start(config: NodeConfig) -> Result<Arc<Self>> {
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
            let existing = log.history_since(None)?;
            for (index, record) in config.manifest.records.iter().enumerate() {
                if let Some(known) = existing.records.get(index) {
                    if serde_json::to_value(known).map_err(Error::protocol)?
                        != serde_json::to_value(record).map_err(Error::protocol)?
                    {
                        return Err(Error::Denied);
                    }
                } else {
                    log.append(record.clone())?;
                }
            }
        }
        let outbox = config.data_dir.join("executions");
        config::private_dir(&outbox)?;
        let federation = Federation::start(assembly).await?;
        Ok(Arc::new(Self {
            config,
            federation,
            key,
            http: config::http_client(crate::EXECUTION_TIMEOUT_MS)?,
            execution: Mutex::new(()),
            outbox,
            replay: SyncMutex::new(BTreeMap::new()),
            identity: Mutex::new(()),
            jobs: Mutex::new(tokio::task::JoinSet::new()),
            permits: Arc::new(Semaphore::new(16)),
            _lock: lock,
        }))
    }
    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/mcp", post(handler))
            .with_state(self.clone())
    }
    pub async fn drain(&self) -> Result<()> {
        self.permits.close();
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
        Arc::try_unwrap(self)
            .map_err(|_| Error::protocol("node service still in use"))?
            .federation
            .join()
            .await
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
        let replay = {
            let mut members = self
                .replay
                .lock()
                .map_err(|_| Error::AuthorityUnavailable)?;
            members.retain(|_, entry| now <= entry.expires_ms);
            if !members.contains_key(&member) && members.len() >= MAX_REPLAY_MEMBERS {
                return Err(Error::Capacity);
            }
            let entry = members.entry(member).or_insert_with(|| MemberReplay {
                cache: Arc::new(ReplayCache::new(self.config.replay_member_capacity)),
                expires_ms: now,
            });
            entry.expires_ms =
                now.saturating_add(envelope::MAX_LIFETIME_MS + envelope::REPLAY_RETENTION_MS);
            entry.cache.clone()
        };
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
                if !self
                    .config
                    .manifest
                    .consensus()
                    .peers()?
                    .values()
                    .any(|p| p.peer == peer)
                {
                    return Err(Error::Denied);
                }
                let _guard = self.identity.lock().await;
                self.federation
                    .synchronize(peer.parse().map_err(Error::protocol)?)
                    .await?;
                Ok(json!({"synchronized":peer}))
            }
            "identity_append" => {
                self.authorize(actor, "admin")?;
                let _guard = self.identity.lock().await;
                self.federation
                    .append_identity(serde_json::from_value(arguments).map_err(Error::protocol)?)
                    .await?;
                Ok(json!({"appended":true}))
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
                let history = self.federation.authority().identity_history(actor).await?;
                let journal::journal::Request::Execute { command, .. } =
                    journal::mcp::tool_request(name, arguments, Some(history))?
                else {
                    return Err(Error::Denied);
                };
                self.federation
                    .authority()
                    .execute_signed(actor, command)
                    .await?;
                Ok(json!({"committed":true}))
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
                self.admit_execution(pending, &state.domain.agentic)?;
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
                    let outcome = match runtime.execute(id.clone()).await {
                        Ok(()) => runtime.execution_outcome(&id).await,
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
    if let Some(error) = protocol::mcp_version_error(&request) {
        return (StatusCode::BAD_REQUEST, Json(error)).into_response();
    }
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
            "server/discover" => Ok(protocol::mcp_discover(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools":[
                protocol::mcp_tool("application_snapshot", "Read replicated state and signed identity history", json!({"type":"object","additionalProperties":false})),
                protocol::mcp_tool("application_submit", "Commit a caller-signed application command", json!({"type":"object"})),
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
                    Err(error) => json!({"content":[{"type":"text","text":error.to_string()}],"isError":true}),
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
