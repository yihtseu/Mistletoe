use crate::{Error, MAX_REQUEST_BYTES, Result, config, server::Runtime, wire};
use federation::workers::binding_operation_id;
use protocol::agentic::{Action, Receipt, Task, TaskId, TaskState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::{agentic::AgenticState, governance::Action as Governance};
use std::time::Duration;

const COMMIT_ATTEMPTS: usize = 3;
const RETRY_DELAY: Duration = Duration::from_secs(2);
const CONFLICT_RETRIES: u32 = 32;
const CONFLICT_DELAY: Duration = Duration::from_millis(10);
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedExecution {
    task: TaskId,
    attempt: u64,
    receipt: Option<Receipt>,
}
struct Prepared {
    timing: config::ToolExecution,
    attempt: u64,
    url: reqwest::Url,
    bearer: Option<String>,
    request: Value,
}
impl Prepared {
    fn window(&self, expires_ms: u64) -> Result<()> {
        if !self
            .timing
            .covers_request(expires_ms.saturating_sub(journal::journal::now_ms()?))
        {
            return Err(Error::protocol(
                "execution lease cannot cover the external request",
            ));
        }
        Ok(())
    }
}
fn operation_id(task: &TaskId, attempt: u64) -> String {
    format!("{}-{attempt}", task.0)
}
impl Runtime {
    pub(crate) async fn current_state(
        &self,
        actor: identity::PeerId,
    ) -> Result<state::State<crate::Domains>> {
        for attempt in 0..COMMIT_ATTEMPTS {
            match self.federation.authority().state(actor).await {
                Err(Error::Io(_) | Error::Timeout | Error::Network(_))
                    if attempt + 1 < COMMIT_ATTEMPTS =>
                {
                    tokio::time::sleep(RETRY_DELAY).await;
                }
                result => return result,
            }
        }
        Err(Error::Timeout)
    }
    async fn recorded(&self, action: &Action) -> Result<bool> {
        let state = self.current_state(self.key.peer_id()).await?;
        let own = self.key.peer_id().to_string();
        Ok(match action {
            Action::Claim { task, .. } => state.domain.agentic.tasks.get(task).is_some_and(|task| matches!(&task.state, TaskState::Leased { lease } if lease.executor == own)),
            Action::Start { task, attempt } => state.domain.agentic.tasks.get(task).is_some_and(|task| matches!(&task.state, TaskState::Running { lease } if lease.executor == own && lease.attempt == *attempt)),
            Action::Complete { task, attempt, receipt } => state.domain.agentic.tasks.get(task).is_some_and(|task| task.attempt == *attempt && match &task.state { TaskState::Succeeded { receipt: saved } | TaskState::Failed { receipt: saved } => saved == receipt, _ => false }),
            Action::Uncertain { task, attempt, reason } => state.domain.agentic.tasks.get(task).is_some_and(|task| matches!(&task.state, TaskState::Uncertain { lease, reason: saved } if lease.executor == own && lease.attempt == *attempt && saved == reason)),
            _ => false,
        })
    }
    // Signing binds the current head, so concurrent jobs on this node would
    // invalidate each other. Take turns for one attempt at a time and leave
    // upstream calls parallel. Other writers can still move the head, so
    // conflicts back off separately from transport failures.
    async fn commit(&self, action: Action) -> Result<()> {
        let (mut failures, mut conflicts) = (0, 0);
        loop {
            let turn = self.commits.lock().await;
            let result = self
                .federation
                .authority()
                .apply(&self.key, Governance::Domain(action.clone().into()))
                .await;
            drop(turn);
            match result {
                Err(Error::Conflict) if conflicts < CONFLICT_RETRIES => {
                    conflicts += 1;
                    let jitter = u64::from(uuid::Uuid::new_v4().as_bytes()[0] % 32);
                    tokio::time::sleep(
                        CONFLICT_DELAY * conflicts.min(8) + Duration::from_millis(jitter),
                    )
                    .await;
                }
                Err(error @ (Error::Io(_) | Error::Timeout | Error::Network(_))) => {
                    failures += 1;
                    match self.recorded(&action).await {
                        Ok(true) => return Ok(()),
                        Ok(false) | Err(Error::Io(_) | Error::Timeout | Error::Network(_))
                            if failures < COMMIT_ATTEMPTS =>
                        {
                            tokio::time::sleep(RETRY_DELAY).await;
                        }
                        Ok(false) | Err(Error::Io(_) | Error::Timeout | Error::Network(_)) => {
                            return Err(error);
                        }
                        Err(error) => return Err(error),
                    }
                }
                result => return result,
            }
        }
    }
    pub(crate) fn executor(&self) -> Executor<'_> {
        Executor {
            backend: Backend::Voter(self),
            peer: self.key.peer_id(),
            data_dir: &self.config.data_dir,
            outbox: &self.outbox,
            upstreams: &self.config.upstreams,
            policy: &self.config.resources,
            http: &self.http,
            manifest: &self.config.manifest,
        }
    }
}

pub(crate) enum Backend<'a> {
    Voter(&'a Runtime),
    Member(&'a crate::worker::Worker),
}

/// Both execution paths share preflight, lease transitions, durable receipts
/// and upstream idempotency. Only a voter can commit directly to the authority.
pub(crate) struct Executor<'a> {
    pub backend: Backend<'a>,
    pub peer: identity::PeerId,
    pub data_dir: &'a std::path::Path,
    pub outbox: &'a std::path::Path,
    pub upstreams: &'a std::collections::BTreeMap<String, config::Upstream>,
    pub policy: &'a crate::resources::Policy,
    pub http: &'a reqwest::Client,
    pub manifest: &'a config::Manifest,
}

impl Executor<'_> {
    async fn state(&self) -> Result<state::State<crate::Domains>> {
        match self.backend {
            Backend::Voter(host) => host.current_state(self.peer).await,
            Backend::Member(worker) => worker.bridge.current().await?.0.state.ok_or(Error::Denied),
        }
    }

    async fn commit(&self, action: Action) -> Result<()> {
        match self.backend {
            Backend::Voter(host) => host.commit(action).await,
            Backend::Member(worker) => worker.commit(action).await,
        }
    }

    fn prepare(
        &self,
        task: &Task,
        state: &AgenticState,
        caller: identity::PeerId,
    ) -> Result<Prepared> {
        let registered = state.tools.get(&task.tool).ok_or(Error::NotFound)?;
        if !registered
            .definition
            .executors
            .contains(&self.peer.to_string())
        {
            return Err(Error::protocol("this node is not a permitted executor"));
        }
        let endpoint = self
            .upstreams
            .get(&registered.definition.service)
            .ok_or_else(|| Error::protocol("tool service has no configured upstream"))?;
        let timing = *endpoint
            .tools
            .get(&registered.definition.name)
            .ok_or_else(|| Error::protocol("upstream tool is not enabled on this node"))?;
        let url = config::endpoint(&endpoint.url)?;
        let bearer = endpoint
            .bearer_file
            .as_deref()
            .map(config::secret)
            .transpose()?;
        let arguments = crate::arguments::resolve(self.data_dir, task, state)?;
        let attempt = if matches!(task.state, TaskState::Queued) {
            task.attempt.checked_add(1).ok_or(Error::Capacity)?
        } else {
            task.attempt
        };
        let operation_id = operation_id(&task.id, attempt);
        let logical_operation_id = binding_operation_id(&self.manifest.binding(), &task.id)?;
        let request = protocol::mcp_request(
            json!(operation_id),
            "tools/call",
            json!({
                "name": registered.definition.name,
                "arguments": arguments,
                "_meta": {
                    "operation_id": operation_id,
                    "logical_operation_id": logical_operation_id,
                    "task_id": task.id,
                    "attempt": attempt,
                    "caller": caller.to_string(),
                    "actor": task.actor,
                    "owner": task.owner
                }
            }),
        );
        if request.to_string().len() > MAX_REQUEST_BYTES {
            return Err(Error::Capacity);
        }
        Ok(Prepared {
            timing,
            attempt,
            url,
            bearer,
            request,
        })
    }
    fn preflight(
        &self,
        task: &Task,
        state: &AgenticState,
        caller: identity::PeerId,
    ) -> Result<Option<Prepared>> {
        let expires_ms = match &task.state {
            TaskState::Queued => task.expires_ms,
            TaskState::Leased { lease } => {
                if lease.executor != self.peer.to_string() {
                    return Err(Error::Denied);
                }
                lease.expires_ms
            }
            TaskState::Running { lease } if lease.executor != self.peer.to_string() => {
                return Err(Error::Denied);
            }
            TaskState::AwaitingApproval => {
                return Err(Error::protocol("task requires owner approval"));
            }
            _ => return Ok(None),
        };
        let prepared = self.prepare(task, state, caller)?;
        prepared.window(expires_ms)?;
        Ok(Some(prepared))
    }
    pub(crate) fn admit_execution(
        &self,
        task: &Task,
        state: &AgenticState,
        caller: identity::PeerId,
    ) -> Result<()> {
        if let TaskState::Leased { lease } = &task.state {
            return if journal::journal::now_ms()? >= lease.expires_ms
                || lease.executor == self.peer.to_string()
            {
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        self.preflight(task, state, caller).map(|_| ())
    }
    fn saved(&self, task: &Task) -> Result<Option<SavedExecution>> {
        let path = self
            .outbox
            .join(format!("{}.json", operation_id(&task.id, task.attempt)));
        if !path.exists() {
            return Ok(None);
        }
        let saved: SavedExecution = config::read_json(&path)?;
        if saved.task != task.id || saved.attempt != task.attempt {
            return Err(Error::Denied);
        }
        Ok(Some(saved))
    }
    pub(crate) fn saved_completion(&self, task: &Task) -> Result<Option<Action>> {
        protocol::validate_digest(&task.id.0)?;
        Ok(self
            .saved(task)?
            .and_then(|saved| saved.receipt)
            .map(|receipt| Action::Complete {
                task: task.id.clone(),
                attempt: task.attempt,
                receipt,
            }))
    }

    pub(crate) async fn execution_outcome(&self, id: &TaskId) -> Result<Value> {
        let state = self.state().await?;
        let task = state.domain.agentic.tasks.get(id).ok_or(Error::NotFound)?;
        let receipt = if matches!(
            task.state,
            TaskState::Uncertain { .. } | TaskState::Running { .. }
        ) {
            self.saved(task)?.and_then(|saved| saved.receipt)
        } else {
            None
        };
        let operation = (task.attempt > 0).then(|| operation_id(id, task.attempt));
        Ok(json!({
            "task": task,
            "operation_id": operation,
            "logical_operation_id": binding_operation_id(&self.manifest.binding(), id)?,
            "saved_receipt": receipt,
        }))
    }
    pub(crate) async fn execute(&self, id: TaskId, caller: identity::PeerId) -> Result<()> {
        let _guard = match self.backend {
            Backend::Voter(host) => Some(host.lock_execution(&id).await),
            Backend::Member(_) => None, // The supervisor reserves each task ID exclusively.
        };
        self.commit(Action::Tick).await?;
        let mut state = self.state().await?;
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        let prepared = self.preflight(task, &state.domain.agentic, caller)?;
        if matches!(task.state, TaskState::Running { .. }) {
            if let Some(action) = self.saved_completion(task)? {
                return self.commit(action).await;
            }
            return self
                .commit(Action::Uncertain {
                    task: id,
                    attempt: task.attempt,
                    reason: "execution interrupted without a saved receipt".into(),
                })
                .await;
        }
        let Some(prepared) = prepared else {
            return Ok(());
        };
        // Only new effects consume capacity. Saved receipts can still be
        // reconciled while a host is draining or its telemetry is stale.
        let function = self.policy.function(&task.tool);
        let _slot = match self.backend {
            Backend::Voter(host) => Some(host.reserve(function).await?),
            Backend::Member(worker) => Some(
                worker
                    .admission
                    .reserve(self.policy.sample().await, function)?,
            ),
        };
        let attempt = prepared.attempt;
        let operation = operation_id(&id, attempt);
        let path = self.outbox.join(format!("{operation}.json"));
        // Prepare durable local storage before acquiring a new chain lease.
        config::atomic_json(
            &path,
            &SavedExecution {
                task: id.clone(),
                attempt,
                receipt: None,
            },
        )?;
        if matches!(task.state, TaskState::Queued) {
            self.commit(Action::Claim {
                task: id.clone(),
                lease_ms: prepared.timing.lease_ms,
            })
            .await?;
        }
        state = self.state().await?;
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        let lease = match &task.state {
            TaskState::Leased { lease }
                if lease.executor == self.peer.to_string() && lease.attempt == attempt =>
            {
                lease.clone()
            }
            _ => return Err(Error::Denied),
        };
        prepared.window(lease.expires_ms)?;
        self.commit(Action::Start {
            task: id.clone(),
            attempt,
        })
        .await?;
        if let Err(error) = prepared.window(lease.expires_ms) {
            self.commit(Action::Uncertain {
                task: id,
                attempt,
                reason: "execution window elapsed before dispatch".into(),
            })
            .await?;
            return Err(error);
        }
        let result = async {
            let mut call = self
                .http
                .post(prepared.url)
                .timeout(Duration::from_millis(prepared.timing.timeout_ms))
                .header("Idempotency-Key", operation)
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", protocol::MCP_PROTOCOL_VERSION)
                .header("Mcp-Method", "tools/call")
                .header(
                    "Mcp-Name",
                    prepared.request["params"]["name"]
                        .as_str()
                        .ok_or(Error::Denied)?,
                );
            if let Some(token) = prepared.bearer {
                call = call.bearer_auth(token);
            }
            let response = call
                .json(&prepared.request)
                .send()
                .await
                .map_err(Error::protocol)?;
            let result = wire::response(response, &prepared.request["id"]).await?;
            if !result["content"].is_array() {
                return Err(Error::protocol("MCP tool result lacks content"));
            }
            let output_json = result.to_string();
            if output_json.len() > protocol::agentic::MAX_JSON_BYTES {
                return Err(Error::Capacity);
            }
            Ok(Receipt {
                is_error: result["isError"] == true,
                output_json,
            })
        }
        .await;
        match result {
            Ok(receipt) => {
                config::atomic_json(
                    &path,
                    &SavedExecution {
                        task: id.clone(),
                        attempt,
                        receipt: Some(receipt.clone()),
                    },
                )?;
                self.commit(Action::Complete {
                    task: id,
                    attempt,
                    receipt,
                })
                .await
            }
            Err(_) => {
                self.commit(Action::Uncertain {
                    task: id,
                    attempt,
                    reason: "external MCP request ended without a durable result".into(),
                })
                .await
            }
        }
    }
}
