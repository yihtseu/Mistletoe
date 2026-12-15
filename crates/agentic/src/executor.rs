use crate::{Error, MAX_REQUEST_BYTES, Result, config, server::Runtime, wire};
use protocol::agentic::{Action, Receipt, Task, TaskId, TaskState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::{agentic::AgenticState, governance::Action as Governance};

const COMMIT_ATTEMPTS: usize = 3;
const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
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
    async fn commit(&self, action: Action) -> Result<()> {
        for attempt in 0..COMMIT_ATTEMPTS {
            match self
                .federation
                .authority()
                .apply(&self.key, Governance::Domain(action.clone().into()))
                .await
            {
                Err(Error::Conflict) if attempt + 1 < COMMIT_ATTEMPTS => {}
                Err(error @ (Error::Io(_) | Error::Timeout | Error::Network(_))) => {
                    match self.recorded(&action).await {
                        Ok(true) => return Ok(()),
                        Ok(false) | Err(Error::Io(_) | Error::Timeout | Error::Network(_))
                            if attempt + 1 < COMMIT_ATTEMPTS =>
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
        Err(Error::Conflict)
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
            .contains(&self.key.peer_id().to_string())
        {
            return Err(Error::protocol("this node is not a permitted executor"));
        }
        let endpoint = self
            .config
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
        let arguments: Value =
            serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
        let attempt = if matches!(task.state, TaskState::Queued) {
            task.attempt.checked_add(1).ok_or(Error::Capacity)?
        } else {
            task.attempt
        };
        let operation_id = operation_id(&task.id, attempt);
        let request = protocol::mcp_request(
            json!(operation_id),
            "tools/call",
            json!({
                "name": registered.definition.name,
                "arguments": arguments,
                "_meta": {
                    "operation_id": operation_id,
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
                if lease.executor != self.key.peer_id().to_string() {
                    return Err(Error::Denied);
                }
                lease.expires_ms
            }
            TaskState::Running { lease } if lease.executor != self.key.peer_id().to_string() => {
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
                || lease.executor == self.key.peer_id().to_string()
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
    pub(crate) async fn execution_outcome(&self, id: &TaskId) -> Result<Value> {
        let state = self.current_state(self.key.peer_id()).await?;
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
        Ok(json!({"task":task,"operation_id":operation,"saved_receipt":receipt}))
    }
    pub(crate) async fn execute(&self, id: TaskId, caller: identity::PeerId) -> Result<()> {
        let _guard = self.execution.lock().await;
        self.commit(Action::Tick).await?;
        let mut state = self.current_state(self.key.peer_id()).await?;
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        let prepared = self.preflight(task, &state.domain.agentic, caller)?;
        if matches!(task.state, TaskState::Running { .. }) {
            if let Some(receipt) = self.saved(task)?.and_then(|saved| saved.receipt) {
                return self
                    .commit(Action::Complete {
                        task: id,
                        attempt: task.attempt,
                        receipt,
                    })
                    .await;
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
        state = self.current_state(self.key.peer_id()).await?;
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        let lease = match &task.state {
            TaskState::Leased { lease }
                if lease.executor == self.key.peer_id().to_string() && lease.attempt == attempt =>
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
                .timeout(std::time::Duration::from_millis(prepared.timing.timeout_ms))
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
