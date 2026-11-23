use crate::{
    EXECUTION_COMMIT_MARGIN_MS, EXECUTION_LEASE_MS, EXECUTION_TIMEOUT_MS, Error, MAX_REQUEST_BYTES,
    Result, config, server::Runtime, wire,
};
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
    url: reqwest::Url,
    bearer: Option<String>,
    request: Value,
}
fn window(expires_ms: u64) -> Result<()> {
    if expires_ms.saturating_sub(journal::journal::now_ms()?)
        < EXECUTION_TIMEOUT_MS + EXECUTION_COMMIT_MARGIN_MS
    {
        return Err(Error::protocol(
            "execution lease cannot cover the external request",
        ));
    }
    Ok(())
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
    fn prepare(&self, task: &Task, state: &AgenticState) -> Result<Prepared> {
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
        if !endpoint.tools.contains(&registered.definition.name) {
            return Err(Error::protocol("upstream tool is not enabled on this node"));
        }
        let url = config::endpoint(&endpoint.url)?;
        let bearer = endpoint
            .bearer_file
            .as_deref()
            .map(config::secret)
            .transpose()?;
        let arguments: Value =
            serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
        let request = protocol::mcp_request(
            json!(uuid::Uuid::new_v4().to_string()),
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
            "tools/call",
            json!({"name":registered.definition.name,"arguments":arguments}),
        );
        if request.to_string().len() > MAX_REQUEST_BYTES {
            return Err(Error::Capacity);
        }
        Ok(Prepared {
            url,
            bearer,
            request,
        })
    }
    pub(crate) fn preflight(&self, task: &Task, state: &AgenticState) -> Result<()> {
        match &task.state {
            TaskState::Queued => {
                self.prepare(task, state)?;
                window(task.expires_ms)?;
            }
            TaskState::Leased { lease } => {
                if lease.executor != self.key.peer_id().to_string() {
                    return Err(Error::Denied);
                }
                self.prepare(task, state)?;
                window(lease.expires_ms)?;
            }
            TaskState::Running { lease } if lease.executor != self.key.peer_id().to_string() => {
                return Err(Error::Denied);
            }
            TaskState::AwaitingApproval => {
                return Err(Error::protocol("task requires owner approval"));
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn admit_execution(&self, task: &Task, state: &AgenticState) -> Result<()> {
        if let TaskState::Leased { lease } = &task.state {
            return if journal::journal::now_ms()? >= lease.expires_ms
                || lease.executor == self.key.peer_id().to_string()
            {
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        self.preflight(task, state)
    }
    fn saved(&self, task: &Task) -> Result<Option<SavedExecution>> {
        let path = self
            .outbox
            .join(format!("{}-{}.json", task.id.0, task.attempt));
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
        Ok(json!({"task":task,"saved_receipt":receipt}))
    }
    pub async fn execute(&self, id: TaskId) -> Result<()> {
        let _guard = self.execution.lock().await;
        self.commit(Action::Tick).await?;
        let mut state = self.current_state(self.key.peer_id()).await?;
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        self.preflight(task, &state.domain.agentic)?;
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
        if !matches!(task.state, TaskState::Queued | TaskState::Leased { .. }) {
            return Ok(());
        }
        let prepared = self.prepare(task, &state.domain.agentic)?;
        let attempt = if matches!(task.state, TaskState::Queued) {
            task.attempt.checked_add(1).ok_or(Error::Capacity)?
        } else {
            task.attempt
        };
        let path = self.outbox.join(format!("{}-{attempt}.json", id.0));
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
                lease_ms: EXECUTION_LEASE_MS,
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
        window(lease.expires_ms)?;
        self.commit(Action::Start {
            task: id.clone(),
            attempt,
        })
        .await?;
        if let Err(error) = window(lease.expires_ms) {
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
