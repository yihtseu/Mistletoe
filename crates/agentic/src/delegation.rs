//! Delegate one inline task between independently administered applications.
//! The local executor and the foreign submitter are separate, enrolled devices.
//! Neither the source's credentials nor its grant cross the domain boundary.
use crate::{
    Domains, Error, Result,
    bridge::Bridge,
    config::{self, BridgeConfig},
};
use federation::workers::{WorkerDirectory, binding_operation_id};
use journal::journal::now_ms;
use protocol::agentic::{
    ARGUMENT_REFERENCE, Action, CapabilityId, Receipt, TaskId, TaskState, ToolId, task_id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::governance::Action as Governance;
use std::{fs, os::unix::fs::OpenOptionsExt, path::PathBuf, time::Duration};

/// Operator-reviewed mapping of one source grant to one destination grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub source: BridgeConfig,
    pub target: BridgeConfig,
    pub data_dir: PathBuf,
    pub source_tool: ToolId,
    pub source_generation: u64,
    pub source_capability: CapabilityId,
    pub target_tool: ToolId,
    pub target_generation: u64,
    pub target_capability: CapabilityId,
    pub max_target_units: u64,
    pub ttl_ms: u64,
}

// Reserve time for a delayed signed submission and for completion at source.
const EXTRA_MS: u64 = crate::REQUEST_TTL_MS + 15_000;
const MAX_REMOTE_MS: u64 = 300_000;

fn terminal(state: &TaskState) -> Option<&Receipt> {
    match state {
        TaskState::Succeeded { receipt } | TaskState::Failed { receipt } => Some(receipt),
        _ => None,
    }
}

async fn verified_receipt(
    bridge: &Bridge,
    task: &protocol::agentic::Task,
    executor: &str,
) -> Result<Receipt> {
    let receipt = terminal(&task.state).ok_or(Error::Conflict)?;
    let evidence = bridge.completion(&task.id).await?;
    if evidence.executor != executor
        || evidence.attempt != task.attempt
        || evidence.task_digest != state::agentic::ArchivedTask::try_from(task)?.task_digest
        || evidence.receipt_digest
            != protocol::digest(&serde_json::to_vec(receipt).map_err(Error::protocol)?)
    {
        return Err(Error::Conflict);
    }
    Ok(receipt.clone())
}

struct Transfer<'a> {
    route: &'a Route,
    target: Bridge,
    key: String,
    remote: TaskId,
    arguments: String,
}

impl Transfer<'_> {
    async fn receipt(&self) -> Result<Receipt> {
        // Ignore any response body from task_execute. Re-read the committed
        // destination and bind it to the exact operation and grant.
        let state = self.target.current().await?.0.state.ok_or(Error::Denied)?;
        let task = state
            .domain
            .agentic
            .tasks
            .get(&self.remote)
            .ok_or(Error::NotFound)?;
        if task.id != self.remote
            || task.key != self.key
            || task.actor != self.target.signer().to_string()
            || task.tool != self.route.target_tool
            || task.generation != self.route.target_generation
            || task.capability != self.route.target_capability
            || task.arguments_json != self.arguments
            || task.ttl_ms != self.route.ttl_ms
            || task.units > self.route.max_target_units
        {
            return Err(Error::Conflict);
        }
        verified_receipt(&self.target, task, &self.route.target.node_peer).await
    }

    async fn dispatch(
        &self,
        response: journal::journal::Response<Domains>,
        head: protocol::TrustCheckpoint,
        action: Governance<Domains>,
        expires: u64,
    ) -> Result<Receipt> {
        if expires.saturating_sub(now_ms()?) < self.route.ttl_ms + EXTRA_MS {
            return Err(Error::Timeout);
        }
        let committed = self.target.submit(response, head, action).await?;
        if committed["committed"] != true {
            return Err(Error::Denied);
        }
        self.target
            .call("task_execute", json!({"task":self.remote}))
            .await?;
        self.receipt().await
    }
}

/// No retry ever dispatches a second effect. A restarted running transfer
/// can only import the destination's final receipt or quarantine the attempt.
pub async fn delegate(route: Route, id: TaskId) -> Result<Value> {
    protocol::validate_digest(&id.0)?;
    if route.source.manifest.genesis_pin == route.target.manifest.genesis_pin
        || !(1..=MAX_REMOTE_MS).contains(&route.ttl_ms)
    {
        return Err(Error::Denied);
    }
    let source = Bridge::new(route.source.clone())?;
    let target = Bridge::new(route.target.clone())?;
    if source.signer() == target.signer() {
        return Err(Error::Denied);
    }
    config::private_dir(&route.data_dir)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(route.data_dir.join("delegation.lock"))?;
    lock.try_lock().map_err(Error::protocol)?;
    let key = binding_operation_id(&route.source.manifest.binding(), &id)?;
    let path = route.data_dir.join(format!("{key}.json"));
    let remote = task_id(&target.signer().to_string(), &key);
    let (response, head) = source.current().await?;
    let state = response.state.as_ref().ok_or(Error::Denied)?;
    let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
    if task.tool != route.source_tool
        || task.generation != route.source_generation
        || task.capability != route.source_capability
        || task.arguments_json.len() > 2048
        || serde_json::from_str::<Value>(&task.arguments_json)
            .map_err(Error::protocol)?
            .get(ARGUMENT_REFERENCE)
            .is_some()
    {
        return Err(Error::Denied);
    }
    let transfer = Transfer {
        route: &route,
        target,
        key,
        remote,
        arguments: task.arguments_json.clone(),
    };
    let attempt = if task.state == TaskState::Queued {
        task.attempt.checked_add(1).ok_or(Error::Capacity)?
    } else {
        task.attempt
    };
    let marker = json!({
        "source":route.source.manifest.application_pin()?, "task":id, "attempt":attempt,
        "executor":source.signer().to_string(), "operation":transfer.key,
        "target":route.target.manifest.application_pin()?, "remote_task":transfer.remote,
        "target_peer":route.target.node_peer, "target_tool":route.target_tool, "target_generation":route.target_generation,
        "target_capability":route.target_capability, "ttl_ms":route.ttl_ms, "max_target_units":route.max_target_units
    });
    let result = |receipt: &Receipt| json!({"transfer":marker,"receipt":receipt});
    let exists = path.try_exists()?;
    if exists && config::read_json::<Value>(&path)? != marker {
        return Err(Error::Conflict);
    }
    if exists && terminal(&task.state).is_some() {
        let receipt = verified_receipt(&source, task, &source.signer().to_string()).await?;
        return Ok(result(&receipt));
    }
    let outcome = match &task.state {
        TaskState::Running { lease } if exists && lease.executor == source.signer().to_string() => {
            transfer.receipt().await
        }
        TaskState::Queued | TaskState::Leased { .. } => {
            let lease_ms = route.ttl_ms + EXTRA_MS + 15_000;
            if task.expires_ms.saturating_sub(now_ms()?) < lease_ms {
                return Err(Error::Timeout);
            }
            let worker = source.signer();
            {
                let trust = source.trust_at(&head).await?;
                let directory = WorkerDirectory::new(state, &trust, now_ms()?, |d| &d.agentic)?;
                match &task.state {
                    TaskState::Queued if directory.discover(&id)?.contains(&worker) => {}
                    TaskState::Leased { lease } if lease.executor == worker.to_string() => {}
                    _ => return Err(Error::Denied),
                }
            }

            // Preflight a normal destination submission, including fixed arguments
            // and budget. Later sign against this very revision or fail closed.
            let (snapshot, checkpoint) = transfer.target.current().await?;
            let target_state = snapshot.state.as_ref().ok_or(Error::Denied)?;
            let jobs = &target_state.domain.agentic;
            let registered = jobs.tools.get(&route.target_tool).ok_or(Error::Denied)?;
            let tool = &registered.definition;
            if jobs.tasks.contains_key(&transfer.remote)
                || jobs.archived_tasks.contains_key(&transfer.remote)
                || registered.generation != route.target_generation
                || tool.units > route.max_target_units
                || tool.requires_approval
                || tool.executors.len() != 1
                || !tool.executors.contains(&route.target.node_peer)
            {
                return Err(Error::Denied);
            }
            let submit = Governance::Domain(
                Action::Submit {
                    key: transfer.key.clone(),
                    capability: route.target_capability.clone(),
                    tool: route.target_tool.clone(),
                    arguments_json: transfer.arguments.clone(),
                    ttl_ms: route.ttl_ms,
                }
                .into(),
            );
            {
                let trust = transfer.target.trust_at(&checkpoint).await?;
                let candidate = target_state.transition_cached(
                    &transfer.target.signer().to_string(),
                    target_state.revision,
                    now_ms()?,
                    submit.clone(),
                    &trust,
                    &mut None,
                )?;
                let directory =
                    WorkerDirectory::new(&candidate, &trust, now_ms()?, |d| &d.agentic)?;
                if directory.discover(&transfer.remote)?.is_empty() {
                    return Err(Error::Denied);
                }
            }
            if task.state == TaskState::Queued {
                source
                    .submit(
                        response,
                        head,
                        Governance::Domain(
                            Action::Claim {
                                task: id.clone(),
                                lease_ms,
                            }
                            .into(),
                        ),
                    )
                    .await?;
            }
            let (claimed, pin) = source.current().await?;
            let (start, expires) = {
                let trust = source.trust_at(&pin).await?;
                let state = claimed.state.as_ref().ok_or(Error::Denied)?;
                let directory = WorkerDirectory::new(state, &trust, now_ms()?, |d| &d.agentic)?;
                let target = &route.target.manifest.genesis_pin;
                let job = directory.export(&id, target)?;
                if job.operation != transfer.key
                    || job.arguments_json != transfer.arguments
                    || job.capability != route.source_capability
                    || job.tool != route.source_tool
                    || job.generation != route.source_generation
                    || job.lease.attempt != attempt
                    || job.lease.expires_ms.saturating_sub(now_ms()?) < route.ttl_ms + EXTRA_MS
                {
                    return Err(Error::Conflict);
                }
                (directory.start(&job, target, worker)?, job.lease.expires_ms)
            };
            if !exists {
                config::create_json(&path, &marker)?;
            }
            let started = source
                .submit(claimed, pin, Governance::Domain(start.into()))
                .await?;
            if started["committed"] != true {
                return Err(Error::Denied);
            }
            tokio::time::timeout(
                Duration::from_millis(route.ttl_ms + crate::REQUEST_TTL_MS),
                transfer.dispatch(snapshot, checkpoint, submit, expires),
            )
            .await
            .unwrap_or(Err(Error::Timeout))
        }
        _ => return Err(Error::Conflict),
    };
    match outcome {
        Ok(receipt) => {
            source
                .apply(Action::Complete {
                    task: id,
                    attempt,
                    receipt: receipt.clone(),
                })
                .await?;
            Ok(result(&receipt))
        }
        Err(_) => {
            source
                .apply(Action::Uncertain {
                    task: id,
                    attempt,
                    reason: format!(
                        "inspect destination task {} before resolving",
                        transfer.remote.0
                    ),
                })
                .await?;
            Err(Error::protocol(format!(
                "uncertain delegation to task {}",
                transfer.remote.0
            )))
        }
    }
}
