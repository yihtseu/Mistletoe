//! A signed voter projection. Count only executor-authored completions.
//! Owner-recorded results have no executor receipt and remain separate.
use crate::{Domains, Error, Result, domains::DomainsAction, server::Runtime};
use journal::journal::{SignedCommand, TrustedCommand};
use protocol::{
    agentic::{Action, Resolution, TaskId, TaskState, ToolId},
    research::VerificationStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::agentic::{ArchivedTask, Outcome};
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
struct Totals {
    success_basis_points: Option<u64>,
    succeeded: u64,
    failed: u64,
    #[serde(serialize_with = "decimal")]
    succeeded_units: u128,
    #[serde(serialize_with = "decimal")]
    failed_units: u128,
    uncertain: u64,
    running: u64,
    leased: u64,
    verdicts: Verdicts,
}

fn decimal<S: serde::Serializer>(n: &u128, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    serializer.collect_str(n)
}

#[derive(Default, Serialize)]
struct Verdicts {
    verified: u64,
    failed: u64,
    uncertain: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    report: Value,
    #[serde(with = "protocol::base64_pad")]
    key: Vec<u8>,
    #[serde(with = "protocol::base64_pad")]
    signature: Vec<u8>,
}

fn bytes(report: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(&("mistletoe/contributions/v1", report)).map_err(Error::protocol)
}

/// Verify an exported response against an independently trusted node and
/// application pin. A challenge proves freshness only when chosen by the reader.
pub fn verify(value: &Value, node: &str, pin: &str, challenge: &str) -> Result<()> {
    let report = verified_report(value, node, pin, challenge)?;
    if !report["executors"].is_object() {
        return Err(Error::Denied);
    }
    Ok(())
}

fn verified_report(value: &Value, node: &str, pin: &str, challenge: &str) -> Result<Value> {
    let signed: Signed = serde_json::from_value(value.clone()).map_err(Error::protocol)?;
    identity::verify_device_signature(
        node,
        &signed.key,
        &bytes(&signed.report)?,
        &signed.signature,
    )?;
    if signed.report["challenge"] != challenge || signed.report["application_pin"] != pin {
        return Err(Error::Conflict);
    }
    Ok(signed.report)
}

pub(crate) fn query_schema() -> Value {
    json!({"type":"object","properties":{"challenge":{"type":"string"},"task":{"type":"string"}},"required":["challenge"],"additionalProperties":false})
}

/// Stable task and receipt commitments, plus the observed revision and challenge.
/// The latter can differ between reads of the same task.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    pub task: TaskId,
    pub attempt: u64,
    pub executor: String,
    pub owner: String,
    pub tool: ToolId,
    pub units: u64,
    pub succeeded: bool,
    pub receipt_digest: String,
    pub task_digest: String,
    pub application_pin: String,
    pub revision: u64,
    pub state_hash: String,
    pub challenge: String,
}

/// Verify voter attestation, scope, freshness challenge and requested task.
pub fn verify_completion(
    value: &Value,
    node: &str,
    pin: &str,
    challenge: &str,
    task: &TaskId,
) -> Result<Completion> {
    let evidence: Completion =
        serde_json::from_value(verified_report(value, node, pin, challenge)?)
            .map_err(Error::protocol)?;
    if evidence.task != *task || evidence.attempt == 0 {
        return Err(Error::Conflict);
    }
    for digest in [
        &task.0,
        &evidence.task_digest,
        &evidence.receipt_digest,
        &evidence.state_hash,
    ] {
        protocol::validate_digest(digest)?;
    }
    evidence
        .executor
        .parse::<identity::PeerId>()
        .map_err(Error::protocol)?;
    Ok(evidence)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Lookup {
    pub task: TaskId,
}

impl crate::bridge::Bridge {
    /// Retrieve the voter's verified evidence for a direct executor completion.
    pub async fn completion(&self, task: &TaskId) -> Result<Completion> {
        let response = self.call("completion", json!({"task":task})).await?;
        serde_json::from_value(response["report"].clone()).map_err(Error::protocol)
    }
}

pub(crate) async fn report(
    runtime: &Runtime,
    actor: identity::PeerId,
    input: Value,
) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Query {
        challenge: String,
        task: Option<TaskId>,
    }
    let Query { challenge, task } = serde_json::from_value(input).map_err(Error::protocol)?;
    uuid::Uuid::parse_str(&challenge).map_err(Error::protocol)?;
    if let Some(id) = &task {
        protocol::validate_digest(&id.0)?;
    }
    // Each audit is bounded by MAX_RAFT_SNAPSHOT. Limit concurrent reads too,
    // including a cancelled HTTP request whose blocking job is still running.
    let slot = runtime
        .report_slot
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Capacity)?;
    let state = runtime.current_state(actor).await?;
    let cluster = runtime.federation.cluster().ok_or(Error::Denied)?;
    let commands = cluster.store.committed_commands(state.revision).await?;
    let pin = cluster.cluster.clone();
    let key = runtime.key.clone();
    let namespace = runtime.config.manifest.genesis.namespace.clone();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let report = match task {
            Some(id) => serde_json::to_value(completion_at(
                &state, commands, &namespace, &pin, challenge, id,
            )?)
            .map_err(Error::protocol)?,
            None => project(&state, commands, &pin, &challenge)?,
        };
        serde_json::to_value(Signed {
            signature: key.sign(&bytes(&report)?)?,
            key: key.public_key().to_bytes(),
            report,
        })
        .map_err(Error::protocol)
    })
    .await
    .map_err(Error::protocol)?
}

fn completion_at(
    state: &state::State<Domains>,
    commands: Vec<SignedCommand>,
    namespace: &protocol::Namespace,
    pin: &str,
    challenge: String,
    id: TaskId,
) -> Result<Completion> {
    let tasks = &state.domain.agentic;
    let live = tasks.tasks.get(&id);
    let record = match (live, tasks.archived_tasks.get(&id)) {
        (Some(task), None) => ArchivedTask::try_from(task)?,
        (None, Some(record)) => record.clone(),
        (None, None) => return Err(Error::NotFound),
        _ => return Err(Error::Conflict),
    };
    let succeeded = match record.outcome {
        Outcome::Succeeded => true,
        Outcome::Failed => false,
        _ => return Err(Error::Denied),
    };
    for signed in commands.into_iter().rev() {
        let candidate: TrustedCommand<Domains> =
            serde_json::from_slice(&signed.payload).map_err(Error::protocol)?;
        let state::governance::Action::Domain(DomainsAction::Agentic(Action::Complete {
            task,
            ..
        })) = candidate.command.action
        else {
            continue;
        };
        if task != id {
            continue;
        }
        let (executor, bound) = signed.verify_with_namespace::<Domains>(namespace)?;
        let state::governance::Action::Domain(DomainsAction::Agentic(Action::Complete {
            task,
            attempt,
            receipt,
        })) = bound.command.action
        else {
            return Err(Error::Denied);
        };
        if task != id || bound.genesis != pin || receipt.is_error == succeeded {
            return Err(Error::Conflict);
        }
        if let Some(current) = live {
            let stored = match &current.state {
                TaskState::Succeeded { receipt } | TaskState::Failed { receipt } => receipt,
                _ => return Err(Error::Conflict),
            };
            if current.attempt != attempt || stored != &receipt {
                return Err(Error::Conflict);
            }
        }
        return Ok(Completion {
            task,
            attempt,
            executor,
            owner: record.owner,
            tool: record.tool,
            units: record.units,
            succeeded,
            receipt_digest: protocol::digest(
                &serde_json::to_vec(&receipt).map_err(Error::protocol)?,
            ),
            task_digest: record.task_digest,
            application_pin: pin.to_owned(),
            revision: state.revision,
            state_hash: protocol::digest(&serde_json::to_vec(state).map_err(Error::protocol)?),
            challenge,
        });
    }
    // A result entered via Resolve is not an executor-signed completion.
    Err(Error::Denied)
}

fn project(
    state: &state::State<Domains>,
    commands: Vec<SignedCommand>,
    pin: &str,
    challenge: &str,
) -> Result<Value> {
    // The store verifies signatures and transitions before accepting a command,
    // and replays the full audit on recovery. Only successful Complete actions
    // retain the signer of a terminal task after archival.
    let mut completed = BTreeMap::new();
    for signed in commands {
        let bound: TrustedCommand<Domains> =
            serde_json::from_slice(&signed.payload).map_err(Error::protocol)?;
        if bound.genesis != pin {
            return Err(Error::Denied);
        }
        let state::governance::Action::Domain(DomainsAction::Agentic(action)) =
            bound.command.action
        else {
            continue;
        };
        let (task, executor, receipt) = match action {
            Action::Complete { task, receipt, .. } => {
                let executor = identity::PublicKey::from_bytes(&signed.public_key)?
                    .to_peer_id()
                    .to_string();
                (task, Some(executor), receipt)
            }
            Action::Resolve {
                task,
                outcome: Resolution::Record { receipt },
            } => (task, None, receipt),
            _ => continue,
        };
        if completed
            .insert(task, (executor, receipt.is_error))
            .is_some()
        {
            return Err(Error::Conflict);
        }
    }
    let tasks = &state.domain.agentic;
    let mut executors: BTreeMap<String, Totals> = BTreeMap::new();
    let mut owner_recorded = Totals::default();
    let mut settle = |id: &protocol::agentic::TaskId, failed: bool, units: u64| -> Result<()> {
        let totals = match completed.remove(id) {
            Some((Some(executor), error)) if error == failed => {
                executors.entry(executor).or_default()
            }
            Some((None, error)) if error == failed => &mut owner_recorded,
            _ => return Err(Error::Conflict),
        };
        if failed {
            totals.failed += 1;
            totals.failed_units += u128::from(units);
        } else {
            totals.succeeded += 1;
            totals.succeeded_units += u128::from(units);
        }
        Ok(())
    };
    for (id, task) in &tasks.archived_tasks {
        match task.outcome {
            Outcome::Succeeded => settle(id, false, task.units)?,
            Outcome::Failed => settle(id, true, task.units)?,
            Outcome::Expired | Outcome::Cancelled => {}
        }
    }
    for (id, task) in &tasks.tasks {
        if tasks.archived_tasks.contains_key(id) {
            return Err(Error::Conflict);
        }
        match task.state {
            TaskState::Succeeded { .. } => settle(id, false, task.units)?,
            TaskState::Failed { .. } => settle(id, true, task.units)?,
            _ => {}
        }
    }
    if !completed.is_empty() {
        return Err(Error::Conflict);
    }
    for task in tasks.tasks.values() {
        match &task.state {
            TaskState::Leased { lease } => {
                executors.entry(lease.executor.clone()).or_default().leased += 1
            }
            TaskState::Running { lease } => {
                executors.entry(lease.executor.clone()).or_default().running += 1
            }
            TaskState::Uncertain { lease, .. } => {
                executors
                    .entry(lease.executor.clone())
                    .or_default()
                    .uncertain += 1
            }
            _ => {}
        }
    }
    for (id, artifact) in &state.domain.research.artifacts {
        for (verifier, receipt) in &artifact.receipts {
            receipt.validate()?;
            if &receipt.artifact_id != id || &receipt.verifier_profile.verifier_id != verifier {
                return Err(Error::Conflict);
            }
            let key = identity::PublicKey::from_bytes(&receipt.executor_public_key)?;
            let payload =
                receipt.signing_bytes(&state.core.identity, &artifact.artifact.content_digest)?;
            if !key.verify(&payload, &receipt.executor_signature) {
                return Err(Error::Denied);
            }
            let counts = &mut executors
                .entry(key.to_peer_id().to_string())
                .or_default()
                .verdicts;
            match receipt.status {
                VerificationStatus::Verified => counts.verified += 1,
                VerificationStatus::Failed => counts.failed += 1,
                VerificationStatus::Uncertain => counts.uncertain += 1,
            }
        }
    }
    for totals in executors.values_mut() {
        totals.success_basis_points =
            (totals.succeeded * 10_000).checked_div(totals.succeeded + totals.failed);
    }
    Ok(json!({
        "challenge": challenge, "application_pin": pin, "revision":state.revision,
        "state_hash": protocol::digest(&serde_json::to_vec(state).map_err(Error::protocol)?),
        "executors": executors, "owner_recorded":owner_recorded,
    }))
}
