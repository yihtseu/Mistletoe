//! Export only a claimed task to a worker. The source federation retains the
//! grant, budget and lease. Transport authenticates the envelope; effects must
//! wait for a successful Start commit signed by the assigned worker.
use crate::{Domain, Error, Result, TrustState};
use identity::PeerId;
use protocol::{
    TrustBusinessBinding,
    agentic::{
        Action, CapabilityId, Lease, MAX_JSON_BYTES, MAX_LEASE_MS, Task, TaskId, TaskState, Tool,
        ToolId,
    },
    digest, validate_digest, validate_identifier,
};
use serde::{Deserialize, Serialize};
use state::{
    Context, State,
    agentic::{AgenticState, active},
    governance::CoreState,
};

/// Logical operation, independent of the lease attempt and destination.
/// Valid inputs are fixed-width lowercase SHA-256 digests.
pub fn operation_id(source: &str, authority: &str, task: &TaskId) -> String {
    digest(format!("mistletoe/operation/v1\0{source}\0{authority}\0{}", task.0).as_bytes())
}

fn authority_id(binding: &TrustBusinessBinding) -> Result<String> {
    Ok(digest(
        &serde_json::to_vec(binding).map_err(Error::protocol)?,
    ))
}

pub fn binding_operation_id(binding: &TrustBusinessBinding, task: &TaskId) -> Result<String> {
    Ok(operation_id(
        &binding.genesis,
        &authority_id(binding)?,
        task,
    ))
}

/// A single invocation. The capability ID is a reference, never a bearer token.
/// Service credentials are resolved by the worker from its own configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortableTask {
    pub source: String,
    pub target: String,
    pub authority: String,
    pub operation: String,
    pub task: TaskId,
    pub capability: CapabilityId,
    pub tool: ToolId,
    pub service: String,
    pub name: String,
    pub arguments_json: String,
    pub generation: u64,
    pub units: u64,
    pub lease: Lease,
}

impl PortableTask {
    /// Wire checks only. A valid request can still have been cancelled or revoked.
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        for value in [&self.source, &self.target, &self.authority, &self.task.0] {
            validate_digest(value)?;
        }
        for value in [&self.capability.0, &self.tool.0, &self.service, &self.name] {
            validate_identifier(value)?;
        }
        if self.arguments_json.len() > MAX_JSON_BYTES {
            return Err(Error::Capacity);
        }
        if self.operation != operation_id(&self.source, &self.authority, &self.task)
            || self.generation == 0
            || self.units == 0
            || self.lease.attempt == 0
            || self.lease.executor.parse::<PeerId>().is_err()
            || !(1..=MAX_LEASE_MS).contains(&self.lease.expires_ms.saturating_sub(now_ms))
            || !serde_json::from_str::<serde_json::Value>(&self.arguments_json)
                .map_err(Error::protocol)?
                .is_object()
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

/// Short-lived view of a committed source snapshot and fresh identity projection.
/// Rebuild after a claim, tick, revocation or other change. Discovery reports
/// eligible workers, without asserting network liveness.
pub struct WorkerDirectory<'a, D: Domain> {
    state: &'a State<D>,
    jobs: &'a AgenticState,
    trust: &'a TrustState,
    core: CoreState,
    now_ms: u64,
}

impl<'a, D: Domain> WorkerDirectory<'a, D> {
    /// Select the agentic component with `|domain| domain` for Agentic or
    /// `|domain| &domain.agentic` for a combined application.
    pub fn new(
        state: &'a State<D>,
        trust: &'a TrustState,
        now_ms: u64,
        select: fn(&D::State) -> &AgenticState,
    ) -> Result<Self> {
        if now_ms < state.clock_ms {
            return Err(Error::Denied);
        }
        Ok(Self {
            state,
            jobs: select(&state.domain),
            trust,
            core: state.identity_core(trust)?,
            now_ms,
        })
    }

    fn lookup(&self, id: &TaskId) -> Result<(&Task, &Tool)> {
        let task = self.jobs.tasks.get(id).ok_or(Error::NotFound)?;
        let ctx = Context {
            actor: &task.actor,
            now_ms: self.now_ms,
            revision: self.core.revision,
            core: self.core.view(),
            approved: false,
        };
        let tool = active(self.jobs, task, &ctx)?;
        Ok((task, &tool.definition))
    }

    /// Candidates are bounded by the tool's executor allowlist. Reassignment
    /// follows Tick, which requeues expired leases and quarantines running work.
    pub fn discover(&self, id: &TaskId) -> Result<Vec<PeerId>> {
        let (task, tool) = self.lookup(id)?;
        if task.state != TaskState::Queued {
            return Err(Error::Conflict);
        }
        tool.executors
            .iter()
            .filter(|peer| self.state.can_write(peer, self.trust))
            .map(|peer| peer.parse().map_err(Error::protocol))
            .collect()
    }

    /// Export only after the worker has committed Claim in the source domain.
    pub fn export(&self, id: &TaskId, target: &str) -> Result<PortableTask> {
        let (task, tool) = self.lookup(id)?;
        let TaskState::Leased { lease } = &task.state else {
            return Err(Error::Conflict);
        };
        if !tool.executors.contains(&lease.executor)
            || !self.state.can_write(&lease.executor, self.trust)
        {
            return Err(Error::Denied);
        }
        let binding = &self.core.identity;
        let authority = authority_id(binding)?;
        let job = PortableTask {
            source: binding.genesis.clone(),
            target: target.to_owned(),
            operation: operation_id(&binding.genesis, &authority, id),
            authority,
            task: id.clone(),
            tool: task.tool.clone(),
            capability: task.capability.clone(),
            generation: task.generation,
            service: tool.service.clone(),
            name: tool.name.clone(),
            arguments_json: task.arguments_json.clone(),
            units: task.units,
            lease: lease.clone(),
        };
        job.validate(self.now_ms)?;
        Ok(job)
    }

    /// Recheck against the source before starting. Bind the authenticated
    /// worker and locally pinned destination, never values supplied by the job.
    /// The worker must commit the returned action before invoking the tool.
    pub fn start(&self, job: &PortableTask, target: &str, worker: PeerId) -> Result<Action> {
        if job.lease.executor != worker.to_string() || &self.export(&job.task, target)? != job {
            return Err(Error::Denied);
        }
        Ok(Action::Start {
            task: job.task.clone(),
            attempt: job.lease.attempt,
        })
    }
}
