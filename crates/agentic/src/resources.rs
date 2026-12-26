//! Local limits restrict new work only. They confer no federation permissions.
use crate::{
    Domains, Error, Result,
    adaptive::{
        Function::{self, *},
        Planner, Sample, Units,
    },
    server::Runtime,
};
use protocol::agentic::{TaskState, ToolId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const WORKERS: usize = 16;
const MAX_REQUESTS: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub owner_limits: Units,
    pub verification_tools: BTreeSet<ToolId>,
    pub heartbeat_file: Option<PathBuf>,
    pub max_age_ms: u64,
}

fn ceilings() -> Units {
    [
        (Execution, WORKERS as u64),
        (Verification, WORKERS as u64),
        (Gateway, MAX_REQUESTS as u64),
        (Storage, MAX_REQUESTS as u64),
        (Consensus, 1),
    ]
    .into()
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            owner_limits: ceilings(),
            verification_tools: Default::default(),
            heartbeat_file: None,
            max_age_ms: 15_000,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Heartbeat {
    observed_ms: u64,
    healthy: bool,
    capacity: Units,
}

impl Policy {
    pub(crate) fn function(&self, tool: &ToolId) -> Function {
        if self.verification_tools.contains(tool) {
            Verification
        } else {
            Execution
        }
    }

    pub(crate) async fn sample(&self) -> Sample {
        let mut sample = Sample {
            owner_limits: self.owner_limits.clone(),
            capacity: ceilings(),
            healthy: true,
            ..Default::default()
        };
        if let Some(path) = self.heartbeat_file.clone() {
            let reading = tokio::task::spawn_blocking(move || -> Option<Heartbeat> {
                let file = std::fs::File::open(path).ok()?;
                if !file.metadata().ok()?.is_file() {
                    return None;
                }
                let mut bytes = Vec::new();
                file.take(4097).read_to_end(&mut bytes).ok()?;
                if bytes.len() > 4096 {
                    return None;
                }
                serde_json::from_slice(&bytes).ok()
            })
            .await
            .ok()
            .flatten();
            sample.healthy = false;
            if let Some(reading) = reading {
                sample.healthy = reading.healthy
                    && journal::journal::now_ms()
                        .ok()
                        .and_then(|now| now.checked_sub(reading.observed_ms))
                        .is_some_and(|age| age <= self.max_age_ms);
                for (function, limit) in &mut sample.capacity {
                    if *function != Consensus {
                        *limit = (*limit)
                            .min(reading.capacity.get(function).copied().unwrap_or_default());
                    }
                }
            }
        }
        sample
    }
}

// Serialize check + reservation. Dropping a permit on cancellation, error or
// normal completion releases its slot without requiring an asynchronous cleanup.
pub(crate) struct Admission(Mutex<BTreeMap<Function, Arc<Semaphore>>>);

impl Default for Admission {
    fn default() -> Self {
        Self(Mutex::new(
            Function::ALL
                .into_iter()
                .map(|f| (f, Arc::new(Semaphore::new(MAX_REQUESTS))))
                .collect(),
        ))
    }
}

impl Sample {
    // Call only after checking permission for the requested operation.
    pub(crate) fn check_request(&mut self, function: Function) -> Result<()> {
        self.authorized.insert(function);
        let occupied = self.in_flight.get(&function).copied().unwrap_or_default();
        self.demand.insert(function, occupied.saturating_add(1));
        if Planner::new(1).update(self)[&function].available == 0 {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

impl Admission {
    fn occupied(slots: &BTreeMap<Function, Arc<Semaphore>>) -> Units {
        slots
            .iter()
            .map(|(&f, s)| (f, (MAX_REQUESTS - s.available_permits()) as u64))
            .collect()
    }

    pub(crate) fn reserve(
        &self,
        mut sample: Sample,
        function: Function,
    ) -> Result<OwnedSemaphorePermit> {
        let slots = self.0.lock().map_err(|_| Error::Capacity)?;
        sample.in_flight = Self::occupied(&slots);
        sample.check_request(function)?;
        slots[&function]
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Capacity)
    }
}

impl Runtime {
    pub(crate) async fn reserve(&self, function: Function) -> Result<OwnedSemaphorePermit> {
        self.resources
            .reserve(self.config.resources.sample().await, function)
    }

    pub(crate) async fn capacity_report(&self, state: &state::State<Domains>) -> Result<Value> {
        let peer = self.key.peer_id().to_string();
        let policy = &self.config.resources;
        let mut sample = policy.sample().await;
        sample.in_flight =
            Admission::occupied(&*self.resources.0.lock().map_err(|_| Error::Capacity)?);
        sample.demand = sample.in_flight.clone();
        // The listening service provides ingress and local argument persistence.
        for f in [Gateway, Storage] {
            sample.authorized.insert(f);
            sample.demand.insert(f, sample.capacity[&f]);
        }
        let voting = self
            .federation
            .cluster()
            .ok_or(Error::Denied)?
            .voters()
            .values()
            .any(|p| p.peer == peer);
        if state
            .core
            .consensus_members
            .values()
            .any(|p| p.peer == peer)
        {
            sample.authorized.insert(Consensus);
            sample.demand.insert(Consensus, 1);
        }
        let domain = &state.domain.agentic;
        let trust = self.federation.trust_view().state()?;
        let mut tools = BTreeMap::new();
        if ["write", "admin"].iter().any(|permission| {
            trust.permits(
                &peer,
                &self.config.manifest.audience,
                crate::SERVICE,
                permission,
            )
        }) {
            for (id, registered) in &domain.tools {
                let tool = &registered.definition;
                if tool.enabled
                    && tool.executors.contains(&peer)
                    && self
                        .config
                        .upstreams
                        .get(&tool.service)
                        .is_some_and(|up| up.tools.contains_key(&tool.name))
                {
                    let function = policy.function(id);
                    sample.authorized.insert(function);
                    tools.insert(id, function);
                }
            }
        }
        for task in domain.tasks.values() {
            if matches!(task.state, TaskState::Queued)
                && let Some(&function) = tools.get(&task.tool)
            {
                *sample.demand.entry(function).or_default() += 1;
            }
        }
        let plan = Planner::new(1).update(&sample);
        Ok(
            json!({"peer":peer,"revision":state.revision,"voting":voting,
            "shared_worker_slots":self.permits.available_permits(),"healthy":sample.healthy,"in_flight":sample.in_flight,"plan":plan,"tools":tools}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_limits_release_on_drop_and_cannot_grant_votes() -> Result<()> {
        let admission = Admission::default();
        let mut sample = Policy::default().sample().await;
        sample.owner_limits.insert(Execution, 1);
        let held = admission.reserve(sample.clone(), Execution)?;
        assert!(admission.reserve(sample.clone(), Execution).is_err());
        assert!(admission.reserve(sample.clone(), Verification).is_ok());
        assert!(admission.reserve(sample.clone(), Consensus).is_err());
        drop(held);
        assert!(admission.reserve(sample, Execution).is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn configured_telemetry_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("live");
        let policy = Policy {
            heartbeat_file: Some(file.clone()),
            ..Default::default()
        };
        assert!(!policy.sample().await.healthy);
        for value in [
            json!({}),
            json!({"observed_ms":0,"healthy":true,"capacity":{}}),
            json!({"observed_ms":u64::MAX,"healthy":true,"capacity":{}}),
        ] {
            crate::config::atomic_json(&file, &value)?;
            assert!(!policy.sample().await.healthy);
        }
        Ok(())
    }
}
