//! A replay can reconstruct full records from the signed command journal.
//! Only commitments and settlement data survive eviction from the active maps.
use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Failed,
    Cancelled,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivedTask {
    /// Rebuild a compact submission from its original input on retries.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub fixed_argument_names: BTreeSet<String>,
    pub submission_digest: String,
    pub task_digest: String,
    pub outcome: Outcome,
    pub owner: String,
    pub tool: ToolId,
    pub units: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchivedCapability {
    pub capability_digest: String,
    pub owner: String,
    pub used_calls: u64,
    pub used_units: u64,
}

fn commitment(record: impl Serialize) -> Result<String> {
    Ok(protocol::digest(
        &serde_json::to_vec(&record).map_err(Error::protocol)?,
    ))
}

fn submission_digest(
    capability: &CapabilityId,
    tool: &ToolId,
    arguments: &str,
    ttl: u64,
) -> Result<String> {
    commitment((capability, tool, arguments, ttl))
}

impl ArchivedTask {
    pub fn matches_submission(
        &self,
        capability: &CapabilityId,
        tool: &ToolId,
        arguments: &str,
        ttl: u64,
    ) -> Result<bool> {
        Ok(self.submission_digest == submission_digest(capability, tool, arguments, ttl)?)
    }
}

impl TryFrom<&Task> for ArchivedTask {
    type Error = Error;
    fn try_from(task: &Task) -> Result<Self> {
        let outcome = match task.state {
            TaskState::Succeeded { .. } => Outcome::Succeeded,
            TaskState::Failed { .. } => Outcome::Failed,
            TaskState::Cancelled => Outcome::Cancelled,
            TaskState::Expired => Outcome::Expired,
            _ => return Err(Error::Conflict),
        };
        // Ordinary task and grant archives retain their original encoding.
        // Only a compact task needs its predicate keys for a later retry.
        let fixed_argument_names = if task.arguments_json.contains(ARGUMENT_REFERENCE) {
            let args = json(&task.arguments_json)?;
            args.as_object()
                .filter(|args| args.contains_key(ARGUMENT_REFERENCE))
                .into_iter()
                .flat_map(|args| args.keys())
                .filter(|key| key.as_str() != ARGUMENT_REFERENCE)
                .cloned()
                .collect()
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            fixed_argument_names,
            submission_digest: submission_digest(
                &task.capability,
                &task.tool,
                &task.arguments_json,
                task.ttl_ms,
            )?,
            task_digest: commitment(task)?,
            owner: task.owner.clone(),
            tool: task.tool.clone(),
            units: task.units,
            outcome,
        })
    }
}

impl TryFrom<&Capability> for ArchivedCapability {
    type Error = Error;
    fn try_from(capability: &Capability) -> Result<Self> {
        if capability.reserved_calls != 0 || capability.reserved_units != 0 {
            return Err(Error::Conflict);
        }
        Ok(Self {
            capability_digest: commitment(capability)?,
            owner: capability.owner.clone(),
            used_calls: capability.used_calls,
            used_units: capability.used_units,
        })
    }
}

// Derived indices are deliberately excluded from snapshots. Always rebuild
// from the committed records, including when loading a transferred snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Deadlines {
    pub grants: BTreeSet<(u64, CapabilityId)>,
    pub tasks: BTreeSet<(u64, TaskId)>,
    pub terminal: BTreeSet<(u64, TaskId)>,
}

impl Deadlines {
    fn schedule(&mut self, task: &Task) -> Option<(&mut BTreeSet<(u64, TaskId)>, u64)> {
        match &task.state {
            TaskState::Queued | TaskState::AwaitingApproval => {
                Some((&mut self.tasks, task.expires_ms))
            }
            TaskState::Leased { lease } | TaskState::Running { lease } => {
                Some((&mut self.tasks, lease.expires_ms))
            }
            TaskState::Uncertain { .. } => None,
            _ => Some((&mut self.terminal, task.expires_ms)),
        }
    }

    pub(super) fn insert(&mut self, task: &Task) {
        if let Some((queue, when)) = self.schedule(task) {
            queue.insert((when, task.id.clone()));
        }
    }

    pub(super) fn remove(&mut self, task: &Task) {
        if let Some((queue, when)) = self.schedule(task) {
            queue.remove(&(when, task.id.clone()));
        }
    }
}

impl<'de> Deserialize<'de> for AgenticState {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Records {
            tools: BTreeMap<ToolId, RegisteredTool>,
            capabilities: BTreeMap<CapabilityId, Capability>,
            tasks: BTreeMap<TaskId, Task>,
            #[serde(default)]
            archived_tasks: BTreeMap<TaskId, ArchivedTask>,
            #[serde(default)]
            archived_capabilities: BTreeMap<CapabilityId, ArchivedCapability>,
        }
        let records = Records::deserialize(deserializer)?;
        let mut deadlines = Deadlines::default();
        for task in records.tasks.values() {
            deadlines.insert(task);
        }
        for (id, capability) in &records.capabilities {
            deadlines.grants.insert((capability.expires_ms, id.clone()));
        }
        Ok(Self {
            tools: records.tools,
            capabilities: records.capabilities,
            tasks: records.tasks,
            archived_tasks: records.archived_tasks,
            archived_capabilities: records.archived_capabilities,
            deadlines,
        })
    }
}

impl AgenticState {
    pub(super) fn archive_first(&mut self) -> Result<()> {
        let (_, id) = self.deadlines.terminal.first().ok_or(Error::Capacity)?;
        let task = self.tasks.get(id).ok_or(Error::NotFound)?;
        let record = ArchivedTask::try_from(task)?;
        self.archived_tasks.insert(id.clone(), record);
        self.tasks.remove(id);
        self.deadlines.terminal.pop_first();
        Ok(())
    }

    pub(super) fn tick(&mut self, now: u64) -> Result<()> {
        // Leases end no later than their task, and tasks end no later
        // than their grant. Release reservations before closing grants.
        while let Some((_, id)) = self.deadlines.tasks.first().filter(|(at, _)| *at <= now) {
            let task = self.tasks.get_mut(id).ok_or(Error::NotFound)?;
            task.state = match &task.state {
                TaskState::Running { lease } => TaskState::Uncertain {
                    lease: lease.clone(),
                    reason: "execution lease expired".into(),
                },
                TaskState::Leased { .. } if now < task.expires_ms => TaskState::Queued,
                TaskState::AwaitingApproval | TaskState::Queued | TaskState::Leased { .. } => {
                    release(
                        self.capabilities
                            .get_mut(&task.capability)
                            .ok_or(Error::NotFound)?,
                        task.units,
                    )?;
                    TaskState::Expired
                }
                _ => return Err(Error::Conflict),
            };
            self.deadlines.tasks.pop_first();
            self.deadlines.insert(task);
        }
        while self
            .deadlines
            .terminal
            .first()
            .is_some_and(|(at, _)| *at <= now)
        {
            self.archive_first()?;
        }
        while let Some((_, id)) = self.deadlines.grants.first().filter(|(at, _)| *at <= now) {
            let grant = self.capabilities.get(id).ok_or(Error::NotFound)?;
            self.archived_capabilities
                .insert(id.clone(), ArchivedCapability::try_from(grant)?);
            self.capabilities.remove(id);
            self.deadlines.grants.pop_first();
        }
        Ok(())
    }
}
