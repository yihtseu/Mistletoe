//! Deterministic capability authorization and leased off-chain tool execution.
use crate::{Context, Domain, Error, Result};
pub use protocol::agentic::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Agentic;
mod archive;
pub use archive::{ArchivedCapability, ArchivedTask, Outcome};

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct AgenticState {
    pub tools: BTreeMap<ToolId, RegisteredTool>,
    pub capabilities: BTreeMap<CapabilityId, Capability>,
    pub tasks: BTreeMap<TaskId, Task>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub archived_tasks: BTreeMap<TaskId, ArchivedTask>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub archived_capabilities: BTreeMap<CapabilityId, ArchivedCapability>,
    #[serde(skip)]
    deadlines: archive::Deadlines,
}

fn json(value: &str) -> Result<serde_json::Value> {
    if value.len() > MAX_JSON_BYTES {
        return Err(Error::Capacity);
    }
    serde_json::from_str(value).map_err(Error::protocol)
}
fn receipt(value: &Receipt) -> Result<()> {
    json(&value.output_json).map(|_| ())
}
fn principal(ctx: &Context<'_>, peer: &str) -> Result<()> {
    if ctx.core.members.values().any(|member| member.owns(peer)) {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}
fn owner(ctx: &Context<'_>, expected: &str) -> Result<()> {
    if ctx.member()?.0 == expected {
        Ok(())
    } else {
        Err(Error::Denied)
    }
}
fn reserve(capability: &mut Capability, units: u64) -> Result<()> {
    let calls = capability
        .reserved_calls
        .checked_add(1)
        .ok_or(Error::Capacity)?;
    let reserved = capability
        .reserved_units
        .checked_add(units)
        .ok_or(Error::Capacity)?;
    if capability
        .used_calls
        .checked_add(calls)
        .is_none_or(|value| value > capability.grant.max_calls)
        || capability
            .used_units
            .checked_add(reserved)
            .is_none_or(|value| value > capability.grant.max_units)
    {
        return Err(Error::Denied);
    }
    capability.reserved_calls = calls;
    capability.reserved_units = reserved;
    Ok(())
}
fn release(capability: &mut Capability, units: u64) -> Result<()> {
    capability.reserved_calls = capability
        .reserved_calls
        .checked_sub(1)
        .ok_or(Error::Denied)?;
    capability.reserved_units = capability
        .reserved_units
        .checked_sub(units)
        .ok_or(Error::Denied)?;
    Ok(())
}
/// Check current grant, membership, generation and expiry before returning the tool.
pub fn active<'a>(
    state: &'a AgenticState,
    task: &Task,
    ctx: &Context<'_>,
) -> Result<&'a RegisteredTool> {
    let grant = state
        .capabilities
        .get(&task.capability)
        .ok_or(Error::NotFound)?;
    let tool = state.tools.get(&task.tool).ok_or(Error::NotFound)?;
    if grant.revoked
        || ctx.now_ms >= grant.expires_ms
        || ctx.now_ms >= task.expires_ms
        || !ctx.core.members.contains_key(&grant.owner)
        || principal(ctx, &grant.grant.agent).is_err()
        || !tool.definition.enabled
        || !tool.definition.allowed_owners.contains(&grant.owner)
        || tool.generation != task.generation
    {
        return Err(Error::Denied);
    }
    Ok(tool)
}
fn leased(task: &Task, ctx: &Context<'_>, attempt: u64, running: bool) -> Result<Lease> {
    let lease = match &task.state {
        TaskState::Leased { lease } if !running => lease,
        TaskState::Running { lease } if running => lease,
        _ => return Err(Error::Conflict),
    };
    if lease.executor != ctx.actor || lease.attempt != attempt || ctx.now_ms >= lease.expires_ms {
        return Err(Error::Denied);
    }
    Ok(lease.clone())
}
fn finished(value: Receipt) -> Result<TaskState> {
    receipt(&value)?;
    Ok(if value.is_error {
        TaskState::Failed { receipt: value }
    } else {
        TaskState::Succeeded { receipt: value }
    })
}

impl archive::Deadlines {
    fn change(&mut self, task: &mut Task, next: TaskState) {
        self.remove(task);
        task.state = next;
        self.insert(task);
    }
}
impl Domain for Agentic {
    type State = AgenticState;
    type Action = Action;
    fn transition(state: &mut AgenticState, ctx: &Context<'_>, action: Action) -> Result<()> {
        match action {
            Action::RegisterTool { tool } => {
                if !ctx.core.admins.contains(ctx.actor) {
                    return Err(Error::Denied);
                }
                protocol::validate_identifier(&tool.id.0)?;
                protocol::validate_identifier(&tool.service)?;
                protocol::validate_identifier(&tool.name)?;
                if tool.units == 0
                    || tool.executors.is_empty()
                    || tool.allowed_owners.is_empty()
                    || tool.executors.len() > MAX_TOOLS
                    || tool.description.len() > MAX_JSON_BYTES
                    || !tool.input_schema.is_object()
                    || serde_json::to_vec(&tool.input_schema)
                        .map_err(Error::protocol)?
                        .len()
                        > MAX_JSON_BYTES
                {
                    return Err(Error::Denied);
                }
                for executor in &tool.executors {
                    principal(ctx, executor)?;
                }
                for member in &tool.allowed_owners {
                    if !ctx.core.members.contains_key(member) {
                        return Err(Error::Denied);
                    }
                }
                if !state.tools.contains_key(&tool.id) && state.tools.len() >= MAX_TOOLS {
                    return Err(Error::Capacity);
                }
                state.tools.insert(
                    tool.id.clone(),
                    RegisteredTool {
                        definition: tool,
                        generation: ctx.revision.checked_add(1).ok_or(Error::Capacity)?,
                    },
                );
            }
            Action::Grant { grant } => {
                let owner = ctx.member()?.0;
                protocol::validate_identifier(&grant.id.0)?;
                principal(ctx, &grant.agent)?;
                if grant.ttl_ms == 0
                    || grant.ttl_ms > MAX_GRANT_TTL_MS
                    || grant.max_calls == 0
                    || grant.max_units == 0
                    || grant.tools.is_empty()
                    || grant.tools.len() > MAX_TOOLS
                {
                    return Err(Error::Denied);
                }
                for tool in &grant.tools {
                    if !state.tools.get(tool).is_some_and(|tool| {
                        tool.definition.enabled && tool.definition.allowed_owners.contains(owner)
                    }) {
                        return Err(Error::NotFound);
                    }
                }
                json(&serde_json::to_string(&grant.fixed_arguments).map_err(Error::protocol)?)?;
                if state.capabilities.contains_key(&grant.id)
                    || state.archived_capabilities.contains_key(&grant.id)
                {
                    return Err(Error::Conflict);
                }
                if state.capabilities.len() >= MAX_CAPABILITIES {
                    return Err(Error::Capacity);
                }
                let capability = Capability {
                    owner: ctx.member()?.0.into(),
                    expires_ms: ctx
                        .now_ms
                        .checked_add(grant.ttl_ms)
                        .ok_or(Error::Capacity)?,
                    grant: grant.clone(),
                    revoked: false,
                    used_calls: 0,
                    used_units: 0,
                    reserved_calls: 0,
                    reserved_units: 0,
                };
                state
                    .deadlines
                    .grants
                    .insert((capability.expires_ms, grant.id.clone()));
                state.capabilities.insert(grant.id, capability);
            }
            Action::Revoke { capability } => {
                let grant = state
                    .capabilities
                    .get_mut(&capability)
                    .ok_or(Error::NotFound)?;
                owner(ctx, &grant.owner)?;
                grant.revoked = true;
            }
            Action::Submit {
                key,
                capability,
                tool,
                arguments_json,
                ttl_ms,
            } => {
                protocol::validate_identifier(&key)?;
                let id = task_id(ctx.actor, &key);
                if let Some(previous) = state.tasks.get(&id) {
                    if previous.capability == capability
                        && previous.tool == tool
                        && previous.arguments_json == arguments_json
                        && previous.ttl_ms == ttl_ms
                    {
                        return Ok(());
                    }
                    return Err(Error::Conflict);
                }
                if let Some(previous) = state.archived_tasks.get(&id) {
                    return if previous.matches_submission(
                        &capability,
                        &tool,
                        &arguments_json,
                        ttl_ms,
                    )? {
                        Ok(())
                    } else {
                        Err(Error::Conflict)
                    };
                }
                if state.tasks.len() >= MAX_TASKS && state.deadlines.terminal.is_empty() {
                    return Err(Error::Capacity);
                }
                if ttl_ms == 0 || ttl_ms > MAX_TASK_TTL_MS {
                    return Err(Error::Denied);
                }
                let args = json(&arguments_json)?;
                if !args.is_object() {
                    return Err(Error::Denied);
                }
                let registered = state.tools.get(&tool).ok_or(Error::NotFound)?;
                let grant = state
                    .capabilities
                    .get_mut(&capability)
                    .ok_or(Error::NotFound)?;
                if !registered.definition.enabled
                    || grant.revoked
                    || grant.grant.agent != ctx.actor
                    || ctx.now_ms >= grant.expires_ms
                    || !grant.grant.tools.contains(&tool)
                    || !ctx.core.members.contains_key(&grant.owner)
                    || !registered.definition.allowed_owners.contains(&grant.owner)
                    || !grant
                        .grant
                        .fixed_arguments
                        .iter()
                        .all(|(key, value)| args.get(key) == Some(value))
                {
                    return Err(Error::Denied);
                }
                let expires_ms = ctx
                    .now_ms
                    .checked_add(ttl_ms)
                    .ok_or(Error::Capacity)?
                    .min(grant.expires_ms);
                reserve(grant, registered.definition.units)?;
                let task = Task {
                    id: id.clone(),
                    key,
                    actor: ctx.actor.into(),
                    owner: grant.owner.clone(),
                    capability,
                    tool,
                    generation: registered.generation,
                    arguments_json,
                    ttl_ms,
                    units: registered.definition.units,
                    expires_ms,
                    attempt: 0,
                    state: if registered.definition.requires_approval {
                        TaskState::AwaitingApproval
                    } else {
                        TaskState::Queued
                    },
                };
                if state.tasks.len() >= MAX_TASKS {
                    state.archive_first()?;
                }
                state.deadlines.insert(&task);
                state.tasks.insert(id, task);
            }
            Action::Approve { task } => {
                let current = state.tasks.get(&task).ok_or(Error::NotFound)?;
                owner(ctx, &current.owner)?;
                active(state, current, ctx)?;
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                if !matches!(current.state, TaskState::AwaitingApproval) {
                    return Err(Error::Conflict);
                }
                current.state = TaskState::Queued;
            }
            Action::Cancel { task } => {
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                if ctx.actor != current.actor {
                    owner(ctx, &current.owner)?;
                }
                if !matches!(
                    current.state,
                    TaskState::AwaitingApproval | TaskState::Queued | TaskState::Leased { .. }
                ) {
                    return Err(Error::Conflict);
                }
                release(
                    state
                        .capabilities
                        .get_mut(&current.capability)
                        .ok_or(Error::NotFound)?,
                    current.units,
                )?;
                state.deadlines.change(current, TaskState::Cancelled);
            }
            Action::Claim { task, lease_ms } => {
                let current = state.tasks.get(&task).ok_or(Error::NotFound)?;
                let registered = active(state, current, ctx)?;
                if !registered.definition.executors.contains(ctx.actor)
                    || lease_ms == 0
                    || lease_ms > MAX_LEASE_MS
                {
                    return Err(Error::Denied);
                }
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                if !matches!(current.state, TaskState::Queued) {
                    return Err(Error::Conflict);
                }
                current.attempt = current.attempt.checked_add(1).ok_or(Error::Capacity)?;
                let next = TaskState::Leased {
                    lease: Lease {
                        executor: ctx.actor.into(),
                        attempt: current.attempt,
                        expires_ms: ctx
                            .now_ms
                            .checked_add(lease_ms)
                            .ok_or(Error::Capacity)?
                            .min(current.expires_ms),
                    },
                };
                state.deadlines.change(current, next);
            }
            Action::Start { task, attempt } => {
                let current = state.tasks.get(&task).ok_or(Error::NotFound)?;
                active(state, current, ctx)?;
                let lease = leased(current, ctx, attempt, false)?;
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                let capability = state
                    .capabilities
                    .get_mut(&current.capability)
                    .ok_or(Error::NotFound)?;
                release(capability, current.units)?;
                capability.used_calls = capability
                    .used_calls
                    .checked_add(1)
                    .ok_or(Error::Capacity)?;
                capability.used_units = capability
                    .used_units
                    .checked_add(current.units)
                    .ok_or(Error::Capacity)?;
                current.state = TaskState::Running { lease };
            }
            Action::Complete {
                task,
                attempt,
                receipt,
            } => {
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                leased(current, ctx, attempt, true)?;
                state.deadlines.change(current, finished(receipt)?);
            }
            Action::Uncertain {
                task,
                attempt,
                reason,
            } => {
                if reason.len() > MAX_JSON_BYTES {
                    return Err(Error::Capacity);
                }
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                let lease = match &current.state {
                    TaskState::Running { lease }
                        if lease.executor == ctx.actor && lease.attempt == attempt =>
                    {
                        lease.clone()
                    }
                    _ => return Err(Error::Denied),
                };
                state
                    .deadlines
                    .change(current, TaskState::Uncertain { lease, reason });
            }
            Action::Resolve { task, outcome } => {
                let current = state.tasks.get(&task).ok_or(Error::NotFound)?;
                owner(ctx, &current.owner)?;
                if !matches!(current.state, TaskState::Uncertain { .. }) {
                    return Err(Error::Conflict);
                }
                if matches!(outcome, Resolution::Retry) {
                    active(state, current, ctx)?;
                }
                let current = state.tasks.get_mut(&task).ok_or(Error::NotFound)?;
                let next = match outcome {
                    Resolution::Retry => {
                        reserve(
                            state
                                .capabilities
                                .get_mut(&current.capability)
                                .ok_or(Error::NotFound)?,
                            current.units,
                        )?;
                        TaskState::Queued
                    }
                    Resolution::Cancel => TaskState::Cancelled,
                    Resolution::Record { receipt } => finished(receipt)?,
                };
                state.deadlines.change(current, next);
            }
            Action::Tick => state.tick(ctx.now_ms)?,
        }
        Ok(())
    }
}

/// Metered usage per owner and tool, the settlement hook for enterprise
/// access: high-volume verification requests and commercial dataset or module
/// access are billed through the same capability budgets that gate execution.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct UsageRecord {
    pub owner: String,
    pub tool: ToolId,
    pub calls: u64,
    pub units: u128,
}

/// Deterministic settlement view over receipted tasks: a task that reached
/// `Succeeded` or `Failed` consumed its reserved call and units; cancelled,
/// expired, or unresolved tasks consumed nothing. Records sort by
/// `(owner, tool)` so settlement inputs are byte-stable across replicas.
pub fn usage_report(state: &AgenticState) -> Vec<UsageRecord> {
    let mut usage: BTreeMap<(String, ToolId), (u64, u128)> = BTreeMap::new();
    for task in state.archived_tasks.values() {
        if matches!(task.outcome, Outcome::Succeeded | Outcome::Failed) {
            let entry = usage
                .entry((task.owner.clone(), task.tool.clone()))
                .or_default();
            entry.0 += 1;
            entry.1 += u128::from(task.units);
        }
    }
    for task in state.tasks.values() {
        if !matches!(
            task.state,
            TaskState::Succeeded { .. } | TaskState::Failed { .. }
        ) {
            continue;
        }
        let entry = usage
            .entry((task.owner.clone(), task.tool.clone()))
            .or_default();
        entry.0 += 1;
        entry.1 += u128::from(task.units);
    }
    usage
        .into_iter()
        .map(|((owner, tool), (calls, units))| UsageRecord {
            owner,
            tool,
            calls,
            units,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoreView, governance::Member};
    use std::collections::BTreeSet;

    #[test]
    fn delegated_workflow_enforces_owner_approval_budgets_revocation_and_uncertain_execution()
    -> Result<()> {
        let admins = BTreeSet::from(["owner".into()]);
        let members = ["owner", "agent", "worker", "other-worker"]
            .into_iter()
            .map(|peer| {
                (
                    peer.into(),
                    Member {
                        club: "organization".into(),
                        device: peer.into(),
                        additional_devices: BTreeSet::new(),
                        roles: BTreeSet::new(),
                    },
                )
            })
            .collect();
        let mut state = AgenticState::default();
        let mut revision = 0;
        let mut apply = |state: &mut AgenticState, actor: &str, now_ms, action| {
            let mut next = state.clone();
            Agentic::transition(
                &mut next,
                &Context {
                    actor,
                    now_ms,
                    revision,
                    core: CoreView {
                        binding: &protocol::TrustBusinessBinding {
                            genesis: String::new(),
                            namespace: String::new(),
                            audience: String::new(),
                            service: String::new(),
                            club: String::new(),
                        },
                        admins: &admins,
                        members: &members,
                    },
                    approved: false,
                },
                action,
            )?;
            revision += 1;
            *state = next;
            Ok::<(), Error>(())
        };
        let tool = ToolId("echo".into());
        let capability = CapabilityId("delegation".into());
        apply(
            &mut state,
            "owner",
            100,
            Action::RegisterTool {
                tool: Tool {
                    id: tool.clone(),
                    service: "local".into(),
                    name: "echo".into(),
                    description: "Echo a scoped input".into(),
                    input_schema: serde_json::json!({"type":"object"}),
                    executors: BTreeSet::from(["worker".into(), "other-worker".into()]),
                    allowed_owners: BTreeSet::from(["owner".into()]),
                    units: 2,
                    requires_approval: true,
                    enabled: true,
                },
            },
        )?;
        let grant = Grant {
            id: capability.clone(),
            agent: "agent".into(),
            tools: BTreeSet::from([tool.clone()]),
            fixed_arguments: BTreeMap::from([("scope".into(), serde_json::json!("owned"))]),
            max_calls: 2,
            max_units: 4,
            ttl_ms: 10000,
        };
        assert!(
            apply(
                &mut state,
                "agent",
                101,
                Action::Grant {
                    grant: grant.clone()
                }
            )
            .is_err()
        );
        apply(&mut state, "owner", 101, Action::Grant { grant })?;
        let submit = |key: &str| Action::Submit {
            key: key.into(),
            capability: capability.clone(),
            tool: tool.clone(),
            arguments_json: r#"{"scope":"owned","value":1.5}"#.into(),
            ttl_ms: 9000,
        };
        apply(&mut state, "agent", 102, submit("first"))?;
        apply(&mut state, "agent", 103, submit("first"))?;
        let task = task_id("agent", "first");
        assert_eq!(state.tasks.len(), 1);
        assert!(
            apply(
                &mut state,
                "agent",
                104,
                Action::Approve { task: task.clone() }
            )
            .is_err()
        );
        apply(
            &mut state,
            "owner",
            105,
            Action::Approve { task: task.clone() },
        )?;
        apply(
            &mut state,
            "worker",
            106,
            Action::Claim {
                task: task.clone(),
                lease_ms: 100,
            },
        )?;
        assert!(
            apply(
                &mut state,
                "other-worker",
                107,
                Action::Claim {
                    task: task.clone(),
                    lease_ms: 100
                }
            )
            .is_err()
        );
        apply(
            &mut state,
            "worker",
            108,
            Action::Start {
                task: task.clone(),
                attempt: 1,
            },
        )?;
        apply(&mut state, "owner", 207, Action::Tick)?;
        assert!(matches!(
            state.tasks[&task].state,
            TaskState::Uncertain { .. }
        ));
        assert!(
            apply(
                &mut state,
                "other-worker",
                208,
                Action::Claim {
                    task: task.clone(),
                    lease_ms: 100
                }
            )
            .is_err()
        );
        apply(
            &mut state,
            "owner",
            209,
            Action::Resolve {
                task: task.clone(),
                outcome: Resolution::Retry,
            },
        )?;
        apply(
            &mut state,
            "other-worker",
            210,
            Action::Claim {
                task: task.clone(),
                lease_ms: 100,
            },
        )?;
        assert!(
            apply(
                &mut state,
                "worker",
                211,
                Action::Complete {
                    task: task.clone(),
                    attempt: 1,
                    receipt: Receipt {
                        output_json: "{}".into(),
                        is_error: false
                    }
                }
            )
            .is_err()
        );
        apply(
            &mut state,
            "other-worker",
            212,
            Action::Start {
                task: task.clone(),
                attempt: 2,
            },
        )?;
        apply(
            &mut state,
            "other-worker",
            213,
            Action::Complete {
                task: task.clone(),
                attempt: 2,
                receipt: Receipt {
                    output_json: r#"{"value":1.5}"#.into(),
                    is_error: false,
                },
            },
        )?;
        assert!(matches!(
            state.tasks[&task].state,
            TaskState::Succeeded { .. }
        ));
        assert_eq!(state.capabilities[&capability].used_calls, 2);
        assert!(apply(&mut state, "agent", 214, submit("over-budget")).is_err());
        let mut second = state.capabilities[&capability].grant.clone();
        second.id = CapabilityId("second".into());
        apply(&mut state, "owner", 215, Action::Grant { grant: second })?;
        apply(
            &mut state,
            "agent",
            216,
            Action::Submit {
                key: "revoked".into(),
                capability: CapabilityId("second".into()),
                tool,
                arguments_json: r#"{"scope":"owned"}"#.into(),
                ttl_ms: 1000,
            },
        )?;
        apply(
            &mut state,
            "owner",
            217,
            Action::Revoke {
                capability: CapabilityId("second".into()),
            },
        )?;
        assert!(
            apply(
                &mut state,
                "owner",
                218,
                Action::Approve {
                    task: task_id("agent", "revoked")
                }
            )
            .is_err()
        );
        apply(&mut state, "owner", 1217, Action::Tick)?;
        assert_eq!(
            state.capabilities[&CapabilityId("second".into())].reserved_calls,
            0
        );
        let usage = usage_report(&state);
        let old_task = state.tasks[&task].clone();
        let old_grant = state.capabilities[&capability].clone();
        apply(&mut state, "owner", 10101, Action::Tick)?;
        assert!(state.tasks.is_empty());
        assert_eq!(
            state.archived_tasks[&task],
            ArchivedTask::try_from(&old_task)?
        );
        assert_eq!(
            state.archived_capabilities[&capability],
            ArchivedCapability::try_from(&old_grant)?
        );
        assert_eq!(state.archived_capabilities[&capability].used_calls, 2);
        assert_eq!(usage_report(&state), usage);
        assert!(matches!(
            apply(
                &mut state,
                "owner",
                10102,
                Action::Grant {
                    grant: old_grant.grant
                }
            ),
            Err(Error::Conflict)
        ));
        Ok(())
    }

    fn billed(owner: &str, tool: &str, units: u64, state: TaskState) -> Task {
        Task {
            id: task_id(owner, &format!("{tool}-{units}")),
            key: String::new(),
            actor: owner.into(),
            owner: owner.into(),
            capability: CapabilityId("capability".into()),
            tool: ToolId(tool.into()),
            generation: 0,
            arguments_json: "{}".into(),
            ttl_ms: 0,
            units,
            expires_ms: 0,
            attempt: 0,
            state,
        }
    }

    #[test]
    fn usage_report_bills_only_receipted_tasks_in_stable_order() {
        let receipt = Receipt {
            output_json: "{}".into(),
            is_error: false,
        };
        let failure = Receipt {
            output_json: "{}".into(),
            is_error: true,
        };
        let mut state = AgenticState::default();
        for task in [
            billed(
                "enterprise-a",
                "verify-module",
                5,
                TaskState::Succeeded {
                    receipt: receipt.clone(),
                },
            ),
            billed(
                "enterprise-a",
                "verify-module",
                3,
                TaskState::Failed {
                    receipt: failure.clone(),
                },
            ),
            billed(
                "enterprise-b",
                "dataset-access",
                9,
                TaskState::Succeeded { receipt },
            ),
            billed("enterprise-a", "verify-module", 7, TaskState::Cancelled),
            billed("enterprise-a", "verify-module", 11, TaskState::Queued),
        ] {
            state.tasks.insert(task.id.clone(), task);
        }
        let report = usage_report(&state);
        assert_eq!(
            report,
            vec![
                UsageRecord {
                    owner: "enterprise-a".into(),
                    tool: ToolId("verify-module".into()),
                    calls: 2,
                    units: 8,
                },
                UsageRecord {
                    owner: "enterprise-b".into(),
                    tool: ToolId("dataset-access".into()),
                    calls: 1,
                    units: 9,
                },
            ]
        );
    }
}
