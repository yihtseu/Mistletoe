//! Keep capability predicates in the signed action. A digest is a commitment,
//! never authorization to read another actor's content or skip a predicate.
use crate::{Error, Result, content, domains::DomainsAction};
use protocol::agentic::{Action, MAX_JSON_BYTES, Task, TaskId, TaskState, task_id};
use serde::Deserialize;
use serde_json::{Value, json};
use state::agentic::AgenticState;
use std::path::{Path, PathBuf};

use protocol::agentic::ARGUMENT_REFERENCE as REFERENCE;
const INLINE: usize = 2048;
const MAX_ARGUMENTS: usize = 64 * 1024;

fn parse(raw: &str) -> Result<Value> {
    if raw.len() > MAX_ARGUMENTS {
        return Err(Error::Capacity);
    }
    let value: Value = serde_json::from_str(raw).map_err(Error::protocol)?;
    if !value.is_object() || value.get(REFERENCE).is_some() {
        return Err(Error::Denied);
    }
    Ok(value)
}

fn folder(data: &Path, actor: &str) -> PathBuf {
    data.join("arguments")
        .join(protocol::digest(actor.as_bytes()))
}

fn descriptor<'a>(
    raw: &str,
    value: &Value,
    names: impl Iterator<Item = &'a String>,
) -> Result<String> {
    let mut reference = json!({(REFERENCE): protocol::digest(raw.as_bytes())});
    for name in names {
        reference[name] = value.get(name).ok_or(Error::Denied)?.clone();
    }
    Ok(reference.to_string())
}

/// Return the signed upload to make after consensus accepts this task.
/// A retry must reproduce the original representation, even after archival.
pub(crate) fn compact(
    action: &mut DomainsAction,
    state: &AgenticState,
    actor: &str,
    node: &str,
) -> Result<Option<Value>> {
    let DomainsAction::Agentic(Action::Submit {
        key,
        capability,
        tool,
        arguments_json,
        ttl_ms,
    }) = action
    else {
        return Ok(None);
    };
    let id = task_id(actor, key);
    let previous = state.tasks.get(&id);
    let archived = state.archived_tasks.get(&id);
    if previous.is_some_and(|task| task.arguments_json == *arguments_json)
        || archived
            .map(|task| task.matches_submission(capability, tool, arguments_json, *ttl_ms))
            .transpose()?
            .unwrap_or(false)
    {
        return Ok(None);
    }
    let local = state
        .tools
        .get(tool)
        .is_some_and(|registered| registered.definition.executors.contains(node));
    if arguments_json.len() <= INLINE || (!local && previous.is_none() && archived.is_none()) {
        parse(arguments_json)?;
        if arguments_json.len() > MAX_JSON_BYTES {
            return Err(Error::protocol(
                "submit large arguments to a registered executor",
            ));
        }
        return Ok(None);
    }
    let value = parse(arguments_json)?;
    let reference = if let Some(grant) = state.capabilities.get(capability) {
        descriptor(arguments_json, &value, grant.grant.fixed_arguments.keys())?
    } else if let Some(task) = archived {
        descriptor(arguments_json, &value, task.fixed_argument_names.iter())?
    } else if let Some(task) = previous {
        // A grant can expire before a terminal task leaves the active map.
        let saved: Value = serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
        let keys = saved
            .as_object()
            .ok_or(Error::Denied)?
            .keys()
            .filter(|name| name.as_str() != REFERENCE);
        descriptor(arguments_json, &value, keys)?
    } else {
        return Err(Error::NotFound);
    };
    if reference.len() >= arguments_json.len() && arguments_json.len() <= MAX_JSON_BYTES {
        return Ok(None);
    }
    if reference.len() > MAX_JSON_BYTES {
        return Err(Error::Capacity);
    }
    let raw = std::mem::replace(arguments_json, reference);
    if !local || archived.is_some() || previous.is_some_and(|task| !uploadable(task)) {
        return Ok(None);
    }
    Ok(Some(
        json!({"task":id,"content":multibase::Base::Base64Pad.encode(raw.as_bytes())}),
    ))
}

fn uploadable(task: &Task) -> bool {
    matches!(
        task.state,
        TaskState::Queued | TaskState::AwaitingApproval | TaskState::Leased { .. }
    )
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Upload {
    task: TaskId,
    /// Standard padded base64 of the exact UTF-8 argument JSON.
    content: String,
}

pub(crate) fn schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Upload)).map_err(Error::protocol)
}

impl Upload {
    pub(crate) fn save(
        self,
        data: &Path,
        state: &AgenticState,
        actor: &str,
        node: &str,
    ) -> Result<Value> {
        let task = state.tasks.get(&self.task).ok_or(Error::NotFound)?;
        if task.actor != actor
            || !uploadable(task)
            || !state
                .tools
                .get(&task.tool)
                .is_some_and(|tool| tool.definition.executors.contains(node))
        {
            return Err(Error::Denied);
        }
        let bytes = multibase::Base::Base64Pad
            .decode(self.content)
            .map_err(Error::protocol)?;
        verify(task, state, &bytes)?;
        let digest = content::put_evidence(&folder(data, actor), &bytes)?;
        Ok(json!({"digest":digest}))
    }
}

fn verify(task: &Task, state: &AgenticState, bytes: &[u8]) -> Result<Value> {
    let raw = std::str::from_utf8(bytes).map_err(Error::protocol)?;
    let fixed = &state
        .capabilities
        .get(&task.capability)
        .ok_or(Error::Denied)?
        .grant
        .fixed_arguments;
    let value = parse(raw)?;
    if !fixed
        .iter()
        .all(|(key, required)| value.get(key) == Some(required))
        || task.arguments_json != descriptor(raw, &value, fixed.keys())?
    {
        return Err(Error::Denied);
    }
    Ok(value)
}

pub(crate) fn resolve(data: &Path, task: &Task, state: &AgenticState) -> Result<Value> {
    let args: Value = serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
    let Some(id) = args.get(REFERENCE) else {
        return Ok(args);
    };
    let bytes = content::read_bounded(
        &folder(data, &task.actor),
        id.as_str().ok_or(Error::Denied)?,
        MAX_ARGUMENTS,
    )?;
    verify(task, state, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::agentic::{Capability, CapabilityId, Grant, ToolId};
    use state::agentic::{ArchivedCapability, ArchivedTask};

    #[test]
    fn fixed_arguments_are_checked_even_for_direct_commands_and_archived_retries() -> Result<()> {
        let mut state = AgenticState::default();
        let grant = Grant {
            id: CapabilityId("grant".into()),
            agent: "actor".into(),
            tools: [ToolId("tool".into())].into(),
            fixed_arguments: [("scope".into(), json!("allowed"))].into(),
            max_calls: 1,
            max_units: 1,
            ttl_ms: 100,
        };
        let cap = Capability {
            grant,
            owner: "owner".into(),
            expires_ms: 100,
            revoked: false,
            used_calls: 0,
            used_units: 0,
            reserved_calls: 0,
            reserved_units: 0,
        };
        state.capabilities.insert(cap.grant.id.clone(), cap.clone());
        let raw = json!({"scope":"allowed", "payload":"x".repeat(8192)}).to_string();
        let forbidden = raw.replace("allowed", "denied");
        let mut task = Task {
            id: task_id("actor", "key"),
            key: "key".into(),
            actor: "actor".into(),
            owner: cap.owner.clone(),
            capability: cap.grant.id.clone(),
            tool: ToolId("tool".into()),
            generation: 1,
            ttl_ms: 100,
            units: 1,
            expires_ms: 100,
            attempt: 0,
            state: TaskState::Cancelled,
            arguments_json:
                json!({"scope":"allowed",(REFERENCE):protocol::digest(forbidden.as_bytes())})
                    .to_string(),
        };
        // A caller could sign a valid-looking projection of a different object.
        let dir = tempfile::tempdir()?;
        content::put_evidence(&folder(dir.path(), &task.actor), forbidden.as_bytes())?;
        assert!(resolve(dir.path(), &task, &state).is_err());
        task.arguments_json = descriptor(&raw, &parse(&raw)?, cap.grant.fixed_arguments.keys())?;
        state.capabilities.clear();
        state
            .archived_capabilities
            .insert(cap.grant.id.clone(), ArchivedCapability::try_from(&cap)?);
        state
            .archived_tasks
            .insert(task.id.clone(), ArchivedTask::try_from(&task)?);
        let mut action = Action::Submit {
            key: task.key,
            capability: task.capability,
            tool: task.tool,
            arguments_json: raw,
            ttl_ms: task.ttl_ms,
        }
        .into();
        assert!(compact(&mut action, &state, "actor", "node")?.is_none());
        assert!(
            matches!(action, DomainsAction::Agentic(Action::Submit {arguments_json,..}) if arguments_json == task.arguments_json)
        );
        Ok(())
    }
}
