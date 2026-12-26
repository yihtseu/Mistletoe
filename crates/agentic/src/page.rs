//! Bounded views of one committed revision. The node answers these queries
//! directly; use application_snapshot for independently verifiable state.
use crate::{Error, Result};
use protocol::agentic::{CapabilityId, TaskId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::agentic::AgenticState;
use std::{collections::BTreeMap, ops::Bound};

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Collection {
    Tasks,
    Capabilities,
    ArchivedTasks,
    ArchivedCapabilities,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadPage {
    collection: Collection,
    #[schemars(range(min = 1, max = 100))]
    limit: usize,
    /// Pass the previous page's next_after and revision together.
    after: Option<String>,
    revision: Option<u64>,
}

pub(crate) fn schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(ReadPage)).map_err(Error::protocol)
}

impl ReadPage {
    pub(crate) fn read(self, state: &AgenticState, revision: u64) -> Result<Value> {
        if !(1..=100).contains(&self.limit) {
            return Err(Error::Capacity);
        }
        if self.revision.is_some_and(|r| r != revision)
            || (self.after.is_some() && self.revision.is_none())
        {
            return Err(Error::Conflict);
        }
        match self.collection {
            Collection::Tasks => page(&state.tasks, self.after.map(TaskId), self.limit, revision),
            Collection::Capabilities => page(
                &state.capabilities,
                self.after.map(CapabilityId),
                self.limit,
                revision,
            ),
            Collection::ArchivedTasks => page(
                &state.archived_tasks,
                self.after.map(TaskId),
                self.limit,
                revision,
            ),
            Collection::ArchivedCapabilities => page(
                &state.archived_capabilities,
                self.after.map(CapabilityId),
                self.limit,
                revision,
            ),
        }
    }
}

fn page<K: Ord + Serialize, V: Serialize>(
    records: &BTreeMap<K, V>,
    after: Option<K>,
    limit: usize,
    revision: u64,
) -> Result<Value> {
    let start = after.map_or(Bound::Unbounded, Bound::Excluded);
    let mut remaining = records.range((start, Bound::Unbounded));
    let items: BTreeMap<_, _> = remaining.by_ref().take(limit).collect();
    let next_after = remaining
        .next()
        .and_then(|_| items.last_key_value().map(|(id, _)| id));
    Ok(json!({"revision":revision, "items":items, "next_after":next_after}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_require_consistent_revision_and_exclusive_cursor() -> Result<()> {
        let mut state = AgenticState::default();
        for key in ["a", "b", "c"] {
            state.archived_capabilities.insert(
                CapabilityId(key.into()),
                state::agentic::ArchivedCapability {
                    capability_digest: protocol::digest(key.as_bytes()),
                    owner: "owner".into(),
                    used_calls: 1,
                    used_units: 1,
                },
            );
        }
        let read = |input: Value| {
            serde_json::from_value::<ReadPage>(input)
                .map_err(Error::protocol)?
                .read(&state, 42)
        };
        let mut args = json!({"collection":"archived_capabilities","limit":2});
        let first = read(args.clone())?;
        assert_eq!(first["next_after"], "b");
        args["after"] = first["next_after"].clone();
        assert!(matches!(read(args.clone()), Err(Error::Conflict)));
        args["revision"] = json!(41);
        assert!(matches!(read(args.clone()), Err(Error::Conflict)));
        args["revision"] = first["revision"].clone();
        let second = read(args.clone())?;
        assert!(second["next_after"].is_null());
        assert_eq!(second["items"]["c"]["owner"], "owner");
        assert!(second["items"].get("b").is_none());
        for bad in [0, 101] {
            args["limit"] = json!(bad);
            assert!(matches!(read(args.clone()), Err(Error::Capacity)));
        }
        Ok(())
    }
}
