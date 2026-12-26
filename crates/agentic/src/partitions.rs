//! Append-only placement of independent capability budgets. A capability carries
//! the size and commitment of its original roster. Never fail over a mutation
//! to a different journal, even if the original one is unavailable.
use crate::{Error, Result, bridge::Bridge, config::BridgeConfig};
use protocol::agentic::{Action, CapabilityId, task_id};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

struct Partition {
    config: BridgeConfig,
    pin: String,
    prefix: String,
    client: OnceLock<Bridge>,
}

pub struct Partitions(Vec<Partition>);

impl Partitions {
    pub fn new(configs: Vec<BridgeConfig>) -> Result<Self> {
        if configs.is_empty() {
            return Err(Error::protocol("empty partition roster"));
        }
        let mut seen = BTreeSet::new();
        let mut prefix = protocol::digest(b"mistletoe/partitions/v1");
        let mut groups = Vec::with_capacity(configs.len());
        for config in configs {
            let pin = config.manifest.application_pin()?;
            if !seen.insert(pin.clone()) {
                return Err(Error::protocol("duplicate partition"));
            }
            prefix = protocol::digest(format!("{prefix}{pin}").as_bytes());
            groups.push(Partition {
                config,
                pin,
                prefix: prefix.clone(),
                client: OnceLock::new(),
            });
        }
        Ok(Self(groups))
    }

    /// Persist the returned ID with the grant. Deriving it after expansion
    /// creates a different budget, even with the same human-readable name.
    pub fn capability(&self, name: &str) -> Result<CapabilityId> {
        protocol::validate_identifier(name)?;
        let prefix = &self.0.last().ok_or(Error::Denied)?.prefix;
        let id = format!("p{}.{}.{}", self.0.len(), prefix, name);
        protocol::validate_identifier(&id)?;
        Ok(CapabilityId(id))
    }

    pub fn index(&self, capability: &CapabilityId) -> Result<usize> {
        protocol::validate_identifier(&capability.0)?;
        let mut parts = capability.0.splitn(3, '.');
        let width = parts
            .next()
            .and_then(|s| s.strip_prefix('p'))
            .ok_or(Error::Denied)?;
        let count = width.parse::<usize>().map_err(Error::protocol)?;
        let prefix = parts.next().ok_or(Error::Denied)?;
        let name = parts.next().ok_or(Error::Denied)?;
        protocol::validate_identifier(name)?;
        if count == 0
            || width != count.to_string()
            || self.0.get(count - 1).is_none_or(|p| p.prefix != prefix)
        {
            return Err(Error::Conflict);
        }
        let hash = protocol::digest(capability.0.as_bytes());
        let key = u64::from_str_radix(&hash[..16], 16).map_err(Error::protocol)?;
        Ok((key % count as u64) as usize)
    }

    fn client(&self, index: usize) -> Result<&Bridge> {
        let group = self.0.get(index).ok_or(Error::Denied)?;
        if let Some(client) = group.client.get() {
            return Ok(client);
        }
        // No key access or network calls on unrelated partitions.
        let _ = group.client.set(Bridge::new(group.config.clone())?);
        group.client.get().ok_or(Error::Denied)
    }

    pub fn bridge(&self, capability: &CapabilityId) -> Result<&Bridge> {
        self.client(self.index(capability)?)
    }

    /// The route selects a journal. Never accept a second, independently
    /// routed grant or submission through the generic tool interface.
    pub async fn call(
        &self,
        capability: &CapabilityId,
        tool: &str,
        arguments: Value,
    ) -> Result<Value> {
        let client = self.bridge(capability)?;
        match tool {
            "agent_state"
            | "agent_page"
            | "node_capacity"
            | "worker_list"
            | "consensus_status"
            | "contributions"
            | "completion"
            | "identity_member"
            | "identity_status"
            | "research_export_receipt_bundle" => client.dispatch_tool(tool, arguments).await,
            "agent_execute" | "agent_dispatch" => {
                let crate::contributions::Lookup { task } =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                protocol::validate_digest(&task.0)?;
                let state = client.current().await?.0.state.ok_or(Error::Denied)?;
                let job = state
                    .domain
                    .agentic
                    .tasks
                    .get(&task)
                    .ok_or(Error::NotFound)?;
                if &job.capability != capability {
                    return Err(Error::Denied);
                }
                if tool == "agent_dispatch" {
                    let voters = client.discover_voters().await?;
                    client.dispatch_once(task, voters).await
                } else {
                    client.dispatch_tool(tool, json!({"task":task})).await
                }
            }
            _ => Err(Error::protocol(
                "use partition-apply for grant, submit or revoke and the group's own bridge for administration",
            )),
        }
    }

    fn target(&self, action: &Action) -> Result<usize> {
        self.index(match action {
            Action::Grant { grant } => &grant.id,
            Action::Submit { capability, .. } | Action::Revoke { capability } => capability,
            _ => return Err(Error::protocol("expected grant, submit or revoke")),
        })
    }

    pub async fn apply(&self, action: Action) -> Result<Value> {
        let index = self.target(&action)?;
        let bridge = self.client(index)?;
        let task = match &action {
            Action::Submit { key, .. } => Some(task_id(&bridge.signer().to_string(), key)),
            _ => None,
        };
        let result = bridge.apply(action).await?;
        if result["committed"] != true {
            return Err(Error::Conflict);
        }
        Ok(
            json!({"partition":index,"application_pin":self.0[index].pin,"committed":true,"task":task}),
        )
    }

    /// Independent journals run concurrently. Within one journal retain input
    /// order and stop at the first unacknowledged write. Never replay a batch.
    pub async fn batch(&self, actions: Vec<Action>, parallelism: usize) -> Result<Vec<Value>> {
        if !(1..=32).contains(&parallelism) || !(1..=4096).contains(&actions.len()) {
            return Err(Error::Capacity);
        }
        let mut queues = BTreeMap::<usize, Vec<(usize, Action)>>::new();
        let mut results = vec![json!({"status":"skipped"}); actions.len()];
        for (position, action) in actions.into_iter().enumerate() {
            queues
                .entry(self.target(&action)?)
                .or_default()
                .push((position, action));
        }
        // Finish validating local configuration before the first mutation.
        for &index in queues.keys() {
            self.client(index)?;
        }
        use futures::{StreamExt, stream};
        let mut groups = stream::iter(queues)
            .map(|(index, queue)| async move {
                let mut reports = Vec::new();
                for (position, action) in queue {
                    match self.apply(action).await {
                        Ok(mut report) => {
                            report["status"] = json!("committed");
                            reports.push((position, report));
                        }
                        Err(error) => {
                            let report = json!({
                                "partition": index,
                                "status": "unconfirmed",
                                "code": error.failure().code,
                            });
                            reports.push((position, report));
                            break;
                        }
                    }
                }
                reports
            })
            .buffer_unordered(parallelism);
        while let Some(reports) = groups.next().await {
            for (position, report) in reports {
                results[position] = report;
            }
        }
        Ok(results)
    }
}
