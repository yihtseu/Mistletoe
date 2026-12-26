//! Opt-in single dispatch. Capacity is a hint. The selected executor still
//! authenticates the caller and commits its own lease before any effects.
use crate::{
    Error, Result,
    adaptive::{Function, State},
    bridge::Bridge,
    config::{self, BridgeConfig},
    discovery::{Capacity, probe_capacity},
};
use federation::workers::WorkerDirectory;
use protocol::agentic::{ARGUMENT_REFERENCE, TaskId, ToolId};
use serde_json::{Value, json};
use std::{collections::BTreeSet, time::Duration};

const MAX_PEERS: usize = 7;
const PROBE: Duration = Duration::from_secs(5);

// Signals affect ranking only. An unhealthy or full executor is never eligible.
fn load_weight(report: &Capacity, tool: &ToolId) -> Option<f64> {
    let function = report.tools.get(tool)?;
    if !report.healthy || !matches!(function, Function::Execution | Function::Verification) {
        return None;
    }
    let plan = report.plan.get(function)?;
    let available = plan
        .available
        .min(report.shared_worker_slots)
        .min(crate::resources::WORKERS as u64);
    if plan.state != State::Active || available == 0 {
        return None;
    }
    let busy = *report.in_flight.get(function)?;
    let slots = available as f64;
    // Prefer free slots, reducing the weight when peers report the same free
    // capacity but one already has more work in this class.
    Some(slots * slots / (slots + busy as f64))
}

// Damp small samples with four prior successes. A tool error can originate
// upstream, so even a long history of failures cuts the weight by at most half.
fn reliability(totals: &Value) -> f64 {
    let (Some(good), Some(bad)) = (totals["succeeded"].as_u64(), totals["failed"].as_u64()) else {
        return 1.0;
    };
    1.0 - 0.5 * bad as f64 / (4.0 + good as f64 + bad as f64)
}

// Weighted rendezvous hashing. The smallest exponential sample wins. Hash
// inputs depend on the task and peer, never the order in which probes finish.
fn rank(id: &TaskId, peer: &str, weight: f64) -> Result<f64> {
    let hash = protocol::digest(format!("mistletoe/dispatch/v1\0{}\0{peer}", id.0).as_bytes());
    let bits = u32::from_str_radix(&hash[..8], 16).map_err(Error::protocol)?;
    let uniform = (f64::from(bits) + 1.0) / (f64::from(u32::MAX) + 2.0);
    Ok(-uniform.ln() / weight)
}

impl Bridge {
    /// Match one queued task against explicitly trusted endpoints. All probes
    /// are read-only. Once the execution request is sent, never fail over.
    pub async fn dispatch_once(&self, id: TaskId, candidates: Vec<BridgeConfig>) -> Result<Value> {
        if candidates.is_empty() || candidates.len() > MAX_PEERS {
            return Err(Error::protocol("dispatch requires 1 to 7 candidates"));
        }
        let (snapshot, checkpoint) = self.current().await?;
        let state = snapshot.state.ok_or(Error::Denied)?;
        let trust = self.trust_at(&checkpoint).await?;
        let signer = self.signer().to_string();
        let task = state.domain.agentic.tasks.get(&id).ok_or(Error::NotFound)?;
        if !state.can_write(&signer, &trust)
            || (task.actor != signer && trust.member_for_device(&signer) != Some(&task.owner))
        {
            return Err(Error::Denied);
        }
        let args: Value = serde_json::from_str(&task.arguments_json).map_err(Error::protocol)?;
        if args.get(ARGUMENT_REFERENCE).is_some() {
            return Err(Error::protocol(
                "execute on the node holding the uploaded arguments",
            ));
        }
        let eligible: BTreeSet<_> =
            WorkerDirectory::new(&state, &trust, journal::journal::now_ms()?, |d| &d.agentic)?
                .discover(&id)?
                .into_iter()
                .map(|peer| peer.to_string())
                .collect();
        drop(trust);
        let pin = self.config.manifest.application_pin()?;
        let anchor = config::endpoint(&self.config.endpoint)?;
        let mut seen = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut bridges = Vec::new();
        for candidate in candidates {
            let url = config::endpoint(&candidate.endpoint)?;
            if candidate.key_file != self.config.key_file
                || candidate.manifest.application_pin()? != pin
                || !seen.insert(candidate.node_peer.clone())
                || !urls.insert(url.to_string())
                || (candidate.node_peer == self.config.node_peer) != (url == anchor)
            {
                return Err(Error::Denied);
            }
            let client = Bridge::new(candidate)?;
            if client.signer() != self.signer() {
                return Err(Error::Denied);
            }
            if eligible.contains(&client.config.node_peer)
                && state
                    .consensus_members
                    .values()
                    .any(|v| v.peer == client.config.node_peer)
            {
                bridges.push(client);
            }
        }
        let mut probes = tokio::task::JoinSet::new();
        for client in bridges {
            let tool = task.tool.clone();
            let revision = state.revision;
            let head = checkpoint.clone();
            probes.spawn(async move {
                let report = tokio::time::timeout(PROBE, probe_capacity(&client, &head, revision))
                    .await
                    .ok()?
                    .ok()?;
                Some((load_weight(&report, &tool)?, client))
            });
        }
        let mut choices = Vec::new();
        while let Some(result) = probes.join_next().await {
            if let Some(choice) = result.map_err(Error::protocol)? {
                choices.push(choice);
            }
        }
        if choices.is_empty() {
            return Err(Error::Capacity);
        }
        // Bridge::call checks the voter's signature, challenge and application
        // pin. A busy auditor or a different revision supplies no history.
        let history = if choices.len() > 1 {
            let proof = snapshot.proof.ok_or(Error::Denied)?;
            tokio::time::timeout(PROBE, self.call("contributions", json!({})))
                .await
                .ok()
                .and_then(Result::ok)
                .map(|mut value| value["report"].take())
                .filter(|report| {
                    report["revision"] == state.revision && report["state_hash"] == proof.state_hash
                })
        } else {
            None
        };
        for (weight, client) in &mut choices {
            let peer = &client.config.node_peer;
            if let Some(report) = &history {
                *weight *= reliability(&report["executors"][peer]);
            }
            *weight = rank(&id, peer, *weight)?;
        }
        let (_, selected) = choices
            .into_iter()
            .min_by(|(a, left), (b, right)| {
                a.total_cmp(b)
                    .then_with(|| left.config.node_peer.cmp(&right.config.node_peer))
            })
            .ok_or(Error::Capacity)?;
        let peer = &selected.config.node_peer;
        let result = selected
            .call("task_execute", json!({"task":id}))
            .await
            .map_err(|error| {
                Error::protocol(format!(
                    "dispatch to {peer} failed; inspect task {} before retrying: {error}",
                    id.0
                ))
            })?;
        Ok(
            json!({"executor":peer,"result":result,"contribution_revision":history.map(|_| state.revision)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_require_available_resources_for_the_requested_tool() -> Result<()> {
        let mut report: Capacity = serde_json::from_value(json!({
            "peer":"worker", "revision":8, "voting":true,"healthy":true, "shared_worker_slots":2,
            "tools":{"review":"verification"}, "in_flight":{"verification":0},
            "plan":{"verification":{"state":"active","available":4,"reason":"ready"}}
        }))
        .map_err(Error::protocol)?;
        let tool = ToolId("review".into());
        assert_eq!(load_weight(&report, &tool), Some(2.0));
        assert_eq!(load_weight(&report, &ToolId("other".into())), None);
        report.in_flight.insert(Function::Verification, 2);
        assert_eq!(load_weight(&report, &tool), Some(1.0));
        report.healthy = false;
        assert_eq!(load_weight(&report, &tool), None);
        report.healthy = true;
        report.shared_worker_slots = 0;
        assert_eq!(load_weight(&report, &tool), None);
        report.shared_worker_slots = 1;
        report
            .plan
            .get_mut(&Function::Verification)
            .ok_or(Error::Denied)?
            .state = State::Draining;
        assert_eq!(load_weight(&report, &tool), None);
        Ok(())
    }

    #[test]
    fn spread_tracks_load_and_bounds_the_influence_of_failures() -> Result<()> {
        let penalty = reliability(&json!({"succeeded":0, "failed":100}));
        assert_eq!(reliability(&Value::Null), 1.0);
        assert_eq!(reliability(&json!({"succeeded":100, "failed":0})), 1.0);
        assert!((0.5..0.55).contains(&penalty));
        let mut equal = 0;
        let mut more_free = 0;
        let mut less_reliable = 0;
        for index in 0..1024 {
            let task = TaskId(index.to_string());
            let other = rank(&task, "b", 1.0)?;
            equal += usize::from(rank(&task, "a", 1.0)? < other);
            more_free += usize::from(rank(&task, "a", 3.0)? < other);
            less_reliable += usize::from(rank(&task, "a", penalty)? < other);
        }
        assert!((420..600).contains(&equal));
        assert!((680..850).contains(&more_free));
        assert!((250..435).contains(&less_reliable));
        Ok(())
    }
}
