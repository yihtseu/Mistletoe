//! Per-voter hints for outbound workers. No network destinations or task grants
//! come from advertisements. Recheck registration and identity on every read.
use crate::{Domains, Error, Result};
use identity::trust::TrustState;
use protocol::agentic::ToolId;
use serde::Deserialize;
use serde_json::{Value, json};
use state::State;
use std::{
    collections::BTreeMap,
    ops::Bound,
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_WORKERS: usize = 4096;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Heartbeat {
    #[schemars(range(min = 1, max = 120000))]
    ttl_ms: u64,
    #[schemars(range(min = 0, max = 256))]
    slots: u16,
    #[schemars(length(max = 64))]
    tools: Vec<ToolId>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Query {
    tool: Option<ToolId>,
    after: Option<String>,
    #[schemars(range(min = 1, max = 100))]
    limit: Option<usize>,
}

pub(crate) fn heartbeat_schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Heartbeat)).map_err(Error::protocol)
}

pub(crate) fn list_schema() -> Result<Value> {
    serde_json::to_value(schemars::schema_for!(Query)).map_err(Error::protocol)
}

struct Offer {
    expires: Instant,
    slots: u16,
    tools: BTreeMap<ToolId, u64>,
}

#[derive(Default)]
pub(crate) struct Directory(Mutex<BTreeMap<String, Offer>>);

/// Return the current registration generation for this permitted executor.
/// The caller must also verify current identity write access.
pub fn generation(state: &State<Domains>, peer: &str, id: &ToolId) -> Option<u64> {
    let tool = state.domain.agentic.tools.get(id)?;
    (tool.definition.enabled && tool.definition.executors.contains(peer)).then_some(tool.generation)
}

impl Directory {
    pub(crate) fn record(
        &self,
        peer: String,
        heartbeat: Heartbeat,
        state: &State<Domains>,
        trust: &TrustState,
    ) -> Result<Value> {
        if !state.can_write(&peer, trust) {
            return Err(Error::Denied);
        }
        let Heartbeat {
            ttl_ms,
            slots,
            tools,
        } = heartbeat;
        if !(1..=120_000).contains(&ttl_ms) || slots > 256 || tools.len() > 64 {
            return Err(Error::Capacity);
        }
        let mut granted = BTreeMap::new();
        if slots > 0 {
            for id in tools {
                let Some(version) = generation(state, &peer, &id) else {
                    continue;
                };
                if granted.insert(id, version).is_some() {
                    return Err(Error::Denied);
                }
            }
        }
        let response = |slots, ttl_ms| {
            json!({
                "peer":peer,"slots":slots,"ttl_ms":ttl_ms,
                "revision":state.revision,"identity_head":trust.checkpoint().head
            })
        };
        let mut entries = self.0.lock().map_err(|_| Error::AuthorityUnavailable)?;
        let now = Instant::now();
        if granted.is_empty() {
            entries.remove(&peer);
            return Ok(response(0, 0));
        }
        if entries.len() >= MAX_WORKERS && !entries.contains_key(&peer) {
            entries.retain(|_, entry| entry.expires > now);
            if entries.len() >= MAX_WORKERS {
                return Err(Error::Capacity);
            }
        }
        entries.insert(
            peer.clone(),
            Offer {
                expires: now + Duration::from_millis(ttl_ms),
                slots,
                tools: granted,
            },
        );
        Ok(response(slots, ttl_ms))
    }

    pub(crate) fn list(
        &self,
        query: Query,
        state: &State<Domains>,
        trust: &TrustState,
    ) -> Result<Value> {
        let limit = query.limit.unwrap_or(64);
        if !(1..=100).contains(&limit) {
            return Err(Error::Capacity);
        }
        if let Some(tool) = &query.tool {
            protocol::validate_identifier(&tool.0)?;
        }
        let start = query.after.map_or(Bound::Unbounded, Bound::Excluded);
        let entries = self.0.lock().map_err(|_| Error::AuthorityUnavailable)?;
        let now = Instant::now();
        let mut available = entries
            .range((start, Bound::Unbounded))
            .filter_map(|(peer, offer)| {
                let remaining = offer.expires.saturating_duration_since(now).as_millis();
                if remaining == 0 || !state.can_write(peer, trust) {
                    return None;
                }
                let tools: Vec<_> = offer
                    .tools
                    .iter()
                    .filter_map(|(id, version)| {
                        (query.tool.as_ref().is_none_or(|filter| filter == id)
                            && generation(state, peer, id) == Some(*version))
                        .then_some(id)
                    })
                    .collect();
                (!tools.is_empty()).then(|| {
                    json!({
                        "peer":peer,"tools":tools,"slots":offer.slots,"remaining_ms":remaining
                    })
                })
            });
        let workers: Vec<_> = available.by_ref().take(limit).collect();
        let next_after = available
            .next()
            .and_then(|_| workers.last().map(|entry| &entry["peer"]));
        Ok(
            json!({"revision":state.revision,"identity_head":trust.checkpoint().head,"workers":workers,"next_after":next_after}),
        )
    }
}
