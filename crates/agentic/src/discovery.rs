//! Read-only aggregation over configured or signed voter endpoints. Live telemetry
//! is advisory. Only the verified application state can grant tool access.
use crate::{
    Domains, Error, Result,
    adaptive::{Function, Plan, Units},
    bridge::Bridge,
    config::{self, BridgeConfig},
    directory::generation,
};
use identity::trust::TrustState;
use protocol::{TrustCheckpoint, agentic::ToolId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::{State, governance::ConsensusPeer};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use tokio::time::timeout;

pub(crate) mod endpoints;

#[derive(Deserialize, Serialize)]
pub(crate) struct Capacity {
    pub(crate) peer: String,
    pub(crate) revision: u64,
    pub(crate) voting: bool,
    pub(crate) healthy: bool,
    pub(crate) shared_worker_slots: u64,
    pub(crate) plan: Plan,
    pub(crate) in_flight: Units,
    pub(crate) tools: BTreeMap<ToolId, Function>,
}

#[derive(Deserialize)]
struct Worker {
    peer: String,
    tools: BTreeSet<ToolId>,
    slots: u16,
    remaining_ms: u64,
}

#[derive(Deserialize)]
struct Page {
    identity_head: String,
    revision: u64,
    workers: Vec<Worker>,
    next_after: Option<String>,
}

struct Offer {
    tools: BTreeSet<ToolId>,
    slots: u16,
    expires: Instant,
    sources: BTreeSet<String>,
}

impl Offer {
    // A heartbeat has no global sequence number. Do not sum concurrent
    // advertisements or infer that a later response is a newer heartbeat.
    fn merge(&mut self, other: Self) {
        self.tools.retain(|tool| other.tools.contains(tool));
        self.slots = self.slots.min(other.slots);
        self.expires = self.expires.min(other.expires);
        self.sources.extend(other.sources);
    }
}

type Offers = BTreeMap<String, Offer>;

pub(crate) async fn probe_capacity(
    client: &Bridge,
    checkpoint: &TrustCheckpoint,
    revision: u64,
) -> Result<Capacity> {
    let peer = &client.config.node_peer;
    if client
        .member_at(&client.signer().to_string(), checkpoint)
        .await?
        .is_none()
    {
        return Err(Error::Denied);
    }
    let capacity: Capacity = serde_json::from_value(client.call("node_capacity", json!({})).await?)
        .map_err(Error::protocol)?;
    if capacity.peer != *peer || !capacity.voting || capacity.revision != revision {
        return Err(Error::Conflict);
    }
    Ok(capacity)
}

async fn probe(
    client: &Bridge,
    checkpoint: &TrustCheckpoint,
    revision: u64,
) -> Result<(Capacity, Offers)> {
    let peer = &client.config.node_peer;
    let capacity = probe_capacity(client, checkpoint, revision).await?;
    let mut workers = Offers::new();
    let mut after = None;
    loop {
        let sent = Instant::now();
        let page: Page = serde_json::from_value(
            client
                .call("worker_list", json!({"after":after,"limit":100}))
                .await?,
        )
        .map_err(Error::protocol)?;
        if page.revision != revision || page.identity_head != checkpoint.head {
            return Err(Error::Conflict);
        }
        if page.workers.len() > 100 || workers.len() + page.workers.len() > 4096 {
            return Err(Error::Capacity);
        }
        if let Some(next) = &page.next_after
            && (page.workers.len() != 100 || page.workers.last().is_none_or(|w| w.peer != *next))
        {
            return Err(Error::Denied);
        }
        for w in page.workers {
            if !(1..=256).contains(&w.slots)
                || !(1..=120_000).contains(&w.remaining_ms)
                || !(1..=64).contains(&w.tools.len())
                || workers
                    .last_key_value()
                    .is_some_and(|(last, _)| w.peer <= *last)
            {
                return Err(Error::Denied);
            }
            workers.insert(
                w.peer,
                Offer {
                    tools: w.tools,
                    slots: w.slots,
                    expires: sent + Duration::from_millis(w.remaining_ms),
                    sources: BTreeSet::from([peer.clone()]),
                },
            );
        }
        after = page.next_after;
        if after.is_none() {
            return Ok((capacity, workers));
        }
    }
}

fn allow(state: &State<Domains>, trust: &TrustState, capacity: &mut Capacity, offers: &mut Offers) {
    let peer = &capacity.peer;
    capacity.tools.retain(|id, function| {
        matches!(function, Function::Execution | Function::Verification)
            && state.can_write(peer, trust)
            && generation(state, peer, id).is_some()
    });
    offers.retain(|peer, offer| {
        offer
            .tools
            .retain(|id| generation(state, peer, id).is_some());
        !offer.tools.is_empty() && state.can_write(peer, trust)
    });
}

impl Bridge {
    /// Probe one to seven explicitly configured voters in parallel. Require
    /// the same signer, application, signed identity head and voter membership.
    pub async fn discover_workers(&self, candidates: Vec<BridgeConfig>) -> Result<Value> {
        if candidates.is_empty() || candidates.len() > 7 {
            return Err(Error::protocol("discovery requires 1 to 7 candidates"));
        }
        timeout(Duration::from_secs(25), Box::pin(self.discover(candidates)))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn discover(&self, candidates: Vec<BridgeConfig>) -> Result<Value> {
        let pin = self.config.manifest.application_pin()?;
        let anchor = config::endpoint(&self.config.endpoint)?;
        let mut seen = BTreeSet::new();
        let mut urls = BTreeSet::new();
        let mut clients = Vec::new();
        for config in candidates {
            let url = config::endpoint(&config.endpoint)?;
            if config.key_file != self.config.key_file
                || config.manifest.application_pin()? != pin
                || !seen.insert(config.node_peer.clone())
                || !urls.insert(url.to_string())
                || (config.node_peer == self.config.node_peer) != (url == anchor)
            {
                return Err(Error::Denied);
            }
            let client = Bridge::new(config)?;
            if client.signer() != self.signer() {
                return Err(Error::Denied);
            }
            clients.push(client);
        }
        let (snapshot, history) = self.snapshot().await?;
        let state = snapshot.state.ok_or(Error::Denied)?;
        let head = snapshot.proof.and_then(|p| p.head).ok_or(Error::Denied)?;
        let trust = self.config.manifest.verify_history(&history)?;
        let checkpoint = trust.checkpoint();
        let signer = self.signer().to_string();
        if !state.can_read(&signer, &trust) || self.member_at(&signer, checkpoint).await?.is_none()
        {
            return Err(Error::Denied);
        }
        let metrics = self.call("consensus_voters", json!({})).await?;
        let active: BTreeMap<u64, ConsensusPeer> =
            serde_json::from_value(metrics["voters"].clone()).map_err(Error::protocol)?;
        for peer in seen.iter().chain([&self.config.node_peer]) {
            if !state
                .consensus_members
                .iter()
                .any(|(id, p)| &p.peer == peer && active.get(id) == Some(p))
            {
                return Err(Error::Denied);
            }
        }

        let revision = state.revision;
        let mut probes = tokio::task::JoinSet::new();
        for client in clients {
            let checkpoint = checkpoint.clone();
            probes.spawn(async move {
                let result = timeout(
                    Duration::from_secs(5),
                    probe(&client, &checkpoint, revision),
                )
                .await;
                (client.config.node_peer, result)
            });
        }
        let mut voters = BTreeMap::new();
        let mut failures = BTreeMap::new();
        let mut merged = Offers::new();
        while let Some(result) = probes.join_next().await {
            let (peer, result) = result.map_err(Error::protocol)?;
            let reason = match result {
                Err(_) => "timeout",
                Ok(Err(Error::Conflict)) => "stale",
                Ok(Err(_)) => "unavailable",
                Ok(Ok((mut capacity, mut offers))) => {
                    allow(&state, &trust, &mut capacity, &mut offers);
                    for (worker, offer) in offers {
                        match merged.entry(worker) {
                            std::collections::btree_map::Entry::Vacant(slot) => {
                                slot.insert(offer);
                            }
                            std::collections::btree_map::Entry::Occupied(mut slot) => {
                                slot.get_mut().merge(offer)
                            }
                        }
                    }
                    voters.insert(peer, capacity);
                    continue;
                }
            };
            failures.insert(peer, reason);
        }
        if voters.is_empty() {
            return Err(Error::AuthorityUnavailable);
        }
        let (current, identity) = self.current().await?;
        if identity != *checkpoint || current.proof.and_then(|p| p.head) != Some(head) {
            return Err(Error::Conflict);
        }
        let observed_ms = journal::journal::now_ms()?;
        let now = Instant::now();
        let workers: Vec<_> = merged.into_iter().filter_map(|(peer,offer)| {
            let remaining_ms = offer.expires.saturating_duration_since(now).as_millis();
            (remaining_ms > 0 && !offer.tools.is_empty()).then(||json!({
                "peer":peer,"tools":offer.tools,"slots":offer.slots,"sources":offer.sources,"remaining_ms":remaining_ms
            }))
        }).collect();
        let failures: Vec<_> = failures
            .into_iter()
            .map(|(peer, reason)| json!({"peer":peer,"reason":reason}))
            .collect();
        Ok(
            json!({"revision":revision,"checkpoint":checkpoint,"observed_ms":observed_ms,
            "voters":voters.into_values().collect::<Vec<_>>(),"workers":workers,"failures":failures}),
        )
    }
}
