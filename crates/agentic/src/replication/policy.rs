//! Reconcile explicit evidence digests across the current voter roster.
use super::{MAX_BYTES, MAX_FILES, read, upload};
use crate::{Error, Result, SERVICE, bridge::Bridge, config, content};
use serde::Deserialize;
use serde_json::{Value, json};
use state::governance::ConsensusPeer;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::timeout;

const PROBE: Duration = Duration::from_secs(10);
type Roster = BTreeMap<u64, ConsensusPeer>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub seeds: Vec<PathBuf>,
    #[serde(default)]
    pub discover: bool,
    pub digests: Vec<String>,
    pub replicas: usize,
    #[serde(default)]
    pub draining: BTreeSet<String>,
    pub interval_secs: u64,
    pub source_store: Option<PathBuf>,
}

async fn view(client: &Bridge) -> Result<(Roster, protocol::TrustCheckpoint)> {
    let (snapshot, checkpoint) = client.current().await?;
    let state = snapshot.state.ok_or(Error::Denied)?;
    let actor = client.signer().to_string();
    let admin = client.trust_at(&checkpoint).await?.permits(
        &actor,
        &client.config.manifest.audience,
        SERVICE,
        "admin",
    );
    if !admin || client.member_at(&actor, &checkpoint).await?.is_none() {
        return Err(Error::Denied);
    }
    let metrics = client.call("consensus_voters", json!({})).await?;
    let voters: Roster =
        serde_json::from_value(metrics["voters"].clone()).map_err(Error::protocol)?;
    if metrics["stable"] != true
        || metrics["learners"] != json!([])
        || !voters.values().any(|v| v.peer == client.config.node_peer)
        || voters != state.consensus_members
    {
        return Err(Error::Conflict);
    }
    Ok((voters, checkpoint))
}

impl Policy {
    fn validate(&self) -> Result<()> {
        if !(1..=7).contains(&self.seeds.len())
            || !(1..=7).contains(&self.replicas)
            || !(1..=MAX_FILES).contains(&self.digests.len())
            || !(1..=86_400).contains(&self.interval_secs)
            || self.digests.iter().collect::<BTreeSet<_>>().len() != self.digests.len()
        {
            return Err(Error::protocol(
                "invalid evidence policy limits or duplicate digest",
            ));
        }
        for digest in &self.digests {
            protocol::validate_digest(digest)?;
        }
        for peer in &self.draining {
            peer.parse::<identity::PeerId>().map_err(Error::protocol)?;
        }
        Ok(())
    }

    async fn clients(&self) -> Result<(Roster, Vec<Bridge>)> {
        self.validate()?;
        let mut seeds = Vec::<Bridge>::new();
        let mut seen = BTreeSet::new();
        for path in &self.seeds {
            let seed = Bridge::new(config::read_json(path)?)?;
            if !seen.insert(seed.config.node_peer.clone()) {
                return Err(Error::Conflict);
            }
            if let Some(first) = seeds.first()
                && (first.signer() != seed.signer()
                    || first.config.manifest.application_pin()?
                        != seed.config.manifest.application_pin()?)
            {
                return Err(Error::Denied);
            }
            seeds.push(seed);
        }
        let mut anchor = None;
        for seed in &seeds {
            if let Ok(Ok(view)) = timeout(PROBE, view(seed)).await {
                anchor = Some((seed, view));
                break;
            }
        }
        let (seed, (roster, checkpoint)) = anchor.ok_or(Error::AuthorityUnavailable)?;
        if self.discover {
            let discovered = seed.discover_voters().await?;
            for config in discovered {
                if seen.insert(config.node_peer.clone()) {
                    seeds.push(Bridge::new(config)?);
                }
            }
        }
        let mut clients = Vec::new();
        for client in seeds {
            if !roster.values().any(|v| v.peer == client.config.node_peer) {
                continue;
            }
            if let Ok(Ok((current, identity))) = timeout(PROBE, view(&client)).await
                && current == roster
                && identity == checkpoint
            {
                clients.push(client);
            }
        }
        if clients.is_empty() {
            return Err(Error::AuthorityUnavailable);
        }
        Ok((roster, clients))
    }
}

impl Policy {
    async fn source(
        &self,
        digest: &str,
        nodes: &[&Bridge],
        present: &BTreeSet<&String>,
    ) -> Option<Vec<u8>> {
        for node in nodes {
            if present.contains(&node.config.node_peer)
                && let Ok(Ok(bytes)) = timeout(PROBE, read(node, digest)).await
            {
                return Some(bytes);
            }
        }
        let path = self.source_store.clone()?;
        let id = digest.to_owned();
        tokio::task::spawn_blocking(move || content::read_bounded(&path, &id, MAX_BYTES))
            .await
            .ok()?
            .ok()
    }

    async fn place(&self, digest: &str, clients: &[Bridge]) -> Value {
        let mut ranked = clients.iter().collect::<Vec<_>>();
        // Rendezvous hashing changes only affected placements on voter turnover.
        ranked.sort_by_cached_key(|node| {
            std::cmp::Reverse(protocol::digest(
                format!("{digest}/{}", node.config.node_peer).as_bytes(),
            ))
        });
        let mut present = BTreeSet::new();
        let mut writable = BTreeSet::new();
        let mut unavailable = BTreeSet::new();
        for client in &ranked {
            let peer = &client.config.node_peer;
            let check = client.call("evidence_check", json!({"digest":digest}));
            match timeout(PROBE, check).await {
                Ok(Ok(status)) if status["digest"] == digest && status["state"] == "present" => {
                    present.insert(peer);
                }
                Ok(Ok(status))
                    if status["digest"] == digest
                        && matches!(status["state"].as_str(), Some("missing" | "corrupt")) =>
                {
                    writable.insert(peer);
                }
                _ => {
                    unavailable.insert(peer);
                }
            }
        }
        let mut verified = Vec::new();
        let mut repaired = Vec::new();
        let mut source = None;
        for target in &ranked {
            let peer = &target.config.node_peer;
            if verified.len() >= self.replicas {
                break;
            }
            if self.draining.contains(peer) {
                continue;
            }
            if present.contains(peer) {
                verified.push(peer);
                continue;
            }
            if !writable.contains(peer) {
                continue;
            }
            if source.is_none() {
                source = self.source(digest, &ranked, &present).await;
            }
            let Some(bytes) = source.as_deref() else {
                continue;
            };
            let repair = async {
                upload(target, bytes, true).await?;
                read(target, digest).await.map(|_| ())
            };
            if matches!(timeout(Duration::from_secs(90), repair).await, Ok(Ok(()))) {
                repaired.push(peer);
                verified.push(peer);
            } else {
                unavailable.insert(peer);
            }
        }
        json!({"digest":digest,"satisfied":verified.len() == self.replicas,
            "verified":verified,"repaired":repaired,"unavailable":unavailable})
    }

    /// A shortfall is reflected in the result even when another digest in the
    /// same sweep was repaired successfully.
    pub async fn reconcile(&self) -> Result<Value> {
        let (roster, clients) = self.clients().await?;
        let mut objects = Vec::new();
        let mut complete = true;
        for digest in &self.digests {
            let result = self.place(digest, &clients).await;
            complete &= result["satisfied"] == true;
            objects.push(result);
        }
        // Never report a completed migration against a superseded roster.
        let (current, _) = timeout(PROBE, view(&clients[0]))
            .await
            .map_err(|_| Error::Timeout)??;
        if current != roster {
            return Err(Error::Conflict);
        }
        Ok(
            json!({"complete":complete,"replicas":self.replicas,"objects":objects,
            "active":clients.iter().map(|c|&c.config.node_peer).collect::<Vec<_>>()}),
        )
    }
}

/// Run immediately, then sleep between sweeps. Reload policy and bridge
/// configs each time so operators can drain nodes before retirement.
pub async fn run(path: &Path, once: bool) -> Result<()> {
    loop {
        let policy: Policy = config::read_json(path)?;
        policy.validate()?;
        let result = tokio::select! {
            result = policy.reconcile() => result,
            _ = tokio::signal::ctrl_c() => return if once { Err(Error::Stopped) } else { Ok(()) },
        };
        match result {
            Ok(report) => {
                println!("{report}");
                if once {
                    return if report["complete"] == true {
                        Ok(())
                    } else {
                        Err(Error::protocol("evidence replica shortfall"))
                    };
                }
            }
            Err(error) if once => return Err(error),
            Err(error) => eprintln!("evidence sweep failed: {error}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(policy.interval_secs)) => (),
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}
