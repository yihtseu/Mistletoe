//! Ask the current voters over authenticated streams. A voter signs only its
//! own listener and a fresh challenge, never a URL supplied by the requester.
use crate::{
    Domains, Error, Result,
    bridge::Bridge,
    config::{self, BridgeConfig},
    server::Runtime,
};
use federation::{Cluster, Federation, Identity};
use protocol::{JsonFrame, TrustCheckpoint, read_frame, write_frame};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use state::governance::ConsensusPeer;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, Semaphore},
    task::JoinSet,
    time::timeout,
};

const RPC: Duration = Duration::from_secs(3);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    challenge: String,
    application: String,
    checkpoint: TrustCheckpoint,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    peer: String,
    endpoint: String,
    #[serde(with = "protocol::base64_pad")]
    key: Vec<u8>,
    #[serde(with = "protocol::base64_pad")]
    signature: Vec<u8>,
}

impl Query {
    fn message(&self, peer: &str, endpoint: &str) -> Result<Vec<u8>> {
        serde_json::to_vec(&("mistletoe/mcp-endpoint/v1", self, peer, endpoint))
            .map_err(Error::protocol)
    }
    fn verify(&self, signed: &Signed) -> Result<()> {
        identity::verify_device_signature(
            &signed.peer,
            &signed.key,
            &self.message(&signed.peer, &signed.endpoint)?,
            &signed.signature,
        )
    }
    fn sign(&self, cluster: &Cluster<Domains>, key: &Identity, endpoint: &str) -> Result<Signed> {
        let peer = key.peer_id().to_string();
        uuid::Uuid::parse_str(&self.challenge).map_err(Error::protocol)?;
        if self.application != cluster.cluster
            || self.checkpoint != *cluster.identity.1.state()?.checkpoint()
            || cluster
                .voters()
                .get(&cluster.id)
                .is_none_or(|p| p.peer != peer)
        {
            return Err(Error::Denied);
        }
        Ok(Signed {
            signature: key.sign(&self.message(&peer, endpoint)?)?,
            key: key.public_key().to_bytes(),
            peer,
            endpoint: endpoint.to_owned(),
        })
    }
}

fn frame(value: &impl Serialize) -> Result<JsonFrame> {
    Ok(JsonFrame {
        json: serde_json::to_vec(value).map_err(Error::protocol)?,
        sequence: 0,
        last: true,
    })
}
fn parse<T: serde::de::DeserializeOwned>(frame: JsonFrame) -> Result<T> {
    // The base64-encoded ML-DSA-65 public key and signature alone need about 7 KiB.
    if frame.sequence != 0 || !frame.last || frame.json.len() > 16 * 1024 {
        return Err(Error::Denied);
    }
    serde_json::from_slice(&frame.json).map_err(Error::protocol)
}

fn protocol(cluster: &Cluster<Domains>) -> String {
    format!(
        "{}/mcp-endpoint/1",
        cluster.node.namespace().node_protocol()
    )
}

/// Own the stream listener separately from Runtime so draining cannot leave
/// a strong runtime reference or a serving task behind.
pub(crate) struct Service {
    endpoint: String,
    serving: Mutex<JoinSet<()>>,
    queries: Semaphore,
}

impl Service {
    pub(crate) fn start(
        federation: &Federation<Domains>,
        key: &Identity,
        listen: std::net::SocketAddr,
        public: Option<String>,
    ) -> Result<Self> {
        let endpoint = match public {
            None => format!("http://{listen}/mcp"),
            Some(public) => {
                let url = config::endpoint(&public)?;
                if url.scheme() != "https"
                    || url.query().is_some()
                    || public.len() > 1024
                    || url.path() != format!("/mcp/{}", key.peer_id())
                {
                    return Err(Error::protocol(
                        "advertise an HTTPS URL ending in /mcp/<local peer id>",
                    ));
                }
                url.to_string()
            }
        };
        let cluster = federation.cluster().ok_or(Error::Denied)?;
        let mut incoming = cluster.node.accept_protocol(&protocol(cluster))?;
        let cluster = Arc::downgrade(cluster);
        let mut serving = JoinSet::new();
        let local = endpoint.clone();
        let key = key.clone();
        serving.spawn(async move {
            let mut handlers = JoinSet::new();
            while let Some((sender, mut stream)) = incoming.next().await {
                while handlers.try_join_next().is_some() {}
                if handlers.len() >= 16 {
                    continue;
                }
                let Some(cluster) = cluster.upgrade() else {
                    break;
                };
                if !cluster
                    .voters()
                    .values()
                    .any(|p| p.peer == sender.to_string())
                {
                    continue;
                }
                let local = local.clone();
                let key = key.clone();
                handlers.spawn(async move {
                    let _ = timeout(RPC, async {
                        let query: Query = parse(read_frame(&mut stream).await?)?;
                        let answer = query.sign(&cluster, &key, &local)?;
                        write_frame(&mut stream, &frame(&answer)?).await
                    })
                    .await;
                });
            }
        });
        Ok(Self {
            endpoint,
            serving: Mutex::new(serving),
            queries: Semaphore::new(2),
        })
    }
    pub(crate) async fn stop(&self) {
        self.serving.lock().await.shutdown().await;
    }

    pub(crate) async fn answer(
        &self,
        runtime: &Runtime,
        actor: identity::PeerId,
        input: Value,
    ) -> Result<Value> {
        let _permit = self.queries.try_acquire().map_err(|_| Error::Capacity)?;
        let query: Query = serde_json::from_value(input).map_err(Error::protocol)?;
        let cluster = runtime.federation.cluster().ok_or(Error::Denied)?;
        let own = query.sign(cluster, &runtime.key, &self.endpoint)?;
        let state = runtime.current_state(actor).await?;
        let mut answers = vec![own];
        let mut jobs = JoinSet::new();
        for (id, peer) in cluster.voters() {
            if id == cluster.id || state.consensus_members.get(&id) != Some(&peer) {
                continue;
            }
            let cluster = cluster.clone();
            let query = query.clone();
            jobs.spawn(async move {
                timeout(RPC, async {
                    let target = peer.peer.parse().map_err(Error::protocol)?;
                    let addresses = peer
                        .addresses
                        .iter()
                        .map(|a| a.parse().map_err(Error::protocol))
                        .collect::<Result<Vec<_>>>()?;
                    cluster.node.dial_candidates(target, addresses, RPC).await?;
                    let mut stream = cluster
                        .node
                        .open_protocol(target, &protocol(&cluster))
                        .await?;
                    write_frame(&mut stream, &frame(&query)?).await?;
                    let answer: Signed = parse(read_frame(&mut stream).await?)?;
                    if answer.peer != peer.peer {
                        return Err(Error::Denied);
                    }
                    query.verify(&answer)?;
                    Ok(answer)
                })
                .await
            });
        }
        while let Some(response) = jobs.join_next().await {
            if let Ok(Ok(Ok(answer))) = response {
                answers.push(answer);
            }
        }
        serde_json::to_value(answers).map_err(Error::protocol)
    }
}

fn local_roster(peer: &ConsensusPeer, host: &str) -> bool {
    let prefix = match host {
        "127.0.0.1" => "/ip4/127.0.0.1/",
        "[::1]" => "/ip6/::1/",
        _ => return false,
    };
    !peer.addresses.is_empty()
        && peer.addresses.iter().all(|address| {
            let Some(tail) = address.strip_prefix(prefix) else {
                return false;
            };
            match tail.split('/').collect::<Vec<_>>().as_slice() {
                ["tcp", port, "p2p", id] | ["udp", port, "quic-v1", "p2p", id] => {
                    *id == peer.peer && port.parse::<u16>().is_ok_and(|p| p > 0)
                }
                _ => false,
            }
        })
}

// A signature authenticates the author. It does not make arbitrary network
// destinations safe. Keep remote discovery on the operator's pinned origin.
fn allowed(
    anchor: &reqwest::Url,
    source: &ConsensusPeer,
    peer: &ConsensusPeer,
    url: &reqwest::Url,
) -> bool {
    if url.query().is_some() {
        return false;
    }
    match (anchor.scheme(), url.scheme()) {
        ("https", "https") => {
            url.origin() == anchor.origin() && url.path() == format!("/mcp/{}", peer.peer)
        }
        ("http", "http") => {
            let Some(host) = anchor.host_str() else {
                return false;
            };
            url.host_str() == Some(host)
                && url.port().is_some_and(|port| port >= 1024)
                && url.path() == "/mcp"
                && local_roster(source, host)
                && local_roster(peer, host)
        }
        _ => false,
    }
}

impl Bridge {
    /// Refresh endpoints from one pinned bridge. Do not cache ports across
    /// roster changes, identity revocations, or voter restarts.
    pub async fn discover_voters(&self) -> Result<Vec<BridgeConfig>> {
        Ok(self.refresh_voters().await?.0)
    }

    async fn refresh_voters(&self) -> Result<(Vec<BridgeConfig>, BTreeSet<String>)> {
        timeout(Duration::from_secs(16), Box::pin(self.endpoints()))
            .await
            .map_err(|_| Error::Timeout)?
    }

    async fn endpoints(&self) -> Result<(Vec<BridgeConfig>, BTreeSet<String>)> {
        let (response, checkpoint) = self.current().await?;
        let state = response.state.ok_or(Error::Denied)?;
        let desired = state.core.consensus_members;
        let anchor = config::endpoint(&self.config.endpoint)?;
        let source = desired
            .values()
            .find(|p| p.peer == self.config.node_peer)
            .ok_or(Error::Denied)?;
        let query = Query {
            challenge: uuid::Uuid::new_v4().to_string(),
            application: self.config.manifest.application_pin()?,
            checkpoint,
        };
        let raw = self.call("voter_endpoints", json!(query)).await?;
        let answers: Vec<Signed> = serde_json::from_value(raw).map_err(Error::protocol)?;
        if answers.is_empty() || answers.len() > desired.len() {
            return Err(Error::Denied);
        }
        let mut endpoints = BTreeMap::new();
        let mut urls = BTreeSet::from([anchor.to_string()]);
        let mut missing: BTreeSet<_> = desired.values().map(|p| p.peer.clone()).collect();
        for answer in answers {
            let peer = desired
                .values()
                .find(|p| p.peer == answer.peer)
                .ok_or(Error::Denied)?;
            query.verify(&answer)?;
            if answer.peer == self.config.node_peer {
                if endpoints.insert(answer.peer, anchor.to_string()).is_some() {
                    return Err(Error::Denied);
                }
                continue;
            }
            let url = config::endpoint(&answer.endpoint)?;
            if !allowed(&anchor, source, peer, &url) {
                continue;
            }
            if !urls.insert(url.to_string())
                || endpoints.insert(answer.peer, url.to_string()).is_some()
            {
                return Err(Error::Denied);
            }
        }
        if !endpoints.contains_key(&self.config.node_peer) {
            return Err(Error::Denied);
        }
        let mut jobs = JoinSet::new();
        for (node_peer, endpoint) in endpoints {
            let client = Bridge::new(BridgeConfig {
                node_peer,
                endpoint,
                pinned_voters: Some(desired.clone()),
                ..self.config.clone()
            })?;
            if client.signer() != self.signer() {
                return Err(Error::Denied);
            }
            let checkpoint = query.checkpoint.clone();
            jobs.spawn(async move {
                let verified = timeout(
                    RPC,
                    client.member_at(&client.signer().to_string(), &checkpoint),
                )
                .await;
                matches!(verified, Ok(Ok(Some(_)))).then_some(client.config)
            });
        }
        let mut verified = Vec::new();
        while let Some(result) = jobs.join_next().await {
            if let Some(config) = result.map_err(Error::protocol)? {
                missing.remove(&config.node_peer);
                verified.push(config);
            }
        }
        if missing.contains(&self.config.node_peer) {
            return Err(Error::AuthorityUnavailable);
        }
        verified.sort_by(|a, b| a.node_peer.cmp(&b.node_peer));
        Ok((verified, missing))
    }

    pub async fn discover_network(&self) -> Result<Value> {
        let (voters, missing) = self.refresh_voters().await?;
        let mut report = self.discover_workers(voters).await?;
        let failures = report["failures"].as_array_mut().ok_or(Error::Denied)?;
        failures.extend(
            missing
                .into_iter()
                .map(|peer| json!({"peer":peer,"reason":"no_verified_endpoint"})),
        );
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_endpoints_cannot_change_remote_origin_or_cross_into_loopback() -> Result<()> {
        let source = ConsensusPeer {
            peer: "anchor".into(),
            addresses: vec!["/ip4/127.0.0.1/tcp/1234/p2p/anchor".into()],
        };
        let mut peer = ConsensusPeer {
            peer: "voter".into(),
            addresses: vec!["/ip4/127.0.0.1/tcp/1235/p2p/voter".into()],
        };
        let remote = config::endpoint("https://office.example/mcp/anchor")?;
        let local = config::endpoint("http://127.0.0.1:9000/mcp")?;
        let voter = config::endpoint("http://127.0.0.1:9001/mcp")?;
        assert!(allowed(&local, &source, &peer, &voter));
        assert!(!allowed(&remote, &source, &peer, &voter));
        assert!(allowed(
            &remote,
            &source,
            &peer,
            &config::endpoint("https://office.example/mcp/voter")?
        ));
        for bad in [
            "https://other.example/mcp/voter",
            "https://office.example:8080/mcp/voter",
            "https://office.example/mcp/other",
            "https://office.example/mcp/voter?q=1",
            "http://127.0.0.1:80/mcp",
            "http://127.0.0.1:9001/admin",
            "http://127.0.0.1:9001/mcp?admin=true",
            "http://127.0.0.2:9001/mcp",
        ] {
            let url = config::endpoint(bad)?;
            assert!(!allowed(&remote, &source, &peer, &url));
            assert!(!allowed(&local, &source, &peer, &url));
        }
        peer.addresses
            .push("/ip4/192.168.1.1/tcp/1235/p2p/voter".into());
        assert!(!allowed(&local, &source, &peer, &voter));
        Ok(())
    }

    #[test]
    fn signature_binds_endpoint_challenge_and_application() -> Result<()> {
        let key = Identity::generate();
        let peer = key.peer_id().to_string();
        let endpoint = "http://127.0.0.1:9999/mcp".to_owned();
        let query = Query {
            challenge: uuid::Uuid::new_v4().to_string(),
            application: protocol::digest(b"app"),
            checkpoint: TrustCheckpoint {
                genesis: protocol::digest(b"root"),
                sequence: 1,
                head: protocol::digest(b"head"),
            },
        };
        let signed = Signed {
            signature: key.sign(&query.message(&peer, &endpoint)?)?,
            peer,
            endpoint,
            key: key.public_key().to_bytes(),
        };
        let mut signed: Signed = parse(frame(&signed)?)?;
        query.verify(&signed)?;
        let mut other = query.clone();
        other.challenge = uuid::Uuid::new_v4().to_string();
        assert!(other.verify(&signed).is_err());
        other = query.clone();
        other.application = protocol::digest(b"other");
        assert!(other.verify(&signed).is_err());
        signed.endpoint.push('x');
        assert!(query.verify(&signed).is_err());
        Ok(())
    }
}
