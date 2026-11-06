//! Shared CLI/JNI/Tauri identity client. The caller owns the Node and durable cache.
use crate::{Identity, Multiaddr, Node, PeerId, Result};
use authority::journal::{self, Command, Request, SignedCommand, TrustedCommand};
pub use authority::trust::{TrustLog, TrustView, request, synchronize};
pub use identity::trust::{TrustState, sign};
pub use protocol::{
    TrustAction, TrustCheckpoint, TrustGenesis, TrustRecord, TrustRequest, TrustResponse,
};
use state::{Domain, governance::Action};
/// Use the business response's anchored identity position to send only missing identity history.
pub async fn execute<D: Domain>(
    node: &Node,
    peer: PeerId,
    genesis: &str,
    identity: &Identity,
    log: &TrustLog,
    action: Action<D>,
    protocol: &str,
) -> Result<journal::Response<D>> {
    let snapshot = journal::request::<D>(node, peer, genesis, Request::Snapshot, protocol).await?;
    let state = snapshot.state.ok_or(crate::Error::Denied)?;
    let proof = snapshot.proof.ok_or(crate::Error::Denied)?;
    let command = SignedCommand::sign_with_namespace(
        identity,
        TrustedCommand {
            genesis: genesis.into(),
            previous: proof.head.ok_or(crate::Error::Denied)?,
            identity: log.state().checkpoint().clone(),
            command: Command {
                revision: state.revision,
                expires_ms: journal::now_ms()?.saturating_add(30_000),
                action,
            },
        },
        node.namespace(),
    )?;
    let mut response = journal::request(
        node,
        peer,
        genesis,
        Request::Execute {
            command,
            history: log.history_since(proof.identity.as_ref())?,
        },
        protocol,
    )
    .await?;
    if let Some(state) = &response.state {
        response.identity_view = Some(state.identity_presentation(log.state())?);
    }
    Ok(response)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "protocol::Namespace::is_default")]
    pub namespace: protocol::Namespace,
    pub genesis: TrustGenesis,
    pub genesis_hash: String,
    #[serde(default)]
    pub log: std::path::PathBuf,
    pub address: String,
    pub peer: String,
}
impl Config {
    pub fn open(&self) -> Result<TrustLog> {
        TrustLog::open_with_namespace(
            &self.log,
            &self.genesis,
            &self.genesis_hash,
            self.namespace.clone(),
        )
    }
    pub async fn synchronize(&self, node: &Node, log: &tokio::sync::Mutex<TrustLog>) -> Result<()> {
        let (address, peer) = crate::endpoint(&self.address, &self.peer)?;
        node.dial(address).await?;
        synchronize(node, peer, log).await
    }
}
#[derive(serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Inspect,
    Sync,
    Draft { action: TrustAction },
    Sign { record: TrustRecord },
    Submit { record: TrustRecord },
}
pub struct Input {
    pub config: Config,
    pub operation: Operation,
}
impl<'de> serde::Deserialize<'de> for Input {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum Request {
            Inspect { config: Config },
            Sync { config: Config },
            Draft { config: Config, action: TrustAction },
            Sign { config: Config, record: TrustRecord },
            Submit { config: Config, record: TrustRecord },
        }
        let (config, operation) = match Request::deserialize(deserializer)? {
            Request::Inspect { config } => (config, Operation::Inspect),
            Request::Sync { config } => (config, Operation::Sync),
            Request::Draft { config, action } => (config, Operation::Draft { action }),
            Request::Sign { config, record } => (config, Operation::Sign { record }),
            Request::Submit { config, record } => (config, Operation::Submit { record }),
        };
        Ok(Self { config, operation })
    }
}
pub async fn execute_identity(identity: Identity, input: Input) -> Result<serde_json::Value> {
    let log = tokio::sync::Mutex::new(input.config.open()?);
    if matches!(input.operation, Operation::Inspect) {
        return serde_json::to_value(log.lock().await.state())
            .map_err(|e| crate::Error::Protocol(e.to_string()));
    }
    let node = Node::start(
        identity.clone(),
        crate::NodeConfig {
            namespace: input.config.namespace.clone(),
            ..Default::default()
        },
    )
    .await?;
    let result = async {
        input.config.synchronize(&node, &log).await?;
        match input.operation {
            Operation::Inspect => Err(crate::Error::Denied),
            Operation::Sync => serde_json::to_value(log.lock().await.state())
                .map_err(|e| crate::Error::Protocol(e.to_string())),
            Operation::Draft { action } => {
                serde_json::to_value(log.lock().await.state().draft(action))
                    .map_err(|e| crate::Error::Protocol(e.to_string()))
            }
            Operation::Sign { mut record } => {
                let checkpoint = log.lock().await.state().checkpoint().clone();
                if record.genesis != checkpoint.genesis
                    || record.previous != checkpoint.head
                    || Some(record.sequence) != checkpoint.sequence.checked_add(1)
                {
                    return Err(crate::Error::Denied);
                }
                crate::management::review_record_with_namespace(
                    &input.config.genesis,
                    &input.config.genesis_hash,
                    &record,
                    node.namespace(),
                )?;
                identity::trust::sign_with_namespace(&mut record, &identity, node.namespace())?;
                serde_json::to_value(record).map_err(|e| crate::Error::Protocol(e.to_string()))
            }
            Operation::Submit { record } => {
                let mut projected = log.lock().await.state().clone();
                projected.apply(&record)?;
                let response = request(
                    &node,
                    input
                        .config
                        .peer
                        .parse()
                        .map_err(|_| crate::Error::Denied)?,
                    TrustRequest::Append { record },
                )
                .await?;
                if let Some(error) = response.error {
                    return Err(crate::Error::Protocol(error));
                }
                input.config.synchronize(&node, &log).await?;
                let log = log.lock().await;
                if log.state().checkpoint().sequence < projected.checkpoint().sequence {
                    return Err(crate::Error::Denied);
                }
                serde_json::to_value(log.state()).map_err(|e| crate::Error::Protocol(e.to_string()))
            }
        }
    }
    .await;
    node.shutdown().await?;
    result
}

/// Offline audit only: this proves a prefix, never that no later revocation exists.
pub fn review(genesis: TrustGenesis, pinned: &str, records: &[TrustRecord]) -> Result<TrustState> {
    review_with_namespace(genesis, pinned, records, &protocol::Namespace::default())
}
pub fn review_with_namespace(
    genesis: TrustGenesis,
    pinned: &str,
    records: &[TrustRecord],
    namespace: &protocol::Namespace,
) -> Result<TrustState> {
    let mut state = TrustState::new_with_namespace(&genesis, pinned, namespace.clone())?;
    for record in records {
        state.apply(record)?;
    }
    Ok(state)
}

fn parse_authority(address: &str, peer: &str) -> Result<(Multiaddr, PeerId)> {
    crate::endpoint(address, peer)
}

fn unwrap_genesis<T>(error: Option<String>, genesis: Option<T>) -> Result<T> {
    match (error, genesis) {
        (Some(error), _) => Err(crate::Error::Protocol(error)),
        (None, Some(genesis)) => Ok(genesis),
        (None, None) => Err(crate::Error::Denied),
    }
}

/// TOFU bootstrap: fetch the identity genesis over an authenticated connection,
/// then pin it to the digest recomputed locally from the returned content.
pub async fn fetch_identity_genesis(
    node: &Node,
    address: &str,
    peer: &str,
) -> Result<(TrustGenesis, String)> {
    let (address, peer) = parse_authority(address, peer)?;
    node.dial(address).await?;
    let response = request(node, peer, TrustRequest::Genesis).await?;
    let genesis = unwrap_genesis(response.error, response.genesis)?;
    let pin = TrustState::genesis_digest(&genesis)?;
    TrustState::new(&genesis, &pin)?;
    Ok((genesis, pin))
}

/// TOFU bootstrap for a business chain: fetch the pinned genesis state, verify its
/// binding against the already-confirmed identity pin and this server's peer, then
/// pin the digest recomputed locally from the returned content.
pub async fn fetch_business_genesis<D: Domain>(
    node: &Node,
    address: &str,
    peer: &str,
    identity_pin: &str,
    protocol: &str,
) -> Result<(state::State<D>, String)> {
    let (address, peer) = parse_authority(address, peer)?;
    node.dial(address).await?;
    let response = journal::discover::<D>(node, peer, protocol).await?;
    let genesis = unwrap_genesis(response.error, response.genesis)?;
    let binding = &genesis.core.identity;
    if binding.genesis != identity_pin {
        return Err(crate::Error::Denied);
    }
    if binding.audience != peer.to_string() {
        return Err(crate::Error::Denied);
    }
    let pin =
        crate::protocol::digest(&serde_json::to_vec(&genesis).map_err(crate::Error::protocol)?);
    Ok((genesis, pin))
}

/// Fetch and replay the authenticated identity source, returning only records after
/// the supplied verified anchor and the current checkpoint. No local signing key or
/// durable caller log is needed. The genesis pin comes from the business binding.
pub async fn history_since(
    node: &Node,
    peer: PeerId,
    genesis_hash: &str,
    checkpoint: Option<&TrustCheckpoint>,
) -> Result<(journal::TrustHistory, TrustCheckpoint)> {
    history_since_with_namespace(genesis_hash, checkpoint, node.namespace(), |query| {
        request(node, peer, query)
    })
    .await
}

#[cfg(test)]
async fn history_since_with<F, Fut>(
    genesis_hash: &str,
    checkpoint: Option<&TrustCheckpoint>,
    fetch: F,
) -> Result<(journal::TrustHistory, TrustCheckpoint)>
where
    F: FnMut(TrustRequest) -> Fut,
    Fut: std::future::Future<Output = Result<TrustResponse>>,
{
    history_since_with_namespace(
        genesis_hash,
        checkpoint,
        &protocol::Namespace::default(),
        fetch,
    )
    .await
}

async fn history_since_with_namespace<F, Fut>(
    genesis_hash: &str,
    checkpoint: Option<&TrustCheckpoint>,
    namespace: &protocol::Namespace,
    mut fetch: F,
) -> Result<(journal::TrustHistory, TrustCheckpoint)>
where
    F: FnMut(TrustRequest) -> Fut,
    Fut: std::future::Future<Output = Result<TrustResponse>>,
{
    let response = fetch(TrustRequest::Genesis).await?;
    let mut observed = response.checkpoint;
    let genesis = unwrap_genesis(response.error, response.genesis)?;
    let mut state = TrustState::new_with_namespace(&genesis, genesis_hash, namespace.clone())?;
    let anchor = checkpoint
        .cloned()
        .unwrap_or_else(|| state.checkpoint().clone());
    if anchor.genesis != genesis_hash || observed.genesis != genesis_hash {
        return Err(crate::Error::Denied);
    }
    let mut anchored = state.checkpoint() == &anchor;
    let mut records = Vec::new();
    loop {
        let previous = state.checkpoint().clone();
        let response = fetch(TrustRequest::Read {
            checkpoint: previous.clone(),
        })
        .await?;
        if response.error.is_some()
            || response.checkpoint.genesis != genesis_hash
            || response.checkpoint.sequence < observed.sequence
            || (response.checkpoint.sequence == observed.sequence
                && response.checkpoint != observed)
            || response.records.len() > crate::protocol::MAX_TRUST_PAGE
        {
            return Err(crate::Error::Denied);
        }
        observed = response.checkpoint.clone();
        for record in response.records {
            state.apply(&record)?;
            if anchored {
                records.push(record);
            } else if state.checkpoint() == &anchor {
                anchored = true;
            }
        }
        if state.checkpoint() == &response.checkpoint {
            if !anchored {
                return Err(crate::Error::Denied);
            }
            return Ok((
                journal::TrustHistory { genesis, records },
                response.checkpoint,
            ));
        }
        if state.checkpoint().sequence <= previous.sequence
            || state.checkpoint().sequence >= response.checkpoint.sequence
        {
            return Err(crate::Error::Denied);
        }
    }
}

#[cfg(test)]
mod history_tests {
    use super::*;
    use protocol::{MAX_TRUST_PAGE, TrustFounder};

    fn history() -> (TrustGenesis, String, Vec<TrustRecord>, Vec<TrustCheckpoint>) {
        let root = Identity::generate();
        let genesis = TrustGenesis {
            federation: "history-test".into(),
            quorum: 1,
            founders: vec![TrustFounder {
                member: "chair".into(),
                club: "club".into(),
                public_key: root.public_key().encode_protobuf(),
            }],
        };
        let pin = TrustState::genesis_digest(&genesis).unwrap();
        let mut state = TrustState::new(&genesis, &pin).unwrap();
        let mut records = Vec::new();
        let mut checkpoints = vec![state.checkpoint().clone()];
        for _ in 0..=MAX_TRUST_PAGE {
            let mut record = state.draft(TrustAction::ConfirmMember {
                member: "chair".into(),
                club: "club".into(),
                device: None,
                evidence: "manual".into(),
                verifier: None,
            });
            sign(&mut record, &root).unwrap();
            state.apply(&record).unwrap();
            records.push(record);
            checkpoints.push(state.checkpoint().clone());
        }
        (genesis, pin, records, checkpoints)
    }

    fn reply(
        genesis: &TrustGenesis,
        records: &[TrustRecord],
        checkpoints: &[TrustCheckpoint],
        query: TrustRequest,
    ) -> TrustResponse {
        let (genesis, records) = match query {
            TrustRequest::Genesis => (Some(genesis.clone()), Vec::new()),
            TrustRequest::Read { checkpoint } => {
                assert_eq!(&checkpoint, &checkpoints[checkpoint.sequence as usize]);
                (
                    None,
                    records
                        .iter()
                        .skip(checkpoint.sequence as usize)
                        .take(MAX_TRUST_PAGE)
                        .cloned()
                        .collect(),
                )
            }
            _ => panic!("history must never append"),
        };
        TrustResponse {
            checkpoint: checkpoints.last().unwrap().clone(),
            genesis,
            records,
            error: None,
        }
    }

    #[tokio::test]
    async fn history_since_verifies_pages_and_returns_only_records_after_anchor() {
        let (genesis, pin, records, checkpoints) = history();
        for anchor in [None, Some(&checkpoints[3]), checkpoints.last()] {
            let (history, current) = history_since_with(&pin, anchor, |query| {
                std::future::ready(Ok(reply(&genesis, &records, &checkpoints, query)))
            })
            .await
            .unwrap();
            assert_eq!(&current, checkpoints.last().unwrap());
            assert_eq!(
                history.records,
                records[anchor.map_or(0, |c| c.sequence as usize)..]
            );
        }
        let mut fork = checkpoints[3].clone();
        fork.head = "f".repeat(64);
        let mut future = checkpoints.last().unwrap().clone();
        future.sequence += 1;
        for anchor in [&fork, &future] {
            assert!(
                history_since_with(&pin, Some(anchor), |query| {
                    std::future::ready(Ok(reply(&genesis, &records, &checkpoints, query)))
                })
                .await
                .is_err()
            );
        }
        assert!(
            history_since_with(&"0".repeat(64), None, |query| {
                std::future::ready(Ok(reply(&genesis, &records, &checkpoints, query)))
            })
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn history_since_rejects_untrusted_pages() {
        let (genesis, pin, records, checkpoints) = history();
        for invalid in [
            "error",
            "genesis",
            "rollback",
            "empty-rollback",
            "oversized",
            "stalled",
            "head",
            "signature",
        ] {
            let result = history_since_with(&pin, None, |query| {
                let read = matches!(query, TrustRequest::Read { .. });
                let mut response = reply(&genesis, &records, &checkpoints, query);
                if read {
                    match invalid {
                        "error" => response.error = Some("unavailable".into()),
                        "genesis" => response.checkpoint.genesis = "0".repeat(64),
                        "rollback" => response.checkpoint = checkpoints[0].clone(),
                        "empty-rollback" => {
                            response.checkpoint = checkpoints[0].clone();
                            response.records.clear();
                        }
                        "oversized" => response.records.push(records[0].clone()),
                        "stalled" => response.records.clear(),
                        "head" => response.checkpoint.head = "0".repeat(64),
                        "signature" => response.records[0].signatures[0].signature[0] ^= 1,
                        _ => unreachable!(),
                    }
                }
                std::future::ready(Ok(response))
            })
            .await;
            assert!(result.is_err(), "accepted {invalid}");
        }
    }
}
