// OpenRaft trait signatures require its concrete, unboxed error types.
use super::{Cluster, Peer, TypeConfig};
use crate::{
    Error, Node, Result,
    journal::{Exchange, JsonFrame, Request, Response},
    protocol::{read_frame, write_frame},
};
use futures::{AsyncRead, AsyncWrite, StreamExt};
use openraft::{
    RaftNetwork, RaftNetworkFactory,
    error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable},
    network::RPCOption,
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use state::Domain;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};
const MAX_RPC: usize = crate::journal::MAX_SNAPSHOT;
// This is the existing receiver limit. The JSON envelope may span multiple
// bounded protobuf frames even though this is one OpenRaft chunk.
pub(super) const SNAPSHOT_CHUNK: usize = 64 * 1024;
pub(super) const INSTALL_RPC_MS: u64 = 60_000;
const HANDLER_LIMIT: Duration = Duration::from_secs(15);
const INSTALL_LIMIT: Duration = Duration::from_millis(INSTALL_RPC_MS - 5_000);
type RpcError<E = openraft::error::Infallible> = RPCError<u64, Peer, RaftError<u64, E>>;
type RpcResult<T, E = openraft::error::Infallible> = std::result::Result<T, RpcError<E>>;
#[derive(Serialize, Deserialize)]
struct Envelope {
    cluster: String,
    sender: u64,
    payload: Rpc,
}
#[derive(Serialize, Deserialize)]
pub(super) enum Rpc {
    Response {
        actor: String,
    },
    Execute {
        command: crate::journal::SignedCommand,
        history: crate::journal::TrustHistory,
    },
    Read {
        actor: String,
    },
    Clock {
        time_ms: u64,
    },
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<u64>),
    Snapshot(InstallSnapshotRequest<TypeConfig>),
}
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum ForwardError {
    Classified(protocol::ClientFailure),
    Other(String),
}

impl Rpc {
    fn send_limit(&self, option: &RPCOption) -> Duration {
        match self {
            Self::Snapshot(req) if !req.done => option.hard_ttl().min(Duration::from_secs(5)),
            _ => option.hard_ttl(),
        }
    }

    fn handler_limit(&self) -> Duration {
        match self {
            Self::Snapshot(req) if req.done => INSTALL_LIMIT,
            _ => HANDLER_LIMIT,
        }
    }
}
impl From<Error> for ForwardError {
    fn from(error: Error) -> Self {
        match error {
            Error::Conflict => Self::Classified(error.failure()),
            other => Self::Other(other.to_string()),
        }
    }
}
#[derive(Clone)]
pub struct Network {
    pub node: Arc<Node>,
    pub cluster: String,
}
pub struct Connection {
    network: Network,
    target: u64,
    peer: Peer,
}
impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Connection;
    async fn new_client(&mut self, target: u64, node: &Peer) -> Connection {
        Connection {
            network: self.clone(),
            target,
            peer: node.clone(),
        }
    }
}
static SENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Process-wide bytes written as consensus JSON payloads, before framing.
pub fn consensus_payload_bytes() -> u64 {
    SENT.load(std::sync::atomic::Ordering::Relaxed)
}

async fn send<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
    max: usize,
) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(super::err)?;
    if bytes.len() > max {
        return Err(Error::Capacity);
    }
    let count = bytes.len().div_ceil(60000);
    for (index, chunk) in bytes.chunks(60000).enumerate() {
        write_frame(
            stream,
            &JsonFrame {
                json: chunk.to_vec(),
                sequence: index as u32,
                last: index + 1 == count,
            },
        )
        .await?;
        SENT.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}
async fn receive<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> Result<T> {
    let mut bytes = Vec::new();
    let mut expected = 0;
    loop {
        let frame: JsonFrame = read_frame(stream).await?;
        if frame.sequence != expected
            || frame.json.is_empty()
            || bytes.len() + frame.json.len() > max
        {
            return Err(Error::Denied);
        }
        bytes.extend(frame.json);
        if frame.last {
            break;
        }
        expected += 1;
    }
    serde_json::from_slice(&bytes).map_err(super::err)
}
impl Connection {
    async fn rpc<T: DeserializeOwned, E: std::error::Error + DeserializeOwned>(
        &self,
        sender: u64,
        payload: Rpc,
        option: RPCOption,
    ) -> std::result::Result<T, Box<RpcError<E>>> {
        let deadline = payload.send_limit(&option);
        let operation = async {
            let mut stream = open_stream(
                &self.network.node,
                &self.peer,
                option.soft_ttl().min(deadline),
            )
            .await?;
            send(
                &mut stream,
                &Envelope {
                    cluster: self.network.cluster.clone(),
                    sender,
                    payload,
                },
                MAX_RPC,
            )
            .await?;
            receive::<std::result::Result<T, RaftError<u64, E>>>(&mut stream, MAX_RPC).await
        };
        match timeout(deadline, operation).await {
            Ok(Ok(value)) => {
                value.map_err(|e| Box::new(RPCError::RemoteError(RemoteError::new(self.target, e))))
            }
            Ok(Err(error)) => Err(Box::new(RPCError::Unreachable(Unreachable::new(&error)))),
            Err(error) => Err(Box::new(RPCError::Unreachable(Unreachable::new(&error)))),
        }
    }
}
impl RaftNetwork<TypeConfig> for Connection {
    async fn append_entries(
        &mut self,
        req: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> RpcResult<AppendEntriesResponse<u64>> {
        self.rpc(req.vote.leader_id.node_id, Rpc::Append(req), option)
            .await
            .map_err(|error| *error)
    }
    async fn vote(
        &mut self,
        req: VoteRequest<u64>,
        option: RPCOption,
    ) -> RpcResult<VoteResponse<u64>> {
        self.rpc(req.vote.leader_id.node_id, Rpc::Vote(req), option)
            .await
            .map_err(|error| *error)
    }
    async fn install_snapshot(
        &mut self,
        req: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> RpcResult<InstallSnapshotResponse<u64>, InstallSnapshotError> {
        self.rpc(req.vote.leader_id.node_id, Rpc::Snapshot(req), option)
            .await
            .map_err(|error| *error)
    }
}
// Do not acknowledge a reference that this follower cannot replay. Let
// Raft retry after identity synchronization instead of failing its apply loop.
// This is only an availability check. Storage verifies the signed command.
fn check_prefix<D: Domain>(cluster: &Cluster<D>, pin: &protocol::TrustCheckpoint) -> Result<()> {
    if !cluster.store.has_identity_prefix(pin) {
        return Err(Error::AuthorityUnavailable);
    }
    Ok(())
}

fn validate_snapshot(sender: u64, req: &InstallSnapshotRequest<TypeConfig>) -> Result<()> {
    if req.vote.leader_id.node_id != sender
        || req.data.len() > SNAPSHOT_CHUNK
        || req.offset.saturating_add(req.data.len() as u64)
            > journal::consensus::MAX_RAFT_SNAPSHOT as u64
    {
        return Err(Error::Denied);
    }
    Ok(())
}

async fn serve_rpc<D: Domain>(
    cluster: &Cluster<D>,
    peer: crate::PeerId,
    stream: &mut crate::Stream,
    protocol: &str,
) -> Result<()> {
    let start = Instant::now();
    // Never extend the read or authentication deadline for an untrusted stream.
    let envelope = timeout_at(start + HANDLER_LIMIT, async {
        let envelope: Envelope = receive(stream, MAX_RPC).await?;
        if envelope.cluster != cluster.cluster || !cluster.accepts(envelope.sender, peer).await {
            return Err(Error::Denied);
        }
        Ok(envelope)
    })
    .await
    .map_err(|_| Error::Timeout)??;
    let limit = envelope.payload.handler_limit();
    timeout_at(start + limit, async {
        match envelope.payload {
            Rpc::Response { actor } => {
                let response = cluster
                    .response(actor.parse().map_err(super::err)?)
                    .await
                    .map_err(ForwardError::from);
                send(stream, &response, MAX_RPC).await
            }
            Rpc::Execute { command, history } => {
                let actor = command
                    .verify_with_namespace::<D>(cluster.node.namespace())?
                    .0;
                let exchange = Exchange {
                    genesis_hash: cluster.cluster.clone(),
                    delegation: None,
                    request: Request::Execute { command, history },
                };
                let response = cluster
                    .execute(actor.parse().map_err(super::err)?, exchange, protocol)
                    .await
                    .map_err(ForwardError::from);
                send(stream, &response, MAX_RPC).await
            }
            Rpc::Clock { time_ms } => {
                let accepted = clock_matches(time_ms, crate::journal::now_ms()?);
                send(stream, &accepted, MAX_RPC).await
            }
            Rpc::Read { actor } => {
                let response = cluster
                    .snapshot(actor.parse().map_err(super::err)?)
                    .await
                    .map_err(ForwardError::from);
                send(stream, &response, MAX_RPC).await
            }
            Rpc::Append(req) => {
                if req.vote.leader_id.node_id != envelope.sender {
                    return Err(Error::Denied);
                }
                #[derive(Deserialize)]
                struct Pin {
                    identity: protocol::TrustCheckpoint,
                }
                for entry in &req.entries {
                    if let openraft::EntryPayload::Normal(command) = &entry.payload
                        && command.identity.records.is_empty()
                    {
                        let pin: Pin =
                            serde_json::from_slice(&command.command.payload).map_err(super::err)?;
                        check_prefix(cluster, &pin.identity)?;
                    }
                }
                send(stream, &cluster.raft.append_entries(req).await, MAX_RPC).await
            }
            Rpc::Vote(req) => {
                if req.vote.leader_id.node_id != envelope.sender {
                    return Err(Error::Denied);
                }
                send(stream, &cluster.raft.vote(req).await, MAX_RPC).await
            }
            Rpc::Snapshot(req) => {
                validate_snapshot(envelope.sender, &req)?;
                if req.offset == 0
                    && let Some((_, hint)) = req.meta.snapshot_id.split_once(':')
                {
                    let pin = serde_json::from_str(hint).map_err(super::err)?;
                    check_prefix(cluster, &pin)?;
                }
                send(stream, &cluster.raft.install_snapshot(req).await, MAX_RPC).await
            }
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub async fn serve_until<D: Domain>(
    cluster: Arc<Cluster<D>>,
    protocol: &str,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    let protocol = cluster.node.namespace().resolve_protocol(protocol);
    let mut rpc = cluster
        .node
        .accept_protocol(&cluster.node.namespace().raft_protocol())?;
    let mut governance = cluster.node.accept_protocol(&protocol)?;
    let capacity = Arc::new(Semaphore::new(128));
    let mut tasks = JoinSet::new();
    tokio::pin!(stop);
    loop {
        tokio::select! {
         _ = &mut stop => break,
         next=rpc.next()=>{
          let Some((peer,mut stream))=next else {break;};
          let Ok(permit)=capacity.clone().try_acquire_owned()else{continue;};let cluster=cluster.clone();let protocol=protocol.clone();
          tasks.spawn(async move {
              let _permit = permit;
              if let Err(error) = serve_rpc(&cluster, peer, &mut stream, &protocol).await {
                  tracing::debug!(%peer, code = ?error.failure().code, "raft RPC rejected");
              }
          });
         }
         next=governance.next()=>{
          let Some((peer,mut stream))=next else {break;};
          let Ok(permit)=capacity.clone().try_acquire_owned()else{continue;};let cluster=cluster.clone();let protocol=protocol.clone();
          tasks.spawn(async move{let _permit=permit;let result=timeout(Duration::from_secs(30),async{
           let exchange:Exchange=receive(&mut stream,crate::journal::MAX_SNAPSHOT).await?;
           let result=async {
            match &exchange.request {
                Request::Genesis=>{
                    if exchange.delegation.is_some() {return Err(Error::Denied);}
                    Ok(Response::<D>::genesis(cluster.store.genesis().await))
                },
                Request::Snapshot=>{
                    let actor=cluster.actor(peer,&exchange,&protocol).await?;
                    cluster.response(actor).await
                },
                Request::Execute{command,..}=>{
                    let command=command.clone();
                    let applied=cluster.execute(peer,exchange,&protocol).await?;
                    if let Some(error)=applied.error {return Err(Error::Protocol(error));}
                    let actor=command.verify_with_namespace::<D>(cluster.node.namespace())?.0.parse().map_err(super::err)?;
                    cluster.response(actor).await
                },
            }
           }.await;
           let response=match result {Ok(response)=>response,Err(e)=>Response::<D>::rejected(e)};
           send(&mut stream,&response,crate::journal::MAX_SNAPSHOT).await
          }).await;if !matches!(result,Ok(Ok(()))){tracing::debug!(%peer,"consensus governance request ended");}});
         }
         Some(result)=tasks.join_next(),if !tasks.is_empty()=>{if let Err(error)=result{tracing::error!(%error,"consensus handler failed");}}
        }
    }
    drop((rpc, governance));
    tasks.shutdown().await;
    Ok(())
}

async fn open_stream(node: &Node, peer: &Peer, budget: Duration) -> Result<crate::Stream> {
    let remote = peer.peer.parse().map_err(super::err)?;
    let addresses = peer
        .addresses
        .iter()
        .map(|address| address.parse().map_err(super::err))
        .collect::<Result<Vec<_>>>()?;
    node.dial_candidates(remote, addresses, budget).await?;
    node.open_protocol(remote, &node.namespace().raft_protocol())
        .await
}

pub(super) async fn forward_request<T: DeserializeOwned, D: Domain>(
    cluster: &Cluster<D>,
    peer: Peer,
    payload: Rpc,
) -> Result<T> {
    let operation = async {
        let mut stream = open_stream(&cluster.node, &peer, Duration::from_secs(10)).await?;
        send(
            &mut stream,
            &Envelope {
                cluster: cluster.cluster.clone(),
                sender: cluster.id,
                payload,
            },
            MAX_RPC,
        )
        .await?;
        receive::<std::result::Result<T, ForwardError>>(&mut stream, crate::journal::MAX_SNAPSHOT)
            .await?
            .map_err(|error| match error {
                ForwardError::Classified(failure)
                    if failure.code == protocol::ClientErrorCode::Conflict =>
                {
                    Error::Conflict
                }
                ForwardError::Classified(failure) => super::err(failure.message),
                ForwardError::Other(message) => super::err(message),
            })
    };
    timeout(Duration::from_secs(15), operation)
        .await
        .map_err(|_| Error::Timeout)?
}

/// Maximum accepted wall-clock disagreement for a proposed governance command.
const MAX_CLOCK_SKEW_MS: u64 = 5_000;

fn clock_matches(proposed: u64, local: u64) -> bool {
    proposed.abs_diff(local) <= MAX_CLOCK_SKEW_MS
}

fn clock_quorum(
    configs: &[std::collections::BTreeSet<u64>],
    accepted: &std::collections::BTreeSet<u64>,
) -> bool {
    !configs.is_empty()
        && configs
            .iter()
            .all(|voters| voters.intersection(accepted).count() > voters.len() / 2)
}

/// Check the exact timestamp that will enter the log, using authenticated voters.
/// This is a CFT clock check, not Byzantine evidence or an external time source.
pub(super) async fn validate_clock<D: Domain>(cluster: &Cluster<D>, time_ms: u64) -> Result<()> {
    let membership = cluster.raft.metrics().borrow().membership_config.clone();
    let configs = membership.membership().get_joint_config();
    let mut accepted = std::collections::BTreeSet::new();
    if clock_matches(time_ms, crate::journal::now_ms()?) {
        accepted.insert(cluster.id);
    }
    let mut pending = futures::stream::FuturesUnordered::new();
    for id in membership
        .membership()
        .voter_ids()
        .filter(|id| *id != cluster.id)
    {
        let peer = membership
            .membership()
            .get_node(&id)
            .ok_or(Error::Denied)?
            .clone();
        pending.push(async move {
            let result = async {
                let mut stream = open_stream(
                    &cluster.node,
                    &peer,
                    Duration::from_millis(MAX_CLOCK_SKEW_MS) / 2,
                )
                .await?;
                send(
                    &mut stream,
                    &Envelope {
                        cluster: cluster.cluster.clone(),
                        sender: cluster.id,
                        payload: Rpc::Clock { time_ms },
                    },
                    MAX_RPC,
                )
                .await?;
                receive::<bool>(&mut stream, MAX_RPC).await
            }
            .await;
            (id, result)
        });
    }
    timeout(Duration::from_millis(MAX_CLOCK_SKEW_MS), async {
        while !clock_quorum(configs, &accepted) {
            match pending.next().await {
                Some((id, Ok(true))) => {
                    accepted.insert(id);
                }
                Some(_) => {}
                None => return Err(Error::Denied),
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::Timeout)??;
    if cluster.raft.metrics().borrow().membership_config != membership
        || !clock_matches(time_ms, crate::journal::now_ms()?)
    {
        return Err(Error::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;

    fn segment(offset: u64, done: bool) -> InstallSnapshotRequest<TypeConfig> {
        InstallSnapshotRequest {
            vote: openraft::Vote::new_committed(2, 1),
            meta: Default::default(),
            offset,
            data: vec![255; SNAPSHOT_CHUNK],
            done,
        }
    }

    #[tokio::test]
    async fn maximum_snapshot_segment_round_trips_across_bounded_frames() -> Result<()> {
        let config = super::super::raft_config()?;
        assert_eq!(config.snapshot_max_chunk_size, SNAPSHOT_CHUNK as u64);
        let offset = (journal::consensus::MAX_RAFT_SNAPSHOT - SNAPSHOT_CHUNK) as u64;
        let envelope = Envelope {
            cluster: "test".into(),
            sender: 1,
            payload: Rpc::Snapshot(segment(offset, true)),
        };
        let mut wire = futures::io::Cursor::new(Vec::new());
        send(&mut wire, &envelope, MAX_RPC).await?;
        assert!(wire.position() > protocol::MAX_FRAME as u64);
        wire.set_position(0);
        let decoded: Envelope = receive(&mut wire, MAX_RPC).await?;
        let Rpc::Snapshot(mut req) = decoded.payload else {
            return Err(Error::Denied);
        };
        validate_snapshot(decoded.sender, &req)?;
        assert_eq!(req.offset, offset);
        assert_eq!(req.data, vec![255; SNAPSHOT_CHUNK]);
        assert!(req.done);
        assert!(validate_snapshot(2, &req).is_err());
        req.offset += 1;
        assert!(validate_snapshot(1, &req).is_err());
        req.offset = u64::MAX;
        assert!(validate_snapshot(1, &req).is_err());
        req.offset = 0;
        req.data.push(0);
        assert!(validate_snapshot(1, &req).is_err());
        Ok(())
    }

    #[test]
    fn only_final_snapshot_acknowledgement_gets_install_budget() -> Result<()> {
        let config = super::super::raft_config()?;
        let option = RPCOption::new(config.install_snapshot_timeout());
        let chunk = Rpc::Snapshot(segment(0, false));
        let last = Rpc::Snapshot(segment(SNAPSHOT_CHUNK as u64, true));
        assert_eq!(chunk.send_limit(&option), Duration::from_secs(5));
        assert_eq!(chunk.handler_limit(), HANDLER_LIMIT);
        assert!(last.handler_limit() > chunk.handler_limit());
        assert!(last.send_limit(&option) > last.handler_limit());
        let vote = Rpc::Vote(VoteRequest::new(openraft::Vote::new(2, 1), None));
        let budget = RPCOption::new(Duration::from_millis(config.heartbeat_interval));
        assert_eq!(vote.send_limit(&budget), budget.hard_ttl());
        assert_eq!(vote.handler_limit(), HANDLER_LIMIT);
        assert_eq!(chunk.send_limit(&budget), budget.hard_ttl());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn snapshot_transfer_tolerates_slow_final_ack_on_loopback() -> Result<()> {
        async fn listener() -> Result<Arc<Node>> {
            let mut cfg = node::NodeConfig::new(protocol::Namespace::builtin());
            cfg.listen = vec!["/ip4/127.0.0.1/tcp/0".parse().map_err(super::super::err)?];
            Ok(Arc::new(
                Node::start(crate::Identity::generate(), cfg).await?,
            ))
        }

        let source = listener().await?;
        let replica = listener().await?;
        let mut incoming = replica.accept_protocol(&replica.namespace().raft_protocol())?;
        let mut client = Network {
            node: source.clone(),
            cluster: "transfer".into(),
        }
        .new_client(
            2,
            &Peer {
                peer: replica.peer_id().to_string(),
                addresses: replica
                    .addresses()
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            },
        )
        .await;
        let config = super::super::raft_config()?;
        let vote = openraft::Vote::new_committed(1, 1);
        // The pattern repeats at a different offset in each full segment.
        let bytes: Vec<_> = (0..7 * 1024 * 1024 + 37).map(|i| (i % 251) as u8).collect();
        let request = async {
            let mut chunks = bytes
                .chunks(config.snapshot_max_chunk_size as usize)
                .peekable();
            let mut offset = 0;
            while let Some(chunk) = chunks.next() {
                let req = InstallSnapshotRequest {
                    vote,
                    meta: Default::default(),
                    offset,
                    data: chunk.to_vec(),
                    done: chunks.peek().is_none(),
                };
                let ack = client
                    .install_snapshot(req, RPCOption::new(config.install_snapshot_timeout()))
                    .await
                    .map_err(super::super::err)?;
                assert_eq!(ack.vote, vote);
                offset += chunk.len() as u64;
            }
            Ok::<_, Error>(())
        };
        let reply = async {
            let mut assembled = Vec::new();
            loop {
                let (peer, mut stream) = incoming.next().await.ok_or(Error::Stopped)?;
                assert_eq!(peer, source.peer_id());
                let envelope: Envelope = receive(&mut stream, MAX_RPC).await?;
                assert_eq!(envelope.cluster, "transfer");
                let Rpc::Snapshot(req) = envelope.payload else {
                    return Err(Error::Denied);
                };
                validate_snapshot(envelope.sender, &req)?;
                assert_eq!(req.offset, assembled.len() as u64);
                assembled.extend(req.data);
                if req.done {
                    assert_eq!(assembled, bytes);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                let ack: std::result::Result<_, RaftError<u64, InstallSnapshotError>> =
                    Ok(InstallSnapshotResponse { vote: req.vote });
                send(&mut stream, &ack, MAX_RPC).await?;
                if req.done {
                    return Ok::<_, Error>(());
                }
            }
        };
        let result = timeout(Duration::from_secs(90), async {
            tokio::try_join!(request, reply)
        })
        .await;
        drop(incoming);
        source.shutdown().await?;
        replica.shutdown().await?;
        result.map_err(|_| Error::Timeout)??;
        Ok(())
    }
}

#[cfg(test)]
mod clock_tests {
    use super::{MAX_CLOCK_SKEW_MS, clock_matches, clock_quorum};

    #[test]
    fn clock_bounds_reject_both_directions_without_overflow() {
        let now = MAX_CLOCK_SKEW_MS * 2;
        assert!(clock_matches(now + MAX_CLOCK_SKEW_MS, now));
        assert!(clock_matches(now - MAX_CLOCK_SKEW_MS, now));
        assert!(!clock_matches(now + MAX_CLOCK_SKEW_MS + 1, now));
        assert!(!clock_matches(now - MAX_CLOCK_SKEW_MS - 1, now));
        assert!(!clock_matches(u64::MAX, 0));
        assert!(!clock_matches(0, u64::MAX));
    }

    #[test]
    fn clock_quorum_requires_each_joint_majority_and_excludes_learners() {
        let configs = vec![[1, 2, 3].into(), [3, 4, 5].into()];
        assert!(!clock_quorum(&configs, &[1, 2, 6, 7].into()));
        assert!(!clock_quorum(&configs, &[1, 3].into()));
        assert!(clock_quorum(&configs, &[1, 3, 4].into()));
        assert!(!clock_quorum(&[], &[1].into()));
        assert!(!clock_quorum(&[Default::default()], &[1].into()));
    }
}

#[cfg(test)]
mod clock_network_tests {
    use super::{MAX_CLOCK_SKEW_MS, validate_clock};
    use crate::{
        Identity, Node,
        consensus::{Cluster, Peer},
        governance::State,
        journal::now_ms,
    };
    use node::NodeConfig;
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn authenticated_voters_check_clock_and_missing_majority_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(Duration::from_secs(30), async {
            let dir = tempfile::tempdir()?;
            let admin = Identity::generate();
            let roots = crate::protocol::TrustGenesis {
                namespace: protocol::Namespace::builtin(),
                quorum: 1,
                founders: vec![crate::protocol::TrustFounder {
                    member: "chair".into(),
                    club: "club".into(),
                    public_key: admin.public_key().to_bytes(),
                }],
            };
            let pin = identity::trust::TrustState::genesis_digest(&roots)?;
            let log = crate::trust::TrustLog::open_with_namespace(
                &dir.path().join("identity"),
                &roots,
                &pin,
                protocol::Namespace::builtin(),
            )?;
            log.mark_current()?;
            let view = log.view(Duration::from_secs(60))?;
            let log = Arc::new(tokio::sync::Mutex::new(log));
            let genesis =
                State::<state::EmptyDomain>::new(crate::protocol::TrustBusinessBinding {
                    genesis: pin,
                    namespace: "clock".into(),
                    service: "clock".into(),
                    club: "club".into(),
                    audience: admin.peer_id().to_string(),
                })?;
            let mut nodes = Vec::new();
            for _ in 0..3 {
                nodes.push(Arc::new(
                    Node::start(
                        Identity::generate(),
                        NodeConfig::new(protocol::Namespace::builtin()),
                    )
                    .await?,
                ));
            }
            let peers: BTreeMap<_, _> = nodes
                .iter()
                .enumerate()
                .map(|(i, node)| {
                    (
                        (i + 1) as u64,
                        Peer {
                            peer: node.peer_id().to_string(),
                            addresses: node.addresses().iter().map(ToString::to_string).collect(),
                        },
                    )
                })
                .collect();
            let mut clusters = Vec::new();
            let mut serving = tokio::task::JoinSet::new();
            for (i, node) in nodes.into_iter().enumerate() {
                let cluster = Cluster::start(
                    (i + 1) as u64,
                    node,
                    &dir.path().join(format!("clock-{i}")),
                    genesis.clone(),
                    peers.clone(),
                    (log.clone(), view.clone()),
                )
                .await?;
                serving.spawn(cluster.clone().serve(crate::journal::PROTOCOL));
                clusters.push(cluster);
            }
            tokio::task::yield_now().await;
            clusters[0].initialize().await?;
            let leader = loop {
                let mut ready = None;
                for cluster in &clusters {
                    if cluster.raft.ensure_linearizable().await.is_ok() {
                        ready = Some(cluster.clone());
                        break;
                    }
                }
                if let Some(cluster) = ready {
                    break cluster;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            validate_clock(&leader, now_ms()?).await?;
            assert!(
                validate_clock(&leader, now_ms()? + MAX_CLOCK_SKEW_MS * 4)
                    .await
                    .is_err()
            );
            assert!(
                validate_clock(&leader, now_ms()? - MAX_CLOCK_SKEW_MS * 4)
                    .await
                    .is_err()
            );
            serving.shutdown().await;
            assert!(validate_clock(&leader, now_ms()?).await.is_err());
            for cluster in &clusters {
                assert_eq!(cluster.store.state().await.revision, 0);
                cluster.shutdown().await?;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        })
        .await?
    }
}
