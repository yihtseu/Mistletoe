//! Governance protocol assembly over the durable journal.
use crate::{Error, Result};
pub use journal::{journal::*, mcp};
use state::Domain;
const CHUNK_SIZE: usize = crate::protocol::MAX_FRAME - 64;

/// Authority-owned acceptance context. Keep its replay cache for the service lifetime.
pub struct Acceptance<'a> {
    pub peer: crate::PeerId,
    pub local_peer: crate::PeerId,
    pub identity: &'a crate::trust::TrustView,
    pub protocol: &'a str,
    pub replay_cache: &'a identity::mcp_envelope::ReplayCache,
}

impl Acceptance<'_> {
    pub fn actor(
        &self,
        exchange: &Exchange,
        genesis_hash: &str,
        binding: &protocol::TrustBusinessBinding,
        now: u64,
    ) -> Result<crate::PeerId> {
        if matches!(exchange.request, Request::Genesis) {
            return if exchange.delegation.is_some() {
                Err(Error::Denied)
            } else {
                Ok(self.peer)
            };
        }
        if exchange.genesis_hash != genesis_hash {
            return Err(Error::protocol("genesis mismatch"));
        }
        let actor = if let Some(envelope) = &exchange.delegation {
            self.identity.authorize(
                &self.peer.to_string(),
                &binding.audience,
                &binding.service,
                &protocol::TrustRequirement {
                    clubs: Default::default(),
                    permission: Some("mcp_relay".into()),
                },
            )?;
            let (tool, arguments) = journal::mcp::request_tool(&exchange.request)?;
            let request = identity::mcp_envelope::canonical_request(tool, Some(&arguments));
            let verified = identity::mcp_envelope::verify_with_namespace(
                envelope,
                now,
                &identity::mcp_envelope::Expected {
                    gateway: &self.peer.to_string(),
                    peer: &self.local_peer.to_string(),
                    service: self.protocol,
                    tool,
                    allowed_drift_ms: 0,
                    request: &request,
                    replay_cache: self.replay_cache,
                },
                self.identity.state()?.namespace(),
            )
            .map_err(delegation_error)?;
            verified
                .claims()
                .signer
                .parse()
                .map_err(|_| Error::Denied)?
        } else {
            self.peer
        };
        Ok(actor)
    }

    pub fn respond<D: Domain>(
        &self,
        journal: &mut Journal<D>,
        exchange: Exchange,
        now: u64,
    ) -> Result<Response<D>> {
        let actor = self.actor(
            &exchange,
            journal.genesis_hash(),
            &journal.genesis().core.identity,
            now,
        )?;
        match exchange.request {
            Request::Genesis => Ok(Response::genesis(journal.genesis().clone())),
            Request::Snapshot => {
                if !journal
                    .state()
                    .can_read(&actor.to_string(), self.identity.state()?.as_ref())
                {
                    return Err(Error::Denied);
                }
                journal.snapshot()
            }
            Request::Execute { command, history } => {
                match command.verify_with_namespace::<D>(journal.namespace()) {
                    Ok((signer, _)) if signer == actor.to_string() => {}
                    _ => return Err(Error::Denied),
                }
                journal.execute(command, history, self.identity.state()?.as_ref(), now)?;
                journal.snapshot()
            }
        }
    }
}

fn delegation_error(error: identity::mcp_envelope::Error) -> Error {
    use identity::mcp_envelope::Error as Mcp;
    match error {
        Mcp::Format(_) | Mcp::Digest => Error::protocol(error),
        Mcp::Replay => Error::Conflict,
        Mcp::CacheFull | Mcp::CacheUnavailable => Error::Capacity,
        Mcp::SignerMismatch | Mcp::Signature | Mcp::Time(_) | Mcp::Audience(_) => Error::Denied,
    }
}
async fn send_chunked(
    stream: &mut (impl futures::AsyncWrite + Unpin),
    value: &impl serde::Serialize,
) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(Error::protocol)?;
    if bytes.len() > MAX_SNAPSHOT {
        return Err(Error::Capacity);
    }
    let count = bytes.len().div_ceil(CHUNK_SIZE);
    for (sequence, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
        crate::protocol::write_frame(
            stream,
            &JsonFrame {
                json: chunk.to_vec(),
                sequence: sequence as u32,
                last: sequence + 1 == count,
            },
        )
        .await?;
    }
    Ok(())
}
/// One bounded exchange; the caller owns the Node and its lifecycle.
pub async fn request<D: Domain>(
    node: &crate::Node,
    peer: crate::PeerId,
    genesis_hash: &str,
    request: Request,
    protocol: &str,
) -> Result<Response<D>> {
    request_exchange(
        node,
        peer,
        &Exchange {
            genesis_hash: genesis_hash.into(),
            delegation: None,
            request,
        },
        protocol,
    )
    .await
}

/// Send a relay exchange with an optional delegation and verify the pinned reply.
pub async fn request_exchange<D: Domain>(
    node: &crate::Node,
    peer: crate::PeerId,
    request: &Exchange,
    protocol: &str,
) -> Result<Response<D>> {
    protocol::validate_digest(&request.genesis_hash)
        .map_err(|_| Error::protocol("a pinned lowercase genesis SHA-256 is required"))?;
    let mut response = exchange(node, peer, request, protocol).await?;
    response.verify(&request.genesis_hash)?;
    // Never accept a server-supplied identity projection as verified facts.
    response.identity_view = None;
    Ok(response)
}

/// TOFU discovery: the caller has no pinned hash yet, so the serve side skips the
/// pin comparison and the caller must verify the returned genesis locally.
pub async fn discover<D: Domain>(
    node: &crate::Node,
    peer: crate::PeerId,
    protocol: &str,
) -> Result<Response<D>> {
    exchange(
        node,
        peer,
        &Exchange {
            genesis_hash: String::new(),
            delegation: None,
            request: Request::Genesis,
        },
        protocol,
    )
    .await
}

async fn exchange<D: Domain>(
    node: &crate::Node,
    peer: crate::PeerId,
    exchange: &Exchange,
    protocol: &str,
) -> Result<Response<D>> {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let mut stream = node.open_protocol(peer, protocol).await?;
        send_chunked(&mut stream, exchange).await?;
        let mut json = Vec::new();
        for sequence in 0..=MAX_SNAPSHOT / CHUNK_SIZE {
            let reply: JsonFrame = crate::protocol::read_frame(&mut stream).await?;
            if reply.sequence as usize != sequence
                || reply.json.is_empty()
                || json.len().saturating_add(reply.json.len()) > MAX_SNAPSHOT
            {
                return Err(Error::protocol("invalid snapshot chunks"));
            }
            json.extend_from_slice(&reply.json);
            if reply.last {
                return serde_json::from_slice(&json).map_err(Error::protocol);
            }
        }
        Err(Error::Capacity)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub async fn serve<D: Domain>(
    node: &crate::Node,
    journal: std::sync::Arc<tokio::sync::Mutex<Journal<D>>>,
    identity: crate::trust::TrustView,
    protocol: &str,
) -> Result<()> {
    serve_until(node, journal, identity, protocol, std::future::pending()).await
}
/// Stop accepting streams when `stop` completes, then cancel and await every handler.
pub async fn serve_until<D: Domain>(
    node: &crate::Node,
    journal: std::sync::Arc<tokio::sync::Mutex<Journal<D>>>,
    identity: crate::trust::TrustView,
    protocol: &str,
    stop: impl std::future::Future<Output = ()>,
) -> Result<()> {
    use futures::StreamExt;
    let protocol = node.namespace().resolve_protocol(protocol);
    let mut incoming = node.accept_protocol(&protocol)?;
    let mut tasks = tokio::task::JoinSet::new();
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let replay_cache = std::sync::Arc::new(identity::mcp_envelope::ReplayCache::default());
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => break,
            next = incoming.next() => {
                let Some((peer, mut stream)) = next else { break; };
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue; };
                let journal = journal.clone();
                let identity=identity.clone();
                let replay_cache=replay_cache.clone();
                let local_peer=node.peer_id();
                let protocol=protocol.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let result = tokio::time::timeout(std::time::Duration::from_secs(15), async {
                        let mut bytes=Vec::new();
                        loop {
                            let frame:JsonFrame=crate::protocol::read_frame(&mut stream).await?;
                            if frame.sequence as usize != bytes.len().div_ceil(CHUNK_SIZE) || frame.json.is_empty() || bytes.len()+frame.json.len()>MAX_SNAPSHOT || (!frame.last && frame.json.len()!=CHUNK_SIZE) {return Err(Error::Denied);}
                            bytes.extend(frame.json);if frame.last {break;}
                        }
                        let exchange: Exchange = serde_json::from_slice(&bytes).map_err(Error::protocol)?;
                        let mut journal = journal.lock().await;
                        let acceptance = Acceptance { peer, local_peer, identity: &identity, protocol: &protocol, replay_cache: &replay_cache };
                        let reply = match acceptance.respond(&mut journal, exchange, now_ms()?) {
                            Ok(reply) => reply,
                            Err(error) => Response::rejected(error),
                        };
                        drop(journal);
                        send_chunked(&mut stream, &reply).await?;
                        Ok::<(),Error>(())
                    }).await;
                    if !matches!(result, Ok(Ok(()))) { tracing::debug!(%peer, "governance exchange failed"); }
                });
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => { if let Err(error) = result { tracing::error!(%error, "governance task failed"); } }
        }
    }
    drop(incoming);
    tasks.shutdown().await;
    Ok(())
}
