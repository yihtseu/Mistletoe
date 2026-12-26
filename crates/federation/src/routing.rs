//! Bilateral, single-hop exchange. Each domain is identified by a pinned identity
//! genesis digest. Its operator designates a gateway key which may attest work on
//! that domain's behalf. A foreign peer gains no local membership or voting rights.
//! Hosts must refresh the short-lived pins from their trusted configuration and
//! revoke a compromised gateway immediately. Discovery only supplies addresses.

use crate::{Error, Identity, Result, workers::PortableTask};
use futures::AsyncWriteExt;
use identity::{PeerId, PublicKey};
use journal::journal::now_ms;
use node::{AddressProtocol, Multiaddr, Node, Stream};
use protocol::{JsonFrame, digest, read_frame, validate_digest, write_frame};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};

/// Register on the gateway node with `node.accept_protocol(PROTOCOL)`.
pub const PROTOCOL: &str = "/mistletoe/domain-route/1";
pub const MAX_DOMAINS: usize = 32;
pub const MAX_ADDRESSES: usize = 4;
pub const MAX_LIFETIME_MS: u64 = 300_000;
const MAX_ACCEPTED: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Payload {
    Task(Box<PortableTask>),
    /// Digest of externally stored evidence. Consumers must verify the content
    /// against the digest and correlate it with the expected operation.
    Evidence {
        operation: String,
        digest: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    source: String,
    target: String,
    expires_ms: u64,
    payload: Payload,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    request: Request,
    #[serde(with = "protocol::base64_pad")]
    signature: Vec<u8>,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(Error::protocol)
}

impl Request {
    fn signing_bytes(&self) -> Result<Vec<u8>> {
        encode(&(PROTOCOL, self))
    }

    fn delivery_key(&self, now: u64) -> Result<String> {
        if self.expires_ms <= now || self.expires_ms - now > MAX_LIFETIME_MS {
            return Err(Error::Denied);
        }
        let key = match &self.payload {
            Payload::Task(task) => {
                task.validate(now)?;
                if task.source != self.source || task.target != self.target {
                    return Err(Error::Denied);
                }
                encode(&(&self.source, "task", &task.operation, task.lease.attempt))?
            }
            Payload::Evidence { operation, digest } => {
                validate_digest(operation)?;
                validate_digest(digest)?;
                encode(&(&self.source, "evidence", operation, digest))?
            }
        };
        Ok(digest(&key))
    }
}

struct Route {
    key: PublicKey,
    expires_ms: u64,
    addresses: Vec<Multiaddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delivery {
    Accepted,
    Duplicate,
}

pub struct Router {
    local: String,
    gateway: Identity,
    routes: BTreeMap<String, Route>,
    accepted: BTreeMap<String, (String, u64)>,
}

impl Router {
    pub fn new(genesis: String, gateway: Identity) -> Result<Self> {
        validate_digest(&genesis)?;
        Ok(Self {
            local: genesis,
            gateway,
            routes: BTreeMap::new(),
            accepted: BTreeMap::new(),
        })
    }

    /// Explicit trust only. Refreshing a pin also replaces its address cache.
    pub fn pin(&mut self, genesis: String, key: PublicKey, expires_ms: u64) -> Result<()> {
        validate_digest(&genesis)?;
        let now = now_ms()?;
        if genesis == self.local
            || key.to_peer_id() == self.gateway.peer_id()
            || expires_ms <= now
            || expires_ms - now > MAX_LIFETIME_MS
        {
            return Err(Error::Denied);
        }
        self.routes.retain(|_, route| route.expires_ms > now);
        if self.routes.len() >= MAX_DOMAINS && !self.routes.contains_key(&genesis) {
            return Err(Error::Capacity);
        }
        self.routes.insert(
            genesis,
            Route {
                key,
                expires_ms,
                addresses: Vec::new(),
            },
        );
        Ok(())
    }

    pub fn revoke(&mut self, genesis: &str) {
        self.routes.remove(genesis);
    }

    fn route(&self, genesis: &str, now: u64) -> Result<&Route> {
        let route = self.routes.get(genesis).ok_or(Error::Denied)?;
        if route.expires_ms <= now {
            return Err(Error::AuthorityUnavailable);
        }
        Ok(route)
    }

    /// Cache a bounded set of discovery hints until pin expiry. Dialing still
    /// requires the pinned peer to authenticate the transport.
    pub fn cache(&mut self, genesis: &str, addresses: Vec<Multiaddr>) -> Result<()> {
        let peer = self.route(genesis, now_ms()?)?.key.to_peer_id();
        if addresses.len() > MAX_ADDRESSES {
            return Err(Error::Capacity);
        }
        if addresses.iter().any(|address| {
            address.len() > 1024
                || !matches!(address.iter().last(), Some(AddressProtocol::P2p(id)) if id == peer)
        }) {
            return Err(Error::Denied);
        }
        self.routes.get_mut(genesis).ok_or(Error::Denied)?.addresses = addresses;
        Ok(())
    }

    /// Resolve only the requested gateway from the local node's address book.
    pub async fn discover(&mut self, node: &Node, genesis: &str) -> Result<()> {
        let peer = self.route(genesis, now_ms()?)?.key.to_peer_id();
        let mut addresses = node.peer_addresses(peer).await?;
        if addresses.is_empty() {
            return Err(Error::NotFound);
        }
        addresses.truncate(MAX_ADDRESSES);
        self.cache(genesis, addresses)
    }

    /// A lost acknowledgement is ambiguous. Retry the same payload.
    pub async fn send(&self, node: &Node, target: &str, payload: Payload) -> Result<Delivery> {
        if node.peer_id() != self.gateway.peer_id() {
            return Err(Error::Denied);
        }
        let route = self.route(target, now_ms()?)?;
        let peer = route.key.to_peer_id();
        tokio::time::timeout(TIMEOUT, async {
            if !route.addresses.is_empty() {
                node.dial_candidates(peer, route.addresses.clone(), TIMEOUT)
                    .await?;
            }
            let mut stream = node.open_protocol(peer, PROTOCOL).await?;
            let request = Request {
                source: self.local.clone(),
                target: target.into(),
                expires_ms: route.expires_ms,
                payload,
            };
            request.delivery_key(now_ms()?)?;
            let signature = self.gateway.sign(&request.signing_bytes()?)?;
            let json = encode(&Signed { request, signature })?;
            let expected = digest(&json);
            write_frame(&mut stream, &frame(json)).await?;
            let reply: JsonFrame = read_frame(&mut stream).await?;
            let (id, outcome): (String, Delivery) = decode(reply)?;
            if id != expected {
                return Err(Error::Denied);
            }
            Ok(outcome)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Pass the authenticated peer and stream from the protocol listener.
    /// Commit to an idempotent local inbox before returning success from
    /// `commit`. The in-memory duplicate filter covers retries within a pin
    /// lifetime. A durable sink must handle restarts and later retransmissions.
    pub async fn receive(
        &mut self,
        peer: PeerId,
        mut stream: Stream,
        commit: impl FnOnce(&str, &Payload) -> Result<()>,
    ) -> Result<Delivery> {
        tokio::time::timeout(TIMEOUT, async {
            let frame_in: JsonFrame = read_frame(&mut stream).await?;
            let id = digest(&frame_in.json);
            let signed: Signed = decode(frame_in)?;
            let outcome = self.admit(peer, signed, now_ms()?, commit)?;
            write_frame(&mut stream, &frame(encode(&(id, outcome))?)).await?;
            stream.close().await?;
            Ok(outcome)
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    fn admit(
        &mut self,
        peer: PeerId,
        signed: Signed,
        now: u64,
        commit: impl FnOnce(&str, &Payload) -> Result<()>,
    ) -> Result<Delivery> {
        let request = signed.request;
        let route = self.route(&request.source, now)?;
        if request.target != self.local
            || route.key.to_peer_id() != peer
            || !route
                .key
                .verify(&request.signing_bytes()?, &signed.signature)
        {
            return Err(Error::Denied);
        }
        let key = request.delivery_key(now)?;
        let body = digest(&encode(&request.payload)?);
        self.accepted.retain(|_, (_, until)| *until > now);
        if let Some((previous, until)) = self.accepted.get_mut(&key) {
            if *previous != body {
                return Err(Error::Conflict);
            }
            *until = (*until).max(request.expires_ms);
            return Ok(Delivery::Duplicate);
        }
        if self.accepted.len() >= MAX_ACCEPTED {
            return Err(Error::Capacity);
        }
        commit(&request.source, &request.payload)?;
        self.accepted.insert(key, (body, request.expires_ms));
        Ok(Delivery::Accepted)
    }
}

fn frame(json: Vec<u8>) -> JsonFrame {
    JsonFrame {
        json,
        sequence: 0,
        last: true,
    }
}

fn decode<T: serde::de::DeserializeOwned>(frame: JsonFrame) -> Result<T> {
    if frame.sequence != 0 || !frame.last {
        return Err(Error::Denied);
    }
    serde_json::from_slice(&frame.json).map_err(Error::protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_authority_and_signature_before_replay_and_commit() -> Result<()> {
        let source = digest(b"a");
        let target = digest(b"b");
        let key = Identity::generate();
        let now = now_ms()?;
        let mut router = Router::new(target.clone(), Identity::generate())?;
        router.pin(source.clone(), key.public_key(), now + 1000)?;
        let signed = || -> Result<Signed> {
            let request = Request {
                source: source.clone(),
                target: target.clone(),
                expires_ms: now + 500,
                payload: Payload::Evidence {
                    operation: digest(b"task"),
                    digest: digest(b"proof"),
                },
            };
            Ok(Signed {
                signature: key.sign(&request.signing_bytes()?)?,
                request,
            })
        };
        let peer = key.peer_id();
        let reject = |_: &str, _: &Payload| Err(Error::Stopped);
        assert!(matches!(
            router.admit(peer, signed()?, now, reject),
            Err(Error::Stopped)
        ));
        assert_eq!(
            router.admit(peer, signed()?, now, |_, _| Ok(()))?,
            Delivery::Accepted
        );
        assert_eq!(
            router.admit(peer, signed()?, now, reject)?,
            Delivery::Duplicate
        );
        let mut changed = signed()?;
        changed.request.expires_ms += 1;
        assert!(matches!(
            router.admit(peer, changed, now, reject),
            Err(Error::Denied)
        ));
        assert!(matches!(
            router.admit(Identity::generate().peer_id(), signed()?, now, reject),
            Err(Error::Denied)
        ));
        assert!(matches!(
            router.admit(peer, signed()?, now + 500, reject),
            Err(Error::Denied)
        ));
        assert!(matches!(
            router.admit(peer, signed()?, now + 1000, reject),
            Err(Error::AuthorityUnavailable)
        ));
        Ok(())
    }
}
