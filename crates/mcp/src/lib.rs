#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Signed-envelope authentication and relay forwarding without an HTTP framework.
use std::sync::Arc;

use identity::mcp_envelope::{self as envelope, Expected, ReplayCache};
use protocol::{McpEnvelope, Namespace, OpsDelegation, OpsRequest, OpsResponse};
use serde_json::Value;

pub const LOCAL_METHODS: [&str; 4] = [
    "initialize",
    "tools/list",
    "ping",
    "notifications/initialized",
];

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("malformed MCP request")]
    BadRequest,
    #[error("unauthenticated MCP request: {0}")]
    Unauthorized(#[source] envelope::Error),
    #[error("forbidden MCP request")]
    Forbidden,
    #[error("MCP request exceeds configured limit")]
    TooLarge,
    #[error("MCP gateway unavailable")]
    Unavailable,
    #[error(transparent)]
    Dial(protocol::Error),
    #[error(transparent)]
    Transport(#[from] protocol::Error),
}

impl Error {
    /// HTTP status without depending on an HTTP transport. Business errors stay in responses.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden => 403,
            Self::TooLarge => 413,
            Self::Unavailable => 503,
            Self::Dial(_) | Self::Transport(_) => 502,
        }
    }
}

impl From<envelope::Error> for Error {
    fn from(error: envelope::Error) -> Self {
        match error {
            envelope::Error::Audience(_) => Self::Forbidden,
            envelope::Error::CacheFull | envelope::Error::CacheUnavailable => Self::Unavailable,
            other => Self::Unauthorized(other),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub peer: String,
    pub operations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub namespace: Namespace,
    pub relay_peer: String,
    pub principals: Vec<Principal>,
    pub max_envelope_bytes: usize,
    pub max_body_bytes: usize,
    pub replay_capacity: usize,
}

#[derive(Clone, Debug)]
pub struct OperationsTarget {
    /// Must occur in the authenticated principal's operations allowlist.
    pub name: String,
    pub peer: String,
    pub address: String,
    pub service: String,
}

#[derive(Clone, Debug)]
pub struct JournalTarget {
    pub peer: String,
    pub address: String,
    pub genesis_hash: String,
}

#[derive(Clone, Debug)]
pub enum AudienceTarget {
    Denied,
    Local,
    Operations(OperationsTarget),
    Journal(JournalTarget),
}

/// Trusted host policy. Implementations must never derive targets from request metadata.
pub trait Audience: Send + Sync {
    fn expected(&self, tool: &str) -> AudienceTarget;
}

/// Local tools address the relay's `gateway`; governance tools address the journal.
/// Hosts supply their catalog once and can wrap this policy to add other services.
#[derive(Clone, Debug, Default)]
pub struct DefaultAudience {
    pub local_tools: Vec<String>,
    pub governance_tools: Vec<String>,
    pub journal: Option<JournalTarget>,
}

impl Audience for DefaultAudience {
    fn expected(&self, tool: &str) -> AudienceTarget {
        if LOCAL_METHODS.contains(&tool) || self.local_tools.iter().any(|name| name == tool) {
            AudienceTarget::Local
        } else if self.governance_tools.iter().any(|name| name == tool) {
            self.journal
                .clone()
                .map_or(AudienceTarget::Denied, AudienceTarget::Journal)
        } else {
            AudienceTarget::Denied
        }
    }
}

#[derive(Clone, Debug)]
pub struct Verified {
    /// Index into the gateway configuration's principals.
    pub principal: usize,
    pub envelope: McpEnvelope,
    pub digest: String,
    pub tool: String,
    arguments: Option<Value>,
    target: AudienceTarget,
}

impl Verified {
    /// Check the actual dispatched call, retaining omitted versus explicit arguments.
    pub fn signed_arguments(&self, tool: &str, arguments: Option<Value>) -> Result<Option<Value>> {
        let digest =
            envelope::request_digest(&envelope::canonical_request(tool, arguments.as_ref()))?;
        if tool != self.tool || digest != self.digest {
            return Err(Error::Forbidden);
        }
        Ok(arguments)
    }

    fn ops_request(&self, mut request: OpsRequest) -> Result<OpsRequest> {
        let op = client::ops::tool_request(
            &self.tool,
            self.arguments
                .clone()
                .unwrap_or_else(|| serde_json::json!({})),
        )?;
        if op != request.op {
            return Err(Error::Forbidden);
        }
        request.delegation = Some(self.ops_delegation(&self.tool, self.arguments.clone())?);
        Ok(request)
    }

    fn journal_exchange(
        &self,
        request: client::journal::Request,
    ) -> Result<client::journal::Exchange> {
        let AudienceTarget::Journal(target) = &self.target else {
            return Err(Error::Forbidden);
        };
        let (tool, arguments) = client::journal::mcp::request_tool(&request)?;
        self.signed_arguments(tool, Some(arguments))?;
        Ok(client::journal::Exchange {
            genesis_hash: target.genesis_hash.clone(),
            delegation: Some(self.envelope.clone()),
            request,
        })
    }

    /// Build delegation only from the verified request, without transport metadata.
    pub fn ops_delegation(&self, tool: &str, arguments: Option<Value>) -> Result<OpsDelegation> {
        Ok(OpsDelegation {
            envelope: self.envelope.clone(),
            tool: tool.into(),
            arguments: self.signed_arguments(tool, arguments)?,
        })
    }
}

pub struct Gateway {
    verifier: Arc<Verifier>,
    node: Arc<node::Node>,
}

/// Transport-independent verifier, also usable before a relay is started.
pub struct Verifier {
    config: Config,
    audiences: Vec<Arc<dyn Audience>>,
    replay: ReplayCache,
}

impl Gateway {
    /// Each principal has a trusted resolver at the same index as its configuration.
    pub fn new(
        config: Config,
        node: Arc<node::Node>,
        audiences: Vec<Arc<dyn Audience>>,
    ) -> Result<Self> {
        if config.relay_peer != node.peer_id().to_string() || &config.namespace != node.namespace()
        {
            return Err(Error::BadRequest);
        }
        Ok(Self {
            verifier: Arc::new(Verifier::new(config, audiences)?),
            node,
        })
    }

    pub fn verifier(&self) -> &Arc<Verifier> {
        &self.verifier
    }
    pub fn config(&self) -> &Config {
        self.verifier.config()
    }
    pub fn node(&self) -> &node::Node {
        &self.node
    }
    pub fn verify<'a>(
        &self,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        body: &[u8],
    ) -> Result<Verified> {
        self.verifier.verify(headers, body)
    }

    pub async fn forward_ops(
        &self,
        verified: &Verified,
        request: OpsRequest,
    ) -> Result<OpsResponse> {
        let AudienceTarget::Operations(target) = &verified.target else {
            return Err(Error::Forbidden);
        };
        let request = verified.ops_request(request)?;
        let (address, peer) = client::endpoint(&target.address, &target.peer)?;
        let service = target
            .service
            .parse::<node::ServiceId>()
            .map_err(|_| Error::BadRequest)?;
        self.node.dial(address).await.map_err(Error::Dial)?;
        Ok(client::ops::execute(&self.node, peer, service, &request).await?)
    }
    /// Forward the exact signed journal operation and verify the pinned authority response.
    pub async fn forward_journal<D: client::journal::Domain>(
        &self,
        verified: &Verified,
        request: client::journal::Request,
    ) -> Result<client::journal::Response<D>> {
        let exchange = verified.journal_exchange(request)?;
        self.send_journal(verified, exchange.request, exchange.delegation)
            .await
    }

    /// Read the anchor needed to prepare identity history for a verified journal call.
    /// This uses the relay's own read permission and does not reuse the caller nonce.
    pub async fn journal_snapshot<D: client::journal::Domain>(
        &self,
        verified: &Verified,
    ) -> Result<client::journal::Response<D>> {
        self.send_journal(verified, client::journal::Request::Snapshot, None)
            .await
    }

    async fn send_journal<D: client::journal::Domain>(
        &self,
        verified: &Verified,
        request: client::journal::Request,
        delegation: Option<McpEnvelope>,
    ) -> Result<client::journal::Response<D>> {
        let AudienceTarget::Journal(target) = &verified.target else {
            return Err(Error::Forbidden);
        };
        let (address, peer) = client::endpoint(&target.address, &target.peer)?;
        self.node.dial(address).await?;
        Ok(client::journal::request_delegated::<D>(
            &self.node,
            peer,
            &target.genesis_hash,
            request,
            delegation,
            &self.config().namespace.governance_protocol(),
        )
        .await?)
    }
}

impl Verifier {
    pub fn new(config: Config, audiences: Vec<Arc<dyn Audience>>) -> Result<Self> {
        config.namespace.validate()?;
        if audiences.len() != config.principals.len()
            || config.principals.is_empty()
            || config.max_envelope_bytes == 0
            || config.max_envelope_bytes > envelope::MAX_HEADER_BYTES
            || config.max_body_bytes == 0
        {
            return Err(Error::BadRequest);
        }
        config
            .relay_peer
            .parse::<node::PeerId>()
            .map_err(|_| Error::BadRequest)?;
        let mut peers = std::collections::HashSet::new();
        for principal in &config.principals {
            let peer = principal
                .peer
                .parse::<node::PeerId>()
                .map_err(|_| Error::BadRequest)?;
            if peer.to_string() == config.relay_peer || !peers.insert(peer) {
                return Err(Error::BadRequest);
            }
        }
        let replay = ReplayCache::new(config.replay_capacity);
        Ok(Self {
            config,
            audiences,
            replay,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Header names are case insensitive. Values remain bytes until bounded and decoded.
    pub fn envelope<'a>(
        &self,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Result<McpEnvelope> {
        let name = self.config.namespace.mcp_envelope_header();
        let value = headers
            .into_iter()
            .find_map(|(key, value)| key.eq_ignore_ascii_case(&name).then_some(value))
            .ok_or(Error::BadRequest)?;
        if value.len() > self.config.max_envelope_bytes {
            return Err(Error::TooLarge);
        }
        envelope::decode_header(std::str::from_utf8(value).map_err(|_| Error::BadRequest)?)
            .map_err(|_| Error::BadRequest)
    }

    pub fn verify<'a>(
        &self,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        body: &[u8],
    ) -> Result<Verified> {
        self.verify_envelope(self.envelope(headers)?, body)
    }

    /// Allows streaming transports to reject the header before buffering a bounded body.
    pub fn verify_envelope(&self, signed: McpEnvelope, body: &[u8]) -> Result<Verified> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?
            .as_millis();
        self.verify_at(
            signed,
            body,
            u64::try_from(now).map_err(|_| Error::Unavailable)?,
        )
    }

    /// The timestamp must come from the host clock, never from the caller.
    pub fn verify_at(&self, signed: McpEnvelope, body: &[u8], now: u64) -> Result<Verified> {
        if body.len() > self.config.max_body_bytes {
            return Err(Error::TooLarge);
        }
        let request: Value = serde_json::from_slice(body).map_err(|_| Error::BadRequest)?;
        let principal = self
            .config
            .principals
            .iter()
            .position(|p| p.peer == signed.claims.signer)
            .ok_or(Error::Forbidden)?;
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .ok_or(Error::BadRequest)?;
        let tool = if method == "tools/call" {
            request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .ok_or(Error::BadRequest)?
        } else {
            method
        };
        if (method == "tools/call" && LOCAL_METHODS.contains(&tool))
            || (method != "tools/call" && !LOCAL_METHODS.contains(&method))
        {
            return Err(Error::Forbidden);
        }
        let target = self.audiences[principal].expected(tool);
        let (peer, service) = match &target {
            AudienceTarget::Denied => return Err(Error::Forbidden),
            AudienceTarget::Local => (self.config.relay_peer.clone(), "gateway".into()),
            AudienceTarget::Operations(target) => {
                if !self.config.principals[principal]
                    .operations
                    .contains(&target.name)
                {
                    return Err(Error::Forbidden);
                }
                (target.peer.clone(), target.service.clone())
            }
            AudienceTarget::Journal(target) => (
                target.peer.clone(),
                self.config.namespace.governance_protocol(),
            ),
        };
        let commitment = request_commitment(&request).map_err(|_| Error::BadRequest)?;
        let verified = envelope::verify_with_namespace(
            &signed,
            now,
            &Expected {
                gateway: &self.config.relay_peer,
                peer: &peer,
                service: &service,
                tool,
                allowed_drift_ms: envelope::REPLAY_RETENTION_MS,
                request: &commitment,
                replay_cache: &self.replay,
            },
            &self.config.namespace,
        )?;
        Ok(Verified {
            principal,
            digest: verified.claims().digest.clone(),
            envelope: signed,
            tool: tool.into(),
            arguments: commitment.pointer("/params/arguments").cloned(),
            target,
        })
    }
}

/// Remove only transport-level `_meta`; nested metadata and argument presence stay signed.
pub fn request_commitment(request: &Value) -> envelope::Result<Value> {
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| !method.is_empty())
        .ok_or(envelope::Error::Format("request method"))?;
    let mut params = request.get("params").cloned();
    if let Some(Value::Object(params)) = &mut params {
        params.remove("_meta");
    }
    if method == "tools/call" {
        let params = params
            .as_ref()
            .and_then(Value::as_object)
            .ok_or(envelope::Error::Format("tool params"))?;
        let tool = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or(envelope::Error::Format("tool name"))?;
        Ok(envelope::canonical_request(tool, params.get("arguments")))
    } else {
        Ok(envelope::canonical_request(method, params.as_ref()))
    }
}

#[cfg(test)]
mod tests;
