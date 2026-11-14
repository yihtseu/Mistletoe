#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Signed-envelope verification without a service catalog or network transport.
#[cfg(feature = "forwarding")]
pub mod forwarding;
use std::sync::Arc;

use identity::mcp_envelope::{self as envelope, Expected};
pub use identity::mcp_envelope::{ReplayCache, decode_header, encode_header};
use protocol::{McpEnvelope, Namespace};
use serde_json::Value;

pub const LOCAL_METHODS: [&str; 3] = ["server/discover", "tools/list", "ping"];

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
pub struct Principal<T = ()> {
    pub peer: String,
    pub audience: Arc<dyn Audience<T>>,
}

#[derive(Clone, Debug)]
pub struct Config<T = ()> {
    pub namespace: Namespace,
    pub relay_peer: String,
    pub principals: Vec<Principal<T>>,
    pub max_envelope_bytes: usize,
    pub max_body_bytes: usize,
    pub replay_capacity: usize,
    /// Host-selected clock tolerance, bounded by identity replay retention.
    pub allowed_drift_ms: u64,
}

/// Trusted audience and an opaque host-selected route captured during verification.
#[derive(Clone, Debug)]
pub struct AudienceTarget<T = ()> {
    pub peer: String,
    pub service: String,
    pub route: T,
}

/// Trusted host policy. Targets must never come from caller-supplied metadata.
pub trait Audience<T = ()>: Send + Sync + std::fmt::Debug {
    fn expected(&self, tool: &str) -> Option<AudienceTarget<T>>;
}

#[derive(Clone, Debug)]
pub struct Verified<T = ()> {
    /// Index into the gateway configuration's principals.
    pub principal: usize,
    pub envelope: McpEnvelope,
    pub digest: String,
    pub tool: String,
    arguments: Option<Value>,
    target: AudienceTarget<T>,
}

impl<T> Verified<T> {
    /// Check the actual dispatched call, retaining omitted versus explicit arguments.
    pub fn signed_arguments(&self, tool: &str, arguments: Option<Value>) -> Result<Option<Value>> {
        let digest =
            envelope::request_digest(&envelope::canonical_request(tool, arguments.as_ref()))?;
        if tool != self.tool || digest != self.digest {
            return Err(Error::Forbidden);
        }
        Ok(arguments)
    }

    /// Original signed arguments, including the distinction between omission and null.
    pub fn arguments(&self) -> Option<&Value> {
        self.arguments.as_ref()
    }

    pub fn target(&self) -> &AudienceTarget<T> {
        &self.target
    }
}

/// Verifier usable without a relay node. Each principal owns its trusted policy.
pub struct Verifier<T = ()> {
    config: Config<T>,
    replay: ReplayCache,
}

impl<T> Verifier<T> {
    pub fn new(config: Config<T>) -> Result<Self> {
        config.namespace.validate()?;
        if config.principals.is_empty()
            || config.max_envelope_bytes == 0
            || config.max_envelope_bytes > envelope::MAX_HEADER_BYTES
            || config.max_body_bytes == 0
            || config.allowed_drift_ms > envelope::REPLAY_RETENTION_MS
        {
            return Err(Error::BadRequest);
        }
        config
            .relay_peer
            .parse::<identity::PeerId>()
            .map_err(|_| Error::BadRequest)?;
        let mut peers = std::collections::HashSet::new();
        for principal in &config.principals {
            let peer = principal
                .peer
                .parse::<identity::PeerId>()
                .map_err(|_| Error::BadRequest)?;
            if peer.to_string() == config.relay_peer || !peers.insert(peer) {
                return Err(Error::BadRequest);
            }
        }
        let replay = ReplayCache::new(config.replay_capacity);
        Ok(Self { config, replay })
    }

    pub fn config(&self) -> &Config<T> {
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
    ) -> Result<Verified<T>> {
        self.verify_envelope(self.envelope(headers)?, body)
    }

    /// Allows streaming transports to reject the header before buffering a bounded body.
    pub fn verify_envelope(&self, signed: McpEnvelope, body: &[u8]) -> Result<Verified<T>> {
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
    pub fn verify_at(&self, signed: McpEnvelope, body: &[u8], now: u64) -> Result<Verified<T>> {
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
        protocol::validate_mcp_metadata(&request).map_err(|_| Error::BadRequest)?;
        let target = self.config.principals[principal]
            .audience
            .expected(tool)
            .ok_or(Error::Forbidden)?;
        let commitment = request_commitment(&request).map_err(|_| Error::BadRequest)?;
        let verified = envelope::verify_with_namespace(
            &signed,
            now,
            &Expected {
                gateway: &self.config.relay_peer,
                peer: &target.peer,
                service: &target.service,
                tool,
                allowed_drift_ms: self.config.allowed_drift_ms,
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

fn protocol_error(error: impl std::fmt::Display) -> Error {
    Error::Transport(protocol::Error::protocol(error))
}

fn rpc_result(body: Value, id: &Value) -> Result<Value> {
    if body["jsonrpc"] != "2.0" || &body["id"] != id {
        return Err(Error::Forbidden);
    }
    if let Some(error) = body.get("error") {
        return Err(protocol_error(error));
    }
    body.get("result").cloned().ok_or(Error::Forbidden)
}

/// Incremental parser for MCP response bodies (JSON or event stream), without a transport.
pub struct ResponseBody {
    events: bool,
    max: usize,
    total: usize,
    bytes: Vec<u8>,
    data: Vec<u8>,
    id: Value,
}
impl ResponseBody {
    /// Select the parser from the response `content-type` header value.
    pub fn new(content_type: &str, max: usize, id: &Value) -> Result<Self> {
        let kind = content_type.split(';').next().unwrap_or("").trim();
        let events = match kind {
            "application/json" => false,
            "text/event-stream" => true,
            _ => {
                return Err(protocol_error("MCP response content type"));
            }
        };
        Ok(Self {
            events,
            max,
            total: 0,
            bytes: Vec::new(),
            data: Vec::new(),
            id: id.clone(),
        })
    }

    /// Feed one transport chunk; a completed matching response ends the stream early.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Option<Value>> {
        self.total = self.total.saturating_add(chunk.len());
        if self.total > self.max {
            return Err(Error::TooLarge);
        }
        self.bytes.extend_from_slice(chunk);
        if !self.events {
            return Ok(None);
        }
        while let Some(end) = self.bytes.iter().position(|byte| *byte == b'\n') {
            let line: Vec<_> = self.bytes.drain(..=end).collect();
            let line = std::str::from_utf8(&line)
                .map_err(protocol_error)?
                .trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    let body: Value = serde_json::from_slice(&self.data).map_err(protocol_error)?;
                    self.data.clear();
                    if body.get("id").is_some() {
                        return rpc_result(body, &self.id).map(Some);
                    }
                    if body["jsonrpc"] != "2.0" || !body["method"].is_string() {
                        return Err(Error::Forbidden);
                    }
                }
            } else if let Some(value) = line.strip_prefix("data:") {
                if !self.data.is_empty() {
                    self.data.push(b'\n');
                }
                self.data
                    .extend_from_slice(value.strip_prefix(' ').unwrap_or(value).as_bytes());
            }
        }
        Ok(None)
    }

    /// End of the response stream; a trailing buffered event still counts.
    pub fn finish(mut self) -> Result<Value> {
        if self.events {
            if !self.bytes.is_empty() {
                let tail = std::str::from_utf8(&self.bytes).map_err(protocol_error)?;
                if let Some(value) = tail.strip_prefix("data:") {
                    if !self.data.is_empty() {
                        self.data.push(b'\n');
                    }
                    self.data
                        .extend_from_slice(value.strip_prefix(' ').unwrap_or(value).as_bytes());
                }
            }
            if !self.data.is_empty() {
                let body: Value = serde_json::from_slice(&self.data).map_err(protocol_error)?;
                return rpc_result(body, &self.id);
            }
            return Err(protocol_error("MCP event stream ended before its response"));
        }
        let body: Value = serde_json::from_slice(&self.bytes).map_err(protocol_error)?;
        rpc_result(body, &self.id)
    }
}

#[cfg(test)]
mod tests;
