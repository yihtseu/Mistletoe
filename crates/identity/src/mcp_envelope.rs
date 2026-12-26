//! Opt-in MCP signatures. No transport or existing authorization path uses this module.
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use multibase::Base;
pub use protocol::{MCP_ENVELOPE_DOMAIN, McpAudience, McpClaims, McpEnvelope};
use serde_json::Value;

use crate::{Identity, PeerId, PublicKey};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_LIFETIME_MS: u64 = 60_000;
pub const REPLAY_RETENTION_MS: u64 = 30_000;
pub const REPLAY_CAPACITY: usize = 65_536;
const MAX_JSON_BYTES: usize = MAX_HEADER_BYTES / 4 * 3;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid MCP envelope format: {0}")]
    Format(&'static str),
    #[error("MCP public key does not identify the signer")]
    SignerMismatch,
    #[error("invalid MCP signature")]
    Signature,
    #[error("invalid MCP time: {0}")]
    Time(&'static str),
    #[error("MCP audience mismatch: {0}")]
    Audience(&'static str),
    #[error("MCP request digest mismatch")]
    Digest,
    #[error("MCP nonce already used")]
    Replay,
    #[error("MCP replay cache is full")]
    CacheFull,
    #[error("MCP replay cache lock is poisoned")]
    CacheUnavailable,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Supplied by the verifier, never taken from the envelope or request metadata.
/// Drift is bounded by replay retention so an accepted envelope cannot outlive its nonce.
pub struct Expected<'a> {
    pub gateway: &'a str,
    pub peer: &'a str,
    pub service: &'a str,
    pub tool: &'a str,
    pub allowed_drift_ms: u64,
    pub request: &'a Value,
    pub replay_cache: &'a ReplayCache,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    claims: McpClaims,
}

impl Verified {
    pub fn claims(&self) -> &McpClaims {
        &self.claims
    }
}

// Fixed-size keys bound memory even when signed requests carry large nonces.
type NonceKey = [u8; 32];

#[derive(Debug, Default)]
struct ReplayEntries {
    nonces: HashMap<NonceKey, Option<Arc<str>>>,
    expirations: BTreeMap<u64, Vec<NonceKey>>,
    members: HashMap<Arc<str>, usize>,
}

impl ReplayEntries {
    fn expire(&mut self, now_ms: u64) {
        while self
            .expirations
            .first_key_value()
            .is_some_and(|(&end, _)| end < now_ms)
        {
            let Some((_, keys)) = self.expirations.pop_first() else {
                break;
            };
            for key in keys {
                if let Some(Some(member)) = self.nonces.remove(&key)
                    && let Some(count) = self.members.get_mut(&member)
                {
                    *count -= 1;
                    if *count == 0 {
                        self.members.remove(&member);
                    }
                }
            }
        }
    }
}

/// Share one cache across requests for an acceptance boundary. No live entry is evicted.
#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    entries: Arc<Mutex<ReplayEntries>>,
    quota: Option<(Arc<str>, usize)>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(REPLAY_CAPACITY)
    }
}

impl ReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Arc::default(),
            quota: None,
        }
    }

    /// All devices of a locally resolved member share one quota. Reserve space
    /// only when verification inserts the nonce. Scope changes cannot reset replay.
    pub fn for_member(&self, member: &str, limit: usize) -> Self {
        Self {
            capacity: self.capacity,
            entries: self.entries.clone(),
            quota: Some((Arc::from(member), limit)),
        }
    }

    /// `expires_at_ms` is the signed exp, before the fixed 30-second retention.
    /// Entries remain live at the inclusive expiry boundary.
    pub fn check_and_insert(
        &self,
        signer: &str,
        nonce: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        let retained_until = expires_at_ms.saturating_add(REPLAY_RETENTION_MS);
        if now_ms > retained_until {
            return Err(Error::Time("nonce retention already elapsed"));
        }
        let key: NonceKey = Sha256::new()
            .chain_update((signer.len() as u64).to_be_bytes())
            .chain_update(signer.as_bytes())
            .chain_update(nonce.as_bytes())
            .finalize()
            .into();
        let mut entries = self.entries.lock().map_err(|_| Error::CacheUnavailable)?;
        entries.expire(now_ms);
        if entries.nonces.contains_key(&key) {
            return Err(Error::Replay);
        }
        if entries.nonces.len() >= self.capacity {
            return Err(Error::CacheFull);
        }
        let owner = if let Some((member, limit)) = &self.quota {
            if entries.members.get(member).copied().unwrap_or_default() >= *limit {
                return Err(Error::CacheFull);
            }
            *entries.members.entry(member.clone()).or_default() += 1;
            Some(member.clone())
        } else {
            None
        };
        entries.nonces.insert(key, owner);
        entries
            .expirations
            .entry(retained_until)
            .or_default()
            .push(key);
        Ok(())
    }
}

fn json<T: serde::Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Error::Format("JSON encoding"))
}

fn bounded_json(envelope: &McpEnvelope) -> Result<Vec<u8>> {
    let c = &envelope.claims;
    // Bound allocations even for a manually constructed envelope with huge strings.
    let fields = [
        &c.signer,
        &c.public_key,
        &c.aud.gateway,
        &c.aud.peer,
        &c.aud.service,
        &c.aud.tool,
        &c.nonce,
        &c.digest,
        &envelope.signature,
    ];
    if fields.iter().any(|s| s.len() > MAX_JSON_BYTES)
        || fields.iter().map(|s| s.len()).sum::<usize>() > MAX_JSON_BYTES
    {
        return Err(Error::Format("header exceeds 16 KiB"));
    }
    let bytes = json(envelope)?;
    if bytes.len() > MAX_JSON_BYTES {
        return Err(Error::Format("header exceeds 16 KiB"));
    }
    Ok(bytes)
}

/// Outer transport uses base64url without padding or a multibase prefix.
/// Embedded protobuf public keys and signatures use standard padded base64.
pub fn encode_header(envelope: &McpEnvelope) -> Result<String> {
    Ok(Base::Base64Url.encode(bounded_json(envelope)?))
}

pub fn decode_header(header: &str) -> Result<McpEnvelope> {
    if header.is_empty() || header.len() > MAX_HEADER_BYTES {
        return Err(Error::Format("header size"));
    }
    let bytes = decode_base64(Base::Base64Url, header)?;
    serde_json::from_slice(&bytes).map_err(|_| Error::Format("envelope JSON"))
}

fn decode_base64(base: Base, text: &str) -> Result<Vec<u8>> {
    let bytes = base
        .decode(text)
        .map_err(|_| Error::Format("base64 encoding"))?;
    if base.encode(&bytes) != text {
        return Err(Error::Format("noncanonical base64"));
    }
    Ok(bytes)
}

fn decoded(envelope: &McpEnvelope) -> Result<(PublicKey, PeerId, Vec<u8>)> {
    bounded_json(envelope)?;
    let c = &envelope.claims;
    if c.nonce.is_empty() || protocol::validate_digest(&c.digest).is_err() {
        return Err(Error::Format("nonce or digest"));
    }
    let key_bytes = decode_base64(Base::Base64Pad, &c.public_key)?;
    let key =
        PublicKey::from_bytes(&key_bytes).map_err(|_| Error::Format("ML-DSA-65 public key"))?;
    let signer = c
        .signer
        .parse::<PeerId>()
        .map_err(|_| Error::Format("signer peer ID"))?;
    let signature = decode_base64(Base::Base64Pad, &envelope.signature)?;
    if signature.len() != protocol::ML_DSA_65_SIGNATURE_BYTES {
        return Err(Error::Format("ML-DSA-65 signature length"));
    }
    Ok((key, signer, signature))
}

/// Exact signing payload: domain followed by claims in schema field order.
pub fn signing_bytes_with_namespace(
    claims: &McpClaims,
    namespace: &protocol::Namespace,
) -> Result<Vec<u8>> {
    namespace
        .validate()
        .map_err(|_| Error::Format("invalid protocol namespace"))?;
    Ok([
        namespace.mcp_envelope_domain().as_slice(),
        json(claims)?.as_slice(),
    ]
    .concat())
}

/// Signs the supplied claims unchanged; requires that they identify this Ed25519 key.
pub fn sign_with_namespace(
    claims: McpClaims,
    identity: &Identity,
    namespace: &protocol::Namespace,
) -> Result<McpEnvelope> {
    let mut envelope = McpEnvelope {
        claims,
        signature: Base::Base64Pad.encode([0; protocol::ML_DSA_65_SIGNATURE_BYTES]),
    };
    let (key, signer, _) = decoded(&envelope)?;
    if key.to_peer_id() != signer || key != identity.public_key() {
        return Err(Error::SignerMismatch);
    }
    envelope.signature = Base::Base64Pad.encode(
        identity
            .sign(&signing_bytes_with_namespace(&envelope.claims, namespace)?)
            .map_err(|_| Error::Signature)?,
    );
    Ok(envelope)
}

/// Verify the envelope's key binding and signature before reading its request body.
/// Audience, time, digest, admission, and replay checks remain required.
pub fn verify_signature_with_namespace(
    envelope: &McpEnvelope,
    namespace: &protocol::Namespace,
) -> Result<()> {
    let (key, signer, signature) = decoded(envelope)?;
    let c = &envelope.claims;
    if key.to_peer_id() != signer {
        return Err(Error::SignerMismatch);
    }
    if !key.verify(&signing_bytes_with_namespace(c, namespace)?, &signature) {
        return Err(Error::Signature);
    }
    Ok(())
}
pub fn verify_with_namespace(
    envelope: &McpEnvelope,
    now_ms: u64,
    expected: &Expected<'_>,
    namespace: &protocol::Namespace,
) -> Result<Verified> {
    verify_signature_with_namespace(envelope, namespace)?;
    let c = &envelope.claims;
    if expected.allowed_drift_ms > REPLAY_RETENTION_MS {
        return Err(Error::Time("drift exceeds replay retention"));
    }
    if c.iat_ms > now_ms.saturating_add(expected.allowed_drift_ms) {
        return Err(Error::Time("issued in the future"));
    }
    if now_ms > c.exp_ms.saturating_add(expected.allowed_drift_ms) {
        return Err(Error::Time("expired"));
    }
    if c.exp_ms < c.iat_ms || c.exp_ms - c.iat_ms > MAX_LIFETIME_MS {
        return Err(Error::Time("invalid lifetime"));
    }
    for (field, actual, wanted) in [
        ("gateway", c.aud.gateway.as_str(), expected.gateway),
        ("peer", c.aud.peer.as_str(), expected.peer),
        ("service", c.aud.service.as_str(), expected.service),
        ("tool", c.aud.tool.as_str(), expected.tool),
    ] {
        if actual != wanted {
            return Err(Error::Audience(field));
        }
    }
    if c.digest != request_digest(expected.request)? {
        return Err(Error::Digest);
    }
    expected
        .replay_cache
        .check_and_insert(&c.signer, &c.nonce, c.exp_ms, now_ms)?;
    Ok(Verified { claims: c.clone() })
}

/// Canonical commitment for a method or tool and its optional arguments.
/// Callers remove transport metadata first. Omission stays distinct from `{}`.
pub fn canonical_request(method: &str, arguments: Option<&Value>) -> Value {
    let mut params = serde_json::Map::new();
    if let Some(arguments) = arguments {
        params.insert("arguments".into(), arguments.clone());
    }
    let mut request = serde_json::json!({"method": method, "params": params});
    request.sort_all_objects();
    request
}

// Encode a commitment with recursively sorted keys and integer-only numbers.
fn request_bytes(request: &Value) -> Result<Vec<u8>> {
    let request = request
        .as_object()
        .ok_or(Error::Format("expected one JSON-RPC request, not a batch"))?;
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Error::Format("request method"))?;
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    match &params {
        Value::Object(_) | Value::Array(_) | Value::Null => {}
        _ => return Err(Error::Format("request params")),
    }
    let mut bytes = b"{\"method\":".to_vec();
    bytes.extend(json(&method)?);
    bytes.extend(b",\"params\":");
    canonical_value(&params, &mut bytes)?;
    bytes.push(b'}');
    Ok(bytes)
}

fn canonical_value(value: &Value, bytes: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Number(n) if !n.is_i64() && !n.is_u64() => {
            return Err(Error::Format("non-integer request parameter"));
        }
        Value::Object(map) => {
            bytes.push(b'{');
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_unstable_by_key(|(key, _)| *key);
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                bytes.extend(json(key)?);
                bytes.push(b':');
                canonical_value(value, bytes)?;
            }
            bytes.push(b'}');
        }
        Value::Array(values) => {
            bytes.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    bytes.push(b',');
                }
                canonical_value(value, bytes)?;
            }
            bytes.push(b']');
        }
        _ => bytes.extend(json(value)?),
    }
    Ok(())
}

pub fn request_digest(request: &Value) -> Result<String> {
    Ok(protocol::digest(&request_bytes(request)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_quota_spans_devices_and_expires_only_after_retention() -> Result<()> {
        let cache = ReplayCache::new(2);
        let alice = cache.for_member("alice", 1);
        let bob = cache.for_member("bob", 1);
        alice.check_and_insert("a", "1", 20, 0)?;
        assert_eq!(
            alice.check_and_insert("second", "1", 10, 0),
            Err(Error::CacheFull)
        );
        assert_eq!(bob.check_and_insert("a", "1", 10, 0), Err(Error::Replay));
        bob.check_and_insert("b", "1", 10, 0)?;
        let boundary = 10 + REPLAY_RETENTION_MS;
        assert_eq!(
            cache.check_and_insert("c", "1", boundary, boundary),
            Err(Error::CacheFull)
        );
        bob.check_and_insert("b", "2", boundary, boundary + 1)?;
        assert_eq!(
            alice.check_and_insert("a", "1", boundary, boundary + 1),
            Err(Error::Replay)
        );
        alice.check_and_insert("second", "1", boundary, boundary + 11)?;
        Ok(())
    }

    #[test]
    fn many_active_members_and_unused_scopes_are_bounded_by_live_nonces() -> Result<()> {
        let cache = ReplayCache::new(1000);
        for i in 0..1000 {
            let name = i.to_string();
            cache
                .for_member(&name, 1)
                .check_and_insert(&name, "request", 0, 0)?;
        }
        assert_eq!(
            cache
                .for_member("extra", 1)
                .check_and_insert("extra", "x", 0, 0),
            Err(Error::CacheFull)
        );
        cache.check_and_insert("next", "request", 2, REPLAY_RETENTION_MS + 1)?;
        let entries = cache.entries.lock().unwrap();
        assert!(entries.members.is_empty());
        assert_eq!(entries.nonces.len(), 1);
        assert_eq!(entries.expirations.len(), 1);
        Ok(())
    }
}
