#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! Canonical protocol schema and transport-independent errors.
//!
//! The `derive(Message)` definitions below are the canonical protocol schema, version 1.
mod error;
pub use error::{Error, Result};

pub mod ipld;
mod namespace;
pub use namespace::Namespace;

/// Canonical standard padded base64 for JSON byte fields, without a multibase prefix.
pub mod base64_pad {
    use multibase::Base;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&Base::Base64Pad.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        let bytes = Base::Base64Pad
            .decode(&text)
            .map_err(serde::de::Error::custom)?;
        if Base::Base64Pad.encode(&bytes) != text {
            return Err(serde::de::Error::custom("noncanonical padded base64"));
        }
        Ok(bytes)
    }
}

/// Shared human-readable identifier syntax. Protocol names additionally require ASCII.
pub fn validate_identifier(value: &str) -> crate::Result<()> {
    const MAX_IDENTIFIER_BYTES: usize = 128;
    if value.trim().is_empty()
        || value.len() > MAX_IDENTIFIER_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(crate::Error::Denied);
    }
    Ok(())
}

fn validate_lower_hex(value: &str, width: usize) -> crate::Result<()> {
    if value.len() != width
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(crate::Error::Denied);
    }
    Ok(())
}
/// Canonical SHA-256 text used by genesis, audit and document commitments.
pub fn validate_digest(value: &str) -> crate::Result<()> {
    validate_lower_hex(value, 64)
}

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use prost::Message;
use sha2::{Digest, Sha256};

/// Default organization compiled in through `MISTLETOE_ORGANIZATION` (default `jlucraft`).
macro_rules! organization {
    () => {
        env!("MISTLETOE_PROTOCOL_ORGANIZATION")
    };
}
pub const DEFAULT_ORGANIZATION: &str = organization!();
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = 1952;
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

pub fn mcp_initialize_params(client: &str, version: &str) -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {"name": client, "version": version},
    })
}
pub fn validate_mcp_request(request: &serde_json::Value) -> Result<()> {
    let method = request["method"]
        .as_str()
        .filter(|method| !method.is_empty())
        .ok_or_else(|| Error::protocol("MCP request method required"))?;
    if request["jsonrpc"] != "2.0" {
        return Err(Error::protocol("invalid JSON-RPC version"));
    }
    if let Some(params) = request.get("params")
        && !params.is_object()
    {
        return Err(Error::protocol("MCP request params must be an object"));
    }
    if method == "initialize" {
        let params = request
            .get("params")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| Error::protocol("MCP initialize params required"))?;
        let info = params
            .get("clientInfo")
            .ok_or_else(|| Error::protocol("MCP clientInfo required"))?;
        if params
            .get("protocolVersion")
            .and_then(serde_json::Value::as_str)
            != Some(MCP_PROTOCOL_VERSION)
            || !params
                .get("capabilities")
                .is_some_and(serde_json::Value::is_object)
            || !["name", "version"].iter().all(|key| {
                info[*key]
                    .as_str()
                    .is_some_and(|value| !value.is_empty() && value.len() <= 256)
            })
        {
            return Err(Error::protocol("invalid MCP initialize params"));
        }
    }
    Ok(())
}

pub fn mcp_request(
    id: serde_json::Value,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
}
pub fn mcp_success(id: serde_json::Value, result: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"result":result})
}
pub fn mcp_failure(id: serde_json::Value, code: i64, message: &str) -> serde_json::Value {
    serde_json::json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}
pub fn mcp_tool_result(value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"content":[],"structuredContent":value,"isError":false})
}
pub fn mcp_initialize(name: &str, version: &str) -> serde_json::Value {
    serde_json::json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": name, "version": version},
    })
}
pub fn mcp_tool(
    name: &str,
    description: &str,
    input_schema: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({"name":name,"description":description,"inputSchema":input_schema})
}
pub fn mcp_request_method(request: &serde_json::Value) -> Result<&str> {
    validate_mcp_request(request)?;
    if !request
        .get("id")
        .is_some_and(|id| id.is_string() || id.is_i64() || id.is_u64())
    {
        return Err(Error::Denied);
    }
    request
        .get("method")
        .and_then(serde_json::Value::as_str)
        .ok_or(Error::Denied)
}
pub fn mcp_tool_call(request: &serde_json::Value) -> Result<(&str, serde_json::Value)> {
    let name = request["params"]["name"].as_str().ok_or(Error::Denied)?;
    let arguments = request["params"]
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if !arguments.is_object() {
        return Err(Error::Denied);
    }
    Ok((name, arguments))
}

/// Agentic execution contracts. State transitions live in the state crate.
pub mod agentic {
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};

    pub const MAX_TOOLS: usize = 128;
    pub const MAX_CAPABILITIES: usize = 2048;
    pub const MAX_TASKS: usize = 2048;
    pub const MAX_JSON_BYTES: usize = 16 * 1024;
    /// Reserved key for a content-addressed task argument descriptor.
    pub const ARGUMENT_REFERENCE: &str = "$mistletoe.arguments.v1";
    pub const MAX_LEASE_MS: u64 = MAX_TASK_TTL_MS;
    pub const MAX_TASK_TTL_MS: u64 = 24 * 60 * 60 * 1000;
    pub const MAX_GRANT_TTL_MS: u64 = 30 * MAX_TASK_TTL_MS;

    #[derive(
        Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq, PartialOrd, Ord,
    )]
    #[serde(transparent)]
    pub struct ToolId(pub String);
    #[derive(
        Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq, PartialOrd, Ord,
    )]
    #[serde(transparent)]
    pub struct CapabilityId(pub String);
    #[derive(
        Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq, PartialOrd, Ord,
    )]
    #[serde(transparent)]
    pub struct TaskId(pub String);

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Tool {
        pub id: ToolId,
        pub service: String,
        pub name: String,
        pub description: String,
        pub input_schema: serde_json::Value,
        pub executors: BTreeSet<String>,
        pub allowed_owners: BTreeSet<String>,
        pub units: u64,
        pub requires_approval: bool,
        pub enabled: bool,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    pub struct RegisteredTool {
        pub definition: Tool,
        pub generation: u64,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Grant {
        pub id: CapabilityId,
        pub agent: String,
        pub tools: BTreeSet<ToolId>,
        pub fixed_arguments: BTreeMap<String, serde_json::Value>,
        pub max_calls: u64,
        pub max_units: u64,
        pub ttl_ms: u64,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    pub struct Capability {
        pub grant: Grant,
        pub owner: String,
        pub expires_ms: u64,
        pub revoked: bool,
        pub used_calls: u64,
        pub used_units: u64,
        pub reserved_calls: u64,
        pub reserved_units: u64,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    pub struct Lease {
        pub executor: String,
        pub attempt: u64,
        pub expires_ms: u64,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct Receipt {
        pub output_json: String,
        pub is_error: bool,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
    pub enum TaskState {
        AwaitingApproval,
        Queued,
        Leased { lease: Lease },
        Running { lease: Lease },
        Uncertain { lease: Lease, reason: String },
        Succeeded { receipt: Receipt },
        Failed { receipt: Receipt },
        Cancelled,
        Expired,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    pub struct Task {
        pub id: TaskId,
        pub key: String,
        pub actor: String,
        pub owner: String,
        pub capability: CapabilityId,
        pub tool: ToolId,
        pub generation: u64,
        pub arguments_json: String,
        pub ttl_ms: u64,
        pub units: u64,
        pub expires_ms: u64,
        pub attempt: u64,
        pub state: TaskState,
    }
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(tag = "resolution", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Resolution {
        Retry,
        Cancel,
        Record { receipt: Receipt },
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Action {
        RegisterTool {
            tool: Tool,
        },
        Grant {
            grant: Grant,
        },
        Revoke {
            capability: CapabilityId,
        },
        Submit {
            key: String,
            capability: CapabilityId,
            tool: ToolId,
            arguments_json: String,
            ttl_ms: u64,
        },
        Approve {
            task: TaskId,
        },
        Cancel {
            task: TaskId,
        },
        Claim {
            task: TaskId,
            lease_ms: u64,
        },
        Start {
            task: TaskId,
            attempt: u64,
        },
        Complete {
            task: TaskId,
            attempt: u64,
            receipt: Receipt,
        },
        Uncertain {
            task: TaskId,
            attempt: u64,
            reason: String,
        },
        Resolve {
            task: TaskId,
            outcome: Resolution,
        },
        Tick,
    }

    /// Accepted actions for an application hosting the agentic and research domains.
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(untagged)]
    pub enum ApplicationAction {
        Agentic(Action),
        Research(super::research::Action),
    }

    impl From<Action> for ApplicationAction {
        fn from(action: Action) -> Self {
            Self::Agentic(action)
        }
    }
    impl From<super::research::Action> for ApplicationAction {
        fn from(action: super::research::Action) -> Self {
            Self::Research(action)
        }
    }

    pub fn task_id(actor: &str, key: &str) -> TaskId {
        let mut commitment = Vec::new();
        commitment.extend_from_slice(actor.as_bytes());
        commitment.push(0);
        commitment.extend_from_slice(key.as_bytes());
        TaskId(super::digest(&commitment))
    }
    pub fn action_schema() -> super::Result<serde_json::Value> {
        serde_json::to_value(schemars::schema_for!(ApplicationAction))
            .map_err(super::Error::protocol)
    }
}

/// Verifiable research artifact contracts. State transitions live in the state crate.
pub mod research {
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeSet;

    /// Deterministic Merkle digests over research bundles, shared by the local
    /// artifact CLI and upstream verifier services.
    ///
    /// Encoding, versioned and domain-separated so encodings never collide:
    ///
    /// ```text
    /// frame(x)             = u64be(len(x)) || x
    /// leaf(path, content)  = sha256(LEAF_DOMAIN || frame(path) || frame(content))
    /// node(left, right)    = sha256(NODE_DOMAIN || left || right)
    /// ```
    ///
    /// Only relative paths and file contents feed the digest. Paths use `/`
    /// separators and are sorted as raw bytes before hashing. Each level pairs
    /// adjacent nodes left-to-right and duplicates the last node on odd counts,
    /// so a single-file bundle's root is that file's leaf hash.
    pub mod merkle {
        use sha2::{Digest, Sha256};

        pub const LEAF_DOMAIN: &[u8] = b"mistletoe/research/merkle/leaf/v1";
        pub const NODE_DOMAIN: &[u8] = b"mistletoe/research/merkle/node/v1";

        pub fn frame(hasher: &mut Sha256, bytes: &[u8]) {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        }

        pub fn hex(digest: impl AsRef<[u8]>) -> String {
            digest
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        }

        pub fn leaf(path: &str, content: &[u8]) -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(LEAF_DOMAIN);
            frame(&mut hasher, path.as_bytes());
            frame(&mut hasher, content);
            hasher.finalize().into()
        }

        pub fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
            let mut hasher = Sha256::new();
            hasher.update(NODE_DOMAIN);
            hasher.update(left);
            hasher.update(right);
            hasher.finalize().into()
        }

        /// Merkle root over an in-memory file set of `(path, content)` pairs,
        /// as lowercase hex. Empty sets have no root.
        pub fn root<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Option<String> {
            let mut level: Vec<[u8; 32]> = files
                .into_iter()
                .map(|(path, content)| leaf(path, content))
                .collect();
            if level.is_empty() {
                return None;
            }
            while level.len() > 1 {
                let mut next = Vec::with_capacity(level.len().div_ceil(2));
                for pair in level.chunks(2) {
                    next.push(match pair {
                        [left, right] => node(left, right),
                        [single] => node(single, single),
                        _ => unreachable!("chunks(2) yields one or two items"),
                    });
                }
                level = next;
            }
            level.pop().map(hex)
        }

        /// Merkle root restricted to the files under a `/`-separated prefix,
        /// used to bind specifications independently of the full bundle.
        pub fn prefixed_root<'a>(
            prefix: &str,
            files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        ) -> Option<String> {
            let prefix = format!("{prefix}/");
            root(
                files
                    .into_iter()
                    .filter(|(path, _)| path.starts_with(prefix.as_str())),
            )
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn single_file_root_is_the_leaf_hash() {
                let files: Vec<(&str, &[u8])> = vec![("paper/lemma_1.txt", b"statement")];
                assert_eq!(
                    root(files.clone()),
                    Some(hex(leaf("paper/lemma_1.txt", b"statement")))
                );
            }

            #[test]
            fn odd_levels_duplicate_the_last_node() {
                let a = leaf("a.txt", b"a");
                let b = leaf("b.txt", b"b");
                let c = leaf("c.txt", b"c");
                let cc = node(&c, &c);
                let ab = node(&a, &b);
                let files: Vec<(&str, &[u8])> =
                    vec![("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")];
                assert_eq!(root(files), Some(hex(node(&ab, &cc))));
            }

            #[test]
            fn prefixed_root_filters_by_prefix() {
                let files: Vec<(&str, &[u8])> = vec![("spec/a.lean", b"a"), ("src/b.lean", b"b")];
                assert_eq!(
                    prefixed_root("spec", files.clone()),
                    Some(hex(leaf("spec/a.lean", b"a")))
                );
                assert_eq!(prefixed_root("missing", files), None);
            }

            #[test]
            fn empty_set_has_no_root() {
                let files: Vec<(&str, &[u8])> = Vec::new();
                assert_eq!(root(files), None);
            }
        }
    }

    pub const MAX_ARTIFACT_DEPENDENCIES: usize = 1024;
    pub const MAX_VERIFICATION_SOURCE_FILES: usize = 4096;
    pub const MAX_VERIFICATION_SOURCE_BYTES: usize = 16 * 1024 * 1024;
    pub const MAX_AUDIT_VIOLATIONS: usize = 1024;

    #[derive(
        Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq, PartialOrd, Ord,
    )]
    #[serde(transparent)]
    pub struct ArtifactId(pub String);
    #[derive(
        Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq, PartialOrd, Ord,
    )]
    #[serde(transparent)]
    pub struct VerifierId(pub String);

    #[derive(
        Clone,
        Copy,
        Debug,
        Serialize,
        Deserialize,
        schemars::JsonSchema,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
    )]
    #[serde(rename_all = "snake_case")]
    pub enum ArtifactKind {
        FormalSpec,
        ProofModule,
        CodeModule,
        Dataset,
        Experiment,
    }

    #[derive(
        Clone,
        Copy,
        Debug,
        Serialize,
        Deserialize,
        schemars::JsonSchema,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
    )]
    #[serde(rename_all = "snake_case")]
    pub enum VerificationStatus {
        Verified,
        Failed,
        Uncertain,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct ResearchArtifact {
        pub artifact_id: ArtifactId,
        pub content_digest: String,
        pub kind: ArtifactKind,
        pub dependencies: Vec<ArtifactId>,
        /// Salted commitment that an author can open by disclosing the nonce.
        pub author_commitment: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct VerificationSubject {
        pub task_digest: String,
        pub result_digest: String,
        pub specification_digest: String,
        pub policy_digest: String,
    }

    impl VerificationSubject {
        pub fn validate(&self) -> super::Result<()> {
            super::validate_digest(&self.task_digest)?;
            super::validate_digest(&self.result_digest)?;
            super::validate_digest(&self.specification_digest)?;
            super::validate_digest(&self.policy_digest)
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(rename_all = "snake_case", deny_unknown_fields)]
    pub enum CheckKind {
        FormalProof,
        Reproduction,
        ModelReview { family: String },
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct VerifierProfile {
        pub organization: String,
        pub check: CheckKind,
        pub verifier_id: VerifierId,
        pub toolchain_name: String,
        pub toolchain_version: String,
        pub environment_digest: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct VerificationReceipt {
        pub subject: Box<VerificationSubject>,
        pub artifact_id: ArtifactId,
        pub verifier_profile: VerifierProfile,
        pub status: VerificationStatus,
        pub evidence_digest: String,
        #[serde(with = "super::base64_pad")]
        #[schemars(with = "String")]
        pub executor_public_key: Vec<u8>,
        #[serde(with = "super::base64_pad")]
        #[schemars(with = "String")]
        pub executor_signature: Vec<u8>,
    }

    /// Toolchain-agnostic soundness policy carried with every verification
    /// request so heterogeneous verifiers enforce identical guards.
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct SoundnessPolicy {
        /// Reject artifacts containing unproven stubs (e.g. Lean `sorry`).
        pub reject_unproven_stubs: bool,
        /// Reject artifacts introducing axioms beyond the declared baseline.
        pub reject_undeclared_axioms: bool,
        /// Reject artifacts whose specification drifts from `specification_digest`.
        pub reject_specification_drift: bool,
        /// Wall-clock bound in milliseconds; exceeding it yields `Uncertain`.
        pub timeout_ms: u64,
        /// Peak memory bound in bytes; exceeding it yields `Uncertain`.
        pub max_memory_bytes: u64,
    }

    /// Soundness rules a verifier can report violations against.
    #[derive(
        Clone,
        Copy,
        Debug,
        Serialize,
        Deserialize,
        schemars::JsonSchema,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
    )]
    #[serde(rename_all = "snake_case")]
    pub enum SoundnessRule {
        UnprovenStub,
        UndeclaredAxiom,
        SpecificationDrift,
        Timeout,
        MemoryLimit,
        ToolchainFailure,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct SoundnessViolation {
        pub rule: SoundnessRule,
        pub detail: String,
    }

    impl SoundnessViolation {
        pub fn bounded(rule: SoundnessRule, detail: &str) -> Self {
            let mut end = detail.len().min(super::MAX_SERVICE_METADATA);
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            Self {
                rule,
                detail: detail[..end].into(),
            }
        }
    }

    /// Toolchain-agnostic verification request served by upstream verifier MCP
    /// services. `sources` carries the artifact bundle as a deterministic
    /// path-to-content map so the service needs no external fetches.
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct VerifyRequest {
        pub artifact_id: ArtifactId,
        pub content_digest: String,
        pub specification_digest: String,
        pub sources: std::collections::BTreeMap<String, String>,
        pub policy: SoundnessPolicy,
    }

    /// Observed resource consumption of one verification run.
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct ResourceUsage {
        pub elapsed_ms: u64,
        pub peak_memory_bytes: u64,
    }

    /// Auditable result of one verification run with a verifier-defined evidence commitment.
    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub struct VerifyOutcome {
        pub artifact_id: ArtifactId,
        pub status: VerificationStatus,
        pub verifier_profile: VerifierProfile,
        pub resource: ResourceUsage,
        pub violations: Vec<SoundnessViolation>,
        pub evidence_digest: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema, PartialEq, Eq)]
    #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Action {
        Register {
            artifact: ResearchArtifact,
        },
        SetResearchVerifier {
            profile: VerifierProfile,
            enabled: bool,
        },
        RecordReceipt {
            receipt: VerificationReceipt,
        },
        /// Governance resolution of an uncertain consensus. `status` is the
        /// terminal adjudicated status (`Verified` or `Failed`); `note` is the
        /// signed adjudication rationale recorded for audit.
        Resolve {
            artifact: ArtifactId,
            status: VerificationStatus,
            note: String,
        },
        /// Open the authorship commitment by publishing the claimant's nonce.
        ClaimAuthorship {
            artifact: ArtifactId,
            nonce: String,
        },
    }

    impl ArtifactId {
        pub fn validate(&self) -> super::Result<()> {
            super::validate_identifier(&self.0)
        }
    }
    impl VerifierId {
        pub fn validate(&self) -> super::Result<()> {
            super::validate_identifier(&self.0)
        }
    }

    impl ResearchArtifact {
        pub fn validate(&self) -> super::Result<()> {
            self.artifact_id.validate()?;
            super::validate_digest(&self.content_digest)?;
            super::validate_digest(&self.author_commitment)?;
            if self.dependencies.len() > MAX_ARTIFACT_DEPENDENCIES {
                return Err(super::Error::Capacity);
            }
            let mut dependencies = BTreeSet::new();
            for dependency in &self.dependencies {
                dependency.validate()?;
                if !dependencies.insert(dependency) {
                    return Err(super::Error::protocol("duplicate artifact dependency"));
                }
            }
            if dependencies.contains(&self.artifact_id) {
                return Err(super::Error::protocol("artifact depends on itself"));
            }
            Ok(())
        }
    }

    impl VerifierProfile {
        pub fn independent_of(&self, other: &Self) -> bool {
            self.verifier_id != other.verifier_id
                && self.organization != other.organization
                && !(matches!(self.check, CheckKind::ModelReview { .. })
                    && self.check == other.check)
        }

        pub fn validate(&self) -> super::Result<()> {
            self.verifier_id.validate()?;
            super::validate_identifier(&self.organization)?;
            if let CheckKind::ModelReview { family } = &self.check {
                super::validate_identifier(family)?;
            }
            super::validate_identifier(&self.toolchain_name)?;
            super::validate_identifier(&self.toolchain_version)?;
            super::validate_digest(&self.environment_digest)
        }
    }

    impl VerificationReceipt {
        pub fn validate(&self) -> super::Result<()> {
            self.subject.validate()?;
            self.artifact_id.validate()?;
            self.verifier_profile.validate()?;
            super::validate_digest(&self.evidence_digest)?;
            if self.executor_public_key.len() != super::ML_DSA_65_PUBLIC_KEY_BYTES
                || self.executor_signature.len() != super::ML_DSA_65_SIGNATURE_BYTES
            {
                return Err(super::Error::Denied);
            }
            Ok(())
        }

        pub fn signing_bytes(
            &self,
            binding: &super::TrustBusinessBinding,
            content_digest: &str,
        ) -> super::Result<Vec<u8>> {
            let mut bytes = b"mistletoe/research/receipt/v2\0".to_vec();
            let payload = serde_json::to_vec(&(
                binding,
                content_digest,
                &self.subject,
                &self.artifact_id,
                &self.verifier_profile,
                self.status,
                &self.evidence_digest,
            ))
            .map_err(super::Error::protocol)?;
            bytes.extend(payload);
            Ok(bytes)
        }
    }

    impl SoundnessPolicy {
        pub fn digest(&self) -> super::Result<String> {
            self.validate()?;
            Ok(super::digest(
                &serde_json::to_vec(self).map_err(super::Error::protocol)?,
            ))
        }

        pub fn validate(&self) -> super::Result<()> {
            if self.timeout_ms == 0 || self.max_memory_bytes == 0 {
                return Err(super::Error::protocol(
                    "soundness policy limits must be positive",
                ));
            }
            Ok(())
        }
    }

    pub fn validate_source_path(path: &str) -> super::Result<()> {
        super::validate_identifier(path)?;
        if path.contains(['\\', ':']) || path.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(super::Error::protocol(
                "source paths must be relative and normalized",
            ));
        }
        Ok(())
    }

    impl VerifyRequest {
        /// Bind the exact task and result bytes supplied by the caller. Check
        /// the bundle and spec commitments before dispatching or signing.
        pub fn subject(&self, task: &[u8], result: &[u8]) -> super::Result<VerificationSubject> {
            self.validate()?;
            let files = self
                .sources
                .iter()
                .map(|(path, bytes)| (path.as_str(), bytes.as_bytes()));
            if merkle::root(files.clone()).as_ref() != Some(&self.content_digest)
                || merkle::prefixed_root("spec", files).as_ref() != Some(&self.specification_digest)
            {
                return Err(super::Error::Denied);
            }
            Ok(VerificationSubject {
                task_digest: super::digest(task),
                result_digest: super::digest(result),
                specification_digest: self.specification_digest.clone(),
                policy_digest: self.policy.digest()?,
            })
        }

        pub fn validate(&self) -> super::Result<()> {
            self.artifact_id.validate()?;
            super::validate_digest(&self.content_digest)?;
            super::validate_digest(&self.specification_digest)?;
            self.policy.validate()?;
            if self.sources.len() > MAX_VERIFICATION_SOURCE_FILES {
                return Err(super::Error::Capacity);
            }
            let mut bytes = 0usize;
            for (path, content) in &self.sources {
                validate_source_path(path)?;
                bytes = bytes
                    .checked_add(content.len())
                    .ok_or(super::Error::Capacity)?;
            }
            if bytes > MAX_VERIFICATION_SOURCE_BYTES {
                return Err(super::Error::Capacity);
            }
            Ok(())
        }
    }

    impl VerifyOutcome {
        pub fn validate(&self) -> super::Result<()> {
            self.artifact_id.validate()?;
            self.verifier_profile.validate()?;
            super::validate_digest(&self.evidence_digest)?;
            if self.violations.len() > MAX_AUDIT_VIOLATIONS {
                return Err(super::Error::Capacity);
            }
            for violation in &self.violations {
                if violation.detail.len() > super::MAX_SERVICE_METADATA {
                    return Err(super::Error::Capacity);
                }
            }
            match self.status {
                VerificationStatus::Verified => {
                    if !self.violations.is_empty() {
                        return Err(super::Error::protocol(
                            "verified outcome cannot carry violations",
                        ));
                    }
                }
                VerificationStatus::Failed | VerificationStatus::Uncertain => {}
            }
            Ok(())
        }
    }

    /// Salted authorship commitments opened by publishing the claimant's nonce.
    pub mod attribution {
        use sha2::{Digest, Sha256};

        pub const COMMITMENT_DOMAIN: &[u8] = b"mistletoe/research/attribution/v1";
        pub const MIN_NONCE_BYTES: usize = 16;

        /// Digest-shaped authorship commitment binding `(member, nonce)` to an
        /// artifact without revealing either.
        pub fn commitment(
            member: &str,
            nonce: &str,
            artifact_id: &str,
            content_digest: &str,
        ) -> String {
            let mut hasher = Sha256::new();
            hasher.update(COMMITMENT_DOMAIN);
            super::merkle::frame(&mut hasher, member.as_bytes());
            super::merkle::frame(&mut hasher, nonce.as_bytes());
            super::merkle::frame(&mut hasher, artifact_id.as_bytes());
            super::merkle::frame(&mut hasher, content_digest.as_bytes());
            super::merkle::hex(hasher.finalize())
        }

        /// Whether `(member, nonce)` opens `expected` for the given artifact.
        pub fn opens(
            expected: &str,
            member: &str,
            nonce: &str,
            artifact_id: &str,
            content_digest: &str,
        ) -> bool {
            commitment(member, nonce, artifact_id, content_digest) == expected
        }

        /// A nonce must be long enough to keep the commitment hiding.
        pub fn validate_nonce(nonce: &str) -> crate::Result<()> {
            if !(MIN_NONCE_BYTES..=128).contains(&nonce.len())
                || nonce.chars().any(char::is_control)
            {
                return Err(crate::Error::Denied);
            }
            Ok(())
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn commitment_hides_and_opens_with_nonce() {
                let expected = commitment(
                    "member-a",
                    "0123456789abcdef",
                    "artifact-a",
                    "ab".repeat(32).as_str(),
                );
                assert_eq!(expected.len(), 64);
                assert!(opens(
                    &expected,
                    "member-a",
                    "0123456789abcdef",
                    "artifact-a",
                    &"ab".repeat(32)
                ));
                assert!(!opens(
                    &expected,
                    "member-b",
                    "0123456789abcdef",
                    "artifact-a",
                    &"ab".repeat(32)
                ));
                assert!(!opens(
                    &expected,
                    "member-a",
                    "fedcba9876543210",
                    "artifact-a",
                    &"ab".repeat(32)
                ));
                assert!(!opens(
                    &expected,
                    "member-a",
                    "0123456789abcdef",
                    "artifact-b",
                    &"ab".repeat(32)
                ));
            }

            #[test]
            fn short_and_control_nonces_are_rejected() {
                assert!(validate_nonce("0123456789abcdef").is_ok());
                assert!(validate_nonce("short").is_err());
                assert!(validate_nonce("0123456789abcde\0").is_err());
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn digest() -> String {
            super::super::digest(b"content")
        }

        fn artifact() -> ResearchArtifact {
            ResearchArtifact {
                artifact_id: ArtifactId("artifact-a".into()),
                content_digest: digest(),
                kind: ArtifactKind::ProofModule,
                dependencies: Vec::new(),
                author_commitment: digest(),
            }
        }

        fn verifier() -> VerifierProfile {
            VerifierProfile {
                organization: "test".into(),
                check: CheckKind::FormalProof,
                verifier_id: VerifierId("verifier-a".into()),
                toolchain_name: "lean".into(),
                toolchain_version: "4.9.0".into(),
                environment_digest: digest(),
            }
        }

        #[test]
        fn artifact_roundtrip_and_unknown_fields() {
            let artifact = artifact();
            artifact.validate().unwrap();
            let value = serde_json::to_value(&artifact).unwrap();
            assert_eq!(
                serde_json::from_value::<ResearchArtifact>(value.clone()).unwrap(),
                artifact
            );
            let mut unknown = value;
            unknown["extra"] = true.into();
            assert!(serde_json::from_value::<ResearchArtifact>(unknown).is_err());
            assert_eq!(
                serde_json::to_value(ArtifactKind::FormalSpec).unwrap(),
                "formal_spec"
            );
        }

        #[test]
        fn artifact_rejects_invalid_fields_and_dependency_structures() {
            for invalid in [
                artifact_with(|a| a.artifact_id = ArtifactId(String::new())),
                artifact_with(|a| a.artifact_id = ArtifactId("a\0b".into())),
                artifact_with(|a| a.content_digest = "not-hex".into()),
                artifact_with(|a| a.content_digest = "A".repeat(64)),
                artifact_with(|a| a.author_commitment = String::new()),
                artifact_with(|a| {
                    a.dependencies = vec![ArtifactId("artifact-a".into())];
                }),
                artifact_with(|a| {
                    a.dependencies = vec![
                        ArtifactId("artifact-b".into()),
                        ArtifactId("artifact-b".into()),
                    ];
                }),
                artifact_with(|a| {
                    a.dependencies = vec![ArtifactId("bad\0id".into())];
                }),
            ] {
                assert!(invalid.validate().is_err());
            }
            let mut bounded = artifact();
            bounded.dependencies = (0..MAX_ARTIFACT_DEPENDENCIES as u64)
                .map(|i| ArtifactId(format!("artifact-{i}")))
                .collect();
            bounded.validate().unwrap();
            bounded.dependencies.push(ArtifactId("one-more".into()));
            assert!(bounded.validate().is_err());
        }

        fn artifact_with(edit: impl FnOnce(&mut ResearchArtifact)) -> ResearchArtifact {
            let mut artifact = artifact();
            edit(&mut artifact);
            artifact
        }

        #[test]
        fn verifier_profile_and_receipt_roundtrip_and_validation() {
            let verifier = verifier();
            verifier.validate().unwrap();
            let receipt = VerificationReceipt {
                subject: Box::new(VerificationSubject {
                    task_digest: digest(),
                    result_digest: digest(),
                    specification_digest: digest(),
                    policy_digest: policy().digest().unwrap(),
                }),
                artifact_id: ArtifactId("artifact-a".into()),
                verifier_profile: verifier.clone(),
                status: VerificationStatus::Verified,
                evidence_digest: digest(),
                executor_public_key: vec![0; super::super::ML_DSA_65_PUBLIC_KEY_BYTES],
                executor_signature: vec![0; super::super::ML_DSA_65_SIGNATURE_BYTES],
            };
            receipt.validate().unwrap();
            let value = serde_json::to_value(&receipt).unwrap();
            assert_eq!(
                serde_json::from_value::<VerificationReceipt>(value.clone()).unwrap(),
                receipt
            );
            assert_eq!(value["status"], "verified");
            let mut unknown = value;
            unknown["verifier_profile"]["extra"] = true.into();
            assert!(serde_json::from_value::<VerificationReceipt>(unknown).is_err());
            for (status, name) in [
                (VerificationStatus::Verified, "verified"),
                (VerificationStatus::Failed, "failed"),
                (VerificationStatus::Uncertain, "uncertain"),
            ] {
                assert_eq!(serde_json::to_value(status).unwrap(), name);
            }
            for invalid in [
                verifier_with(|v| v.verifier_id = VerifierId(String::new())),
                verifier_with(|v| v.toolchain_name = "x".repeat(129)),
                verifier_with(|v| v.toolchain_version = "\n".into()),
                verifier_with(|v| v.environment_digest = "z".repeat(64)),
            ] {
                assert!(invalid.validate().is_err());
            }
        }

        fn verifier_with(edit: impl FnOnce(&mut VerifierProfile)) -> VerifierProfile {
            let mut verifier = verifier();
            edit(&mut verifier);
            verifier
        }

        fn policy() -> SoundnessPolicy {
            SoundnessPolicy {
                reject_unproven_stubs: true,
                reject_undeclared_axioms: true,
                reject_specification_drift: true,
                timeout_ms: 60_000,
                max_memory_bytes: 1 << 30,
            }
        }

        fn request() -> VerifyRequest {
            let mut sources = std::collections::BTreeMap::new();
            sources.insert(
                "Main.lean".to_string(),
                "theorem t : True := trivial".to_string(),
            );
            sources.insert(
                "spec/Main.lean".to_string(),
                "def spec : Prop := True".to_string(),
            );
            VerifyRequest {
                artifact_id: ArtifactId("artifact-a".into()),
                content_digest: digest(),
                specification_digest: digest(),
                sources,
                policy: policy(),
            }
        }

        fn outcome() -> VerifyOutcome {
            VerifyOutcome {
                artifact_id: ArtifactId("artifact-a".into()),
                status: VerificationStatus::Verified,
                verifier_profile: verifier(),
                resource: ResourceUsage {
                    elapsed_ms: 100,
                    peak_memory_bytes: 1 << 20,
                },
                violations: Vec::new(),
                evidence_digest: digest(),
            }
        }

        #[test]
        fn verify_request_roundtrip_and_validation() {
            let baseline = request();
            baseline.validate().unwrap();
            let value = serde_json::to_value(&baseline).unwrap();
            assert_eq!(
                serde_json::from_value::<VerifyRequest>(value.clone()).unwrap(),
                baseline
            );
            let mut unknown = value;
            unknown["policy"]["extra"] = true.into();
            assert!(serde_json::from_value::<VerifyRequest>(unknown).is_err());

            for invalid in [
                request_with(|r| r.policy.timeout_ms = 0),
                request_with(|r| r.policy.max_memory_bytes = 0),
                request_with(|r| {
                    r.sources.insert("/abs/path.lean".into(), String::new());
                }),
                request_with(|r| {
                    r.sources.insert("a/../b.lean".into(), String::new());
                }),
                request_with(|r| {
                    r.sources.insert("a//b.lean".into(), String::new());
                }),
                request_with(|r| {
                    r.sources.insert("a/./b.lean".into(), String::new());
                }),
                request_with(|r| r.specification_digest = "nope".into()),
            ] {
                assert!(invalid.validate().is_err());
            }
            let mut bounded = request();
            bounded.sources.clear();
            for i in 0..MAX_VERIFICATION_SOURCE_FILES {
                bounded.sources.insert(format!("f{i}.lean"), String::new());
            }
            bounded.validate().unwrap();
            bounded
                .sources
                .insert("overflow.lean".into(), String::new());
            assert!(bounded.validate().is_err());
            let mut oversized = request();
            oversized
                .sources
                .insert("big.lean".into(), "x".repeat(MAX_VERIFICATION_SOURCE_BYTES));
            assert!(oversized.validate().is_err());
        }

        fn request_with(edit: impl FnOnce(&mut VerifyRequest)) -> VerifyRequest {
            let mut request = request();
            edit(&mut request);
            request
        }

        #[test]
        fn verify_outcome_roundtrip_and_status_consistency() {
            let baseline = outcome();
            baseline.validate().unwrap();
            let value = serde_json::to_value(&baseline).unwrap();
            assert_eq!(
                serde_json::from_value::<VerifyOutcome>(value.clone()).unwrap(),
                baseline
            );
            let mut unknown = value;
            unknown["resource"]["extra"] = 0.into();
            assert!(serde_json::from_value::<VerifyOutcome>(unknown).is_err());

            let violation = SoundnessViolation {
                rule: SoundnessRule::UnprovenStub,
                detail: "sorry at Main.lean:1".into(),
            };
            assert_eq!(
                serde_json::to_value(SoundnessRule::SpecificationDrift).unwrap(),
                "specification_drift"
            );
            let mut failed = outcome();
            failed.status = VerificationStatus::Failed;
            failed.violations.push(violation.clone());
            failed.validate().unwrap();
            let mut inconsistent = outcome();
            inconsistent.violations.push(violation);
            assert!(inconsistent.validate().is_err());
            let mut oversized = outcome();
            oversized.status = VerificationStatus::Failed;
            oversized.violations.push(SoundnessViolation {
                rule: SoundnessRule::ToolchainFailure,
                detail: "x".repeat(super::super::MAX_SERVICE_METADATA + 1),
            });
            assert!(oversized.validate().is_err());
        }
    }
}
const _: () = assert!(
    namespace::valid_organization(DEFAULT_ORGANIZATION),
    "MISTLETOE_ORGANIZATION must contain 1-64 lowercase ASCII letters, digits, or hyphens"
);

pub const KAD_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/kad/1");
pub const NODE_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/1");
pub const GOVERNANCE_TRUSTED_DOMAIN: &[u8] =
    concat!(organization!(), "/governance/trusted/1\0").as_bytes();
pub const DIRECTORY_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/directory/1");
pub const GOVERNANCE_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/application/1");
pub const EVENTS_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/application-events/1");
pub const RAFT_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/raft/1");
pub const OPS_PROTOCOL: &str = concat!(organization!(), "/mistletoe-ops/1");
pub const SESSION_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/session/1");
pub const MAX_FRAME: usize = 64 * 1024;
pub const MAX_SERVICE_METADATA: usize = 512;
pub const MAX_DIRECTORY_ADDRESSES: usize = 8;
pub const MAX_DIRECTORY_ADDRESS_BYTES: usize = 1024;
const MAX_ROOM_TEXT_BYTES: usize = 128;
pub const ROOM_PROTOCOL: &str = "minecraft/java/tcp";
pub const MAX_SERVICES: usize = 64;

#[derive(Clone, PartialEq, Message)]
pub struct DirectoryRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct ServiceRecord {
    /// Bounded application JSON; directory claims confer no authority.
    #[prost(bytes = "vec", tag = "4")]
    pub metadata: Vec<u8>,
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub protocol: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct DirectoryResponse {
    #[prost(string, repeated, tag = "2")]
    pub addresses: Vec<String>,
    #[prost(message, repeated, tag = "1")]
    pub services: Vec<ServiceRecord>,
}

#[derive(Clone, PartialEq, Message)]
pub struct OpenRequest {
    #[prost(string, tag = "1")]
    pub service_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct OpenResponse {
    #[prost(enumeration = "Status", tag = "1")]
    pub status: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Status {
    Unspecified = 0,
    Accepted = 1,
    Denied = 2,
    NotFound = 3,
    Busy = 4,
    AuthorityUnavailable = 5,
}

/// A four-byte big-endian size followed by protobuf; bounded before allocation.
pub async fn read_frame<M: Message + Default>(reader: &mut (impl AsyncRead + Unpin)) -> Result<M> {
    let mut size = [0; 4];
    reader.read_exact(&mut size).await?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_FRAME {
        return Err(Error::Protocol("frame too large".into()));
    }
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes).await?;
    M::decode(bytes.as_slice()).map_err(|e| Error::Protocol(e.to_string()))
}

pub async fn write_frame<M: Message>(
    writer: &mut (impl AsyncWrite + Unpin),
    message: &M,
) -> Result<()> {
    let size = message.encoded_len();
    if size > MAX_FRAME {
        return Err(Error::Protocol("frame too large".into()));
    }
    writer.write_all(&(size as u32).to_be_bytes()).await?;
    writer.write_all(&message.encode_to_vec()).await?;
    writer.flush().await?;
    Ok(())
}

#[derive(Clone, PartialEq, Message)]
pub struct JsonFrame {
    #[prost(bytes = "vec", tag = "1")]
    pub json: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub sequence: u32,
    #[prost(bool, tag = "3")]
    pub last: bool,
}

/// SHA-256 encoded as lowercase hexadecimal for canonical JSON commitments.
pub fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// Text-only LLM schema. Provider-specific parameters never cross this boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Privacy {
    Public,
    Sensitive,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmCapability {
    Vision,
    Pdf,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmAttachment {
    pub name: String,
    pub mime: String,
    pub data: String,
}
/// Game-independent instance binding, consumed by external adapters.
pub const GAME_SESSION_FILE: &str = "mistletoe-game-session.json";
pub const GAME_ADAPTER_VERSION: u32 = 1;
/// Maximum number of player entries in one game activity report, inclusive.
pub const MAX_REPORT_PLAYERS: usize = 256;
/// Maximum UTF-8 JSON body size in bytes for one game activity report, inclusive.
pub const MAX_REPORT_BYTES: usize = 512 * 1024;
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GameSession {
    pub protocol_version: u32,
    pub league: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmRequest {
    #[serde(default)]
    pub required_capabilities: std::collections::BTreeSet<LlmCapability>,
    #[serde(default)]
    pub attachments: Vec<LlmAttachment>,
    pub model: String,
    pub messages: Vec<LlmMessage>,
    /// Factual payload for purposes whose prompt template the gateway owns;
    /// the client never sees or composes the template itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub stream: bool,
    pub max_tokens: u32,
    pub purpose: String,
    pub privacy: Privacy,
}
/// A point account is attributed to the verified member and club, never a display name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointAccount {
    pub club: String,
    pub member: String,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAllowance {
    pub scope: String,
    pub epoch: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LlmUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LlmFrame {
    Delta { content: String },
}

/// Identity-authorized, content-addressed documents.
pub const DOCUMENT_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/documents/1");
#[derive(Clone, PartialEq, Message)]
pub struct DocumentRequest {
    #[prost(string, tag = "1")]
    pub hash: String,
}
#[derive(Clone, PartialEq, Message)]
pub struct DocumentChunk {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub sequence: u32,
    #[prost(bool, tag = "3")]
    pub last: bool,
}

// Federated-server operations schema. One request frame, one response frame; no streaming.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum OpsOp {
    ListInstances {},
    Status {
        instance: String,
    },
    Start {
        instance: String,
    },
    StartLeague {
        instance: String,
        league: String,
    },
    StopLeague {
        instance: String,
        league: String,
    },
    Stop {
        instance: String,
    },
    Restart {
        instance: String,
    },
    Kill {
        instance: String,
    },
    Logs {
        instance: String,
    },
    Capabilities {},
    Metrics {
        instance: Option<String>,
    },
    Command {
        instance: String,
        command: String,
    },
    ListJobs {
        offset: u32,
        limit: Option<u32>,
    },
    GetJob {
        job: String,
    },
    ListAudit {
        offset: u32,
        limit: Option<u32>,
    },
    ListBackups {
        instance: String,
        offset: u32,
        limit: Option<u32>,
    },
    CreateBackup {
        instance: String,
        label: String,
        idempotency_key: String,
    },
    VerifyBackup {
        instance: String,
        backup: String,
        idempotency_key: String,
    },
    RestoreBackup {
        instance: String,
        backup: String,
        idempotency_key: String,
    },
    DeleteBackup {
        instance: String,
        backup: String,
    },
}
impl OpsOp {
    /// Whether the operation only queries existing instance, telemetry, job or backup data.
    /// Lifecycle changes, console commands and backup jobs are not read-only, including
    /// backup verification because it submits a job. Unlisted operations default to false.
    /// This classification governs remembered-session reuse; servers must still enforce
    /// operation-specific permissions, including log and audit access.
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ListInstances { .. }
                | Self::Status { .. }
                | Self::Capabilities { .. }
                | Self::Metrics { .. }
                | Self::Logs { .. }
                | Self::ListJobs { .. }
                | Self::GetJob { .. }
                | Self::ListAudit { .. }
                | Self::ListBackups { .. }
        )
    }
}
/// The operation owns its target; there is no second, potentially conflicting instance field.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsRequest {
    pub op: OpsOp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<OpsDelegation>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsDelegation {
    pub envelope: McpEnvelope,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<serde_json::Value>,
}

pub const MCP_ENVELOPE_HEADER: &str = concat!("x-", organization!(), "-envelope");
pub const MCP_ENVELOPE_DOMAIN: &[u8] = concat!(organization!(), "/mcp/envelope/1\0").as_bytes();

/// Field order is the canonical JSON order used by MCP envelope signatures.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAudience {
    pub gateway: String,
    pub peer: String,
    pub service: String,
    pub tool: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpClaims {
    pub signer: String,
    pub public_key: String,
    pub aud: McpAudience,
    pub iat_ms: u64,
    pub exp_ms: u64,
    pub nonce: String,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpEnvelope {
    pub claims: McpClaims,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsInstanceState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Busy,
    Error,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsInstance {
    pub id: String,
    pub kind: String,
    pub state: OpsInstanceState,
    /// Nonnegative ping player count; adapters must validate signed backend counts.
    pub players_online: u32,
    pub players_max: u32,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<OpsInstance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OpsError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<OpsCapabilities>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<OpsMetrics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<OpsJob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<OpsJob>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backups: Vec<OpsBackup>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit: Vec<OpsAuditRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<u32>,
}

pub const OPS_PAGE_LIMIT: u32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsErrorCode {
    PermissionDenied,
    AuthorityUnavailable,
    InvalidRequest,
    NotFound,
    Busy,
    InvalidState,
    Conflict,
    Timeout,
    Failed,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsError {
    pub code: OpsErrorCode,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsCapabilities {
    pub persistent_jobs: bool,
    pub metrics: bool,
    pub console: bool,
    pub backups: bool,
    pub audit: bool,
    pub max_command_bytes: usize,
    pub max_page_limit: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsMetrics {
    pub target: String,
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_milli_percent: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_time_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub responsive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_available_bytes: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsJobKind {
    CreateBackup,
    VerifyBackup,
    RestoreBackup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsJobState {
    Queued,
    Running,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsBackup {
    pub id: String,
    pub instance: String,
    pub label: String,
    pub created_at_ms: i64,
    pub scope: String,
    pub sha256: String,
    pub original_size: u64,
    pub compressed_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsJob {
    pub id: String,
    pub kind: OpsJobKind,
    pub state: OpsJobState,
    pub actor: String,
    pub instance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_backup: Option<OpsBackup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safety_backup: Option<OpsBackup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    pub created_ms: u64,
    pub updated_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OpsError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    pub request_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpsAuditRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub timestamp_ms: u64,
    pub actor: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub request_digest: String,
    pub success: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<OpsErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_metadata_is_bounded_and_strict() {
        let room = RoomMetadata {
            school: "a".into(),
            version: "26.3".into(),
            players_max: 12,
        };
        room.validate().unwrap();
        let value = serde_json::to_value(&room).unwrap();
        assert_eq!(
            serde_json::from_value::<RoomMetadata>(value.clone()).unwrap(),
            room
        );
        let mut unknown = value;
        unknown["admin"] = true.into();
        assert!(serde_json::from_value::<RoomMetadata>(unknown).is_err());
        for room in [
            RoomMetadata {
                school: String::new(),
                ..room.clone()
            },
            RoomMetadata {
                version: "x".repeat(MAX_ROOM_TEXT_BYTES + 1),
                ..room.clone()
            },
            RoomMetadata {
                players_max: 0,
                ..room
            },
        ] {
            assert!(room.validate().is_err());
        }
    }

    fn sample_instance() -> OpsInstance {
        OpsInstance {
            id: "survival-1".into(),
            kind: "java".into(),
            state: OpsInstanceState::Running,
            players_online: 5,
            players_max: 20,
            version: "1.20.4".into(),
            description: Some("A Minecraft Server".into()),
        }
    }

    #[test]
    fn ops_request_roundtrip() {
        for op in [
            OpsOp::ListInstances {},
            OpsOp::Status {
                instance: "a".into(),
            },
            OpsOp::Start {
                instance: "a".into(),
            },
            OpsOp::Stop {
                instance: "a".into(),
            },
            OpsOp::Restart {
                instance: "a".into(),
            },
            OpsOp::Kill {
                instance: "a".into(),
            },
            OpsOp::Logs {
                instance: "a".into(),
            },
        ] {
            let request = OpsRequest {
                delegation: None,
                op,
            };
            let json = serde_json::to_string(&request).unwrap();
            let parsed: OpsRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(request, parsed);
        }
    }

    #[test]
    fn ops_legacy_request_and_audit_omit_delegation_metadata() {
        let request: OpsRequest =
            serde_json::from_str(r#"{"op":{"op":"list_instances"}}"#).unwrap();
        assert_eq!(request.delegation, None);
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"op":{"op":"list_instances"}}"#
        );
        let legacy = serde_json::json!({
            "timestamp_ms": 1, "actor": "device", "action": "start",
            "request_digest": "digest", "success": true,
        });
        let record: OpsAuditRecord = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!((record.relay.clone(), record.nonce.clone()), (None, None));
        assert_eq!(serde_json::to_value(&record).unwrap(), legacy);
        let mut delegated = record;
        delegated.relay = Some("gateway".into());
        delegated.nonce = Some("nonce".into());
        assert_eq!(
            serde_json::from_slice::<OpsAuditRecord>(&serde_json::to_vec(&delegated).unwrap())
                .unwrap(),
            delegated
        );
    }

    #[test]
    fn ops_op_serializes_with_snake_case_tag() {
        let json = serde_json::to_string(&OpsRequest {
            delegation: None,
            op: OpsOp::ListInstances {},
        })
        .unwrap();
        assert_eq!(json, r#"{"op":{"op":"list_instances"}}"#);
        let json = serde_json::to_string(&OpsRequest {
            delegation: None,
            op: OpsOp::Restart {
                instance: "a".into(),
            },
        })
        .unwrap();
        assert_eq!(json, r#"{"op":{"op":"restart","instance":"a"}}"#);
    }

    #[test]
    fn ops_response_roundtrip() {
        let response = OpsResponse {
            ok: true,
            instances: vec![sample_instance()],
            ..Default::default()
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            json,
            r#"{"ok":true,"instances":[{"id":"survival-1","kind":"java","state":"running","players_online":5,"players_max":20,"version":"1.20.4","description":"A Minecraft Server"}]}"#
        );
        let parsed: OpsResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(response, parsed);
    }

    #[test]
    fn ops_response_with_logs_and_error() {
        let response = OpsResponse {
            ok: false,
            instances: Vec::new(),
            logs: Some("booting...".into()),
            error: Some(OpsError {
                code: OpsErrorCode::Busy,
                message: "instance locked".into(),
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            json,
            r#"{"ok":false,"logs":"booting...","error":{"code":"busy","message":"instance locked"}}"#
        );
        let parsed: OpsResponse = serde_json::from_str(&json).unwrap();
        assert!(!parsed.ok);
        assert_eq!(parsed.logs.as_deref(), Some("booting..."));
        assert_eq!(
            parsed.error.as_ref().map(|error| error.message.as_str()),
            Some("instance locked")
        );
    }

    #[test]
    fn ops_request_rejects_unknown_fields() {
        assert!(
            serde_json::from_str::<OpsRequest>(r#"{"op":{"op":"start","instance":"a"},"extra":1}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<OpsRequest>(r#"{"op":{"op":"start","instance":"a","extra":1}}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<OpsRequest>(r#"{"op":{"op":"nuke","instance":"a"}}"#).is_err()
        );
    }

    #[test]
    fn ops_request_rejects_missing_targets_and_unit_payloads() {
        for op in ["status", "start", "stop", "restart", "kill", "logs"] {
            for payload in [
                serde_json::json!({"op": {"op": op}}),
                serde_json::json!({"op": {"op": op, "instance": null}}),
                serde_json::json!({"op": {"op": op, "instance": "a", "extra": true}}),
            ] {
                assert!(serde_json::from_value::<OpsRequest>(payload).is_err());
            }
        }
        assert!(
            serde_json::from_str::<OpsRequest>(r#"{"op":{"op":"list_instances","instance":"a"}}"#)
                .is_err()
        );
    }

    #[test]
    fn ops_instance_states_roundtrip() {
        for (state, name) in [
            (OpsInstanceState::Stopped, "stopped"),
            (OpsInstanceState::Starting, "starting"),
            (OpsInstanceState::Running, "running"),
            (OpsInstanceState::Stopping, "stopping"),
            (OpsInstanceState::Busy, "busy"),
            (OpsInstanceState::Error, "error"),
        ] {
            let mut instance = sample_instance();
            instance.state = state;
            let value = serde_json::to_value(&instance).unwrap();
            assert_eq!(value["state"], name);
            assert_eq!(
                serde_json::from_value::<OpsInstance>(value).unwrap(),
                instance
            );
        }
    }

    #[test]
    fn ops_instance_rejects_unknown_fields_and_bad_state() {
        let json = serde_json::to_string(&sample_instance()).unwrap();
        assert!(
            serde_json::from_str::<OpsInstance>(
                &json.replace("\"kind\":\"java\"", "\"kind\":\"java\",\"extra\":true")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<OpsInstance>(&json.replace("\"running\"", "\"onfire\""))
                .is_err()
        );
        assert_eq!(
            serde_json::from_str::<OpsInstance>(
                &json.replace(r#","description":"A Minecraft Server""#, "")
            )
            .unwrap()
            .description,
            None
        );
    }

    #[test]
    fn ops_extended_operations_roundtrip() {
        let request = OpsRequest {
            delegation: None,
            op: OpsOp::CreateBackup {
                instance: "survival".into(),
                label: "before update".into(),
                idempotency_key: "request-1".into(),
            },
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(serde_json::from_str::<OpsRequest>(&json).unwrap(), request);
        let response = OpsResponse {
            ok: true,
            capabilities: Some(OpsCapabilities {
                persistent_jobs: true,
                metrics: true,
                console: true,
                backups: true,
                audit: true,
                max_command_bytes: 1024,
                max_page_limit: OPS_PAGE_LIMIT,
            }),
            ..Default::default()
        };
        let json = serde_json::to_string(&response).unwrap();
        assert_eq!(
            serde_json::from_str::<OpsResponse>(&json).unwrap(),
            response
        );
    }

    #[test]
    fn ops_response_rejects_unknown_fields() {
        let response = OpsResponse {
            ok: true,
            ..OpsResponse::default()
        };
        let json = serde_json::to_string(&response).unwrap();
        assert!(
            serde_json::from_str::<OpsResponse>(
                &json.replace("\"ok\":true", "\"ok\":true,\"extra\":1")
            )
            .is_err()
        );
    }
}

/// Host-asserted display metadata. Authentication uses delegated credentials only.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomMetadata {
    pub school: String,
    pub version: String,
    pub players_max: u32,
}

impl RoomMetadata {
    pub fn validate(&self) -> Result<()> {
        if self.school.is_empty()
            || self.school.len() > MAX_ROOM_TEXT_BYTES
            || self.version.is_empty()
            || self.version.len() > MAX_ROOM_TEXT_BYTES
            || self.school.chars().any(char::is_control)
            || self.version.chars().any(char::is_control)
            || self.players_max == 0
        {
            return Err(Error::Protocol("invalid room metadata".into()));
        }
        Ok(())
    }
}

/// CIDv1, SHA2-256; this profile supports raw (0x55) and DAG-JSON (0x0129).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct Cid(pub(crate) String);
impl<'de> serde::Deserialize<'de> for Cid {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> std::result::Result<Self, D::Error> {
        let text = <String as serde::Deserialize>::deserialize(decoder)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpldLink {
    #[serde(rename = "/")]
    pub cid: Cid,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpldBlock {
    pub cid: Cid,
    pub data: String,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileLayout {
    Full {
        tree: IpldLink,
    },
    Diff {
        offset: u64,
        remove: u64,
        insert: IpldLink,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FileNode {
    Chunks {
        children: Vec<IpldLink>,
    },
    File {
        parent: Option<IpldLink>,
        size: u64,
        checksum: String,
        depth: u32,
        layout: FileLayout,
    },
    Commit {
        parent: Option<IpldLink>,
        files: std::collections::BTreeMap<String, IpldLink>,
        message: String,
    },
}

/// Unified, explicitly revoked federation identity history. No qualification expires.
pub const TRUST_PROTOCOL: &str = concat!("/", organization!(), "/mistletoe/trust/1");
pub const TRUST_SIGNING_DOMAIN: &[u8] = concat!(organization!(), "/mistletoe/trust/1\0").as_bytes();
pub const MAX_TRUST_RECORD: usize = 512 * 1024;
pub const MAX_TRUST_PAGE: usize = 64;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustFounder {
    pub member: String,
    pub club: String,
    pub public_key: Vec<u8>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustGenesis {
    pub namespace: Namespace,
    pub founders: Vec<TrustFounder>,
    pub quorum: usize,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustSignature {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustRecord {
    pub federation: String,
    pub genesis: String,
    pub sequence: u64,
    pub previous: String,
    pub action: TrustAction,
    pub signatures: Vec<TrustSignature>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrustAction {
    ConfirmMember {
        member: String,
        club: String,
        device: Option<String>,
        evidence: String,
        verifier: Option<String>,
    },
    RevokeMembership {
        member: String,
        club: String,
    },
    BindDevice {
        member: String,
        device: String,
    },
    BindAttribute {
        member: String,
        club: String,
        kind: String,
        value: String,
    },
    UnbindAttribute {
        member: String,
        kind: String,
    },
    RevokeDevice {
        member: String,
        device: String,
    },
    ProposeSuccession {
        id: String,
        chairs: std::collections::BTreeMap<String, String>,
        quorum: usize,
    },
    ApproveSuccession {
        id: String,
    },
    ExecuteSuccession {
        id: String,
    },
    CancelSuccession {
        id: String,
    },
    AuthorizeVerifier {
        id: String,
        club: String,
        device: String,
        evidence: std::collections::BTreeSet<String>,
    },
    RevokeVerifier {
        id: String,
    },
    RegisterService {
        service: String,
        audience: String,
        club: String,
    },
    GrantPermission {
        id: String,
        member: String,
        service: String,
        permission: String,
    },
    RevokePermission {
        id: String,
    },
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustCheckpoint {
    pub genesis: String,
    pub sequence: u64,
    pub head: String,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrustRequest {
    Genesis,
    Read { checkpoint: TrustCheckpoint },
    Append { record: TrustRecord },
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustResponse {
    pub checkpoint: TrustCheckpoint,
    pub records: Vec<TrustRecord>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis: Option<TrustGenesis>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustRequirement {
    /// Empty means no membership requirement; otherwise one listed club is required.
    pub clubs: std::collections::BTreeSet<String>,
    /// A service-scoped permission, evaluated independently of membership.
    pub permission: Option<String>,
}

/// A business chain pins the unified identity genesis but keeps its own service/role boundary.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrustBusinessBinding {
    pub genesis: String,
    pub namespace: String,
    pub audience: String,
    pub service: String,
    pub club: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAdmission {
    pub member: String,
    pub clubs: std::collections::BTreeSet<String>,
    pub attributes: std::collections::BTreeMap<String, String>,
}

#[cfg(test)]
mod identifier_tests {
    use super::validate_identifier;
    #[test]
    fn identifiers_have_shared_whitespace_control_and_byte_limits() {
        for invalid in ["", " ", "\n", "a\0b", &"x".repeat(129)] {
            assert!(validate_identifier(invalid).is_err());
        }
        for valid in ["member-a", "社团", &"x".repeat(128)] {
            assert!(validate_identifier(valid).is_ok());
        }
    }
}

/// Stable application error classification for native/UI boundaries. Messages are diagnostic only.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientErrorCode {
    IdentityNotConfigured,
    IdentityUnavailable,
    AuthorityUnavailable,
    AccessDenied,
    InvalidRequest,
    Network,
    Timeout,
    NotFound,
    Capacity,
    Conflict,
    OperationFailed,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFailure {
    pub code: ClientErrorCode,
    pub message: String,
}
impl From<String> for ClientFailure {
    fn from(message: String) -> Self {
        Self {
            code: ClientErrorCode::OperationFailed,
            message,
        }
    }
}
impl From<&str> for ClientFailure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

/// Private push subscriptions travel only over an authorized service stream, never the application journal.
pub const APPLICATION_PUSH_PROTOCOL: &str = concat!("/", organization!(), "/notifications/1");
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApplicationPushRequest {
    Info,
    Subscribe {
        endpoint: String,
        p256dh: String,
        auth: String,
    },
    Verify {
        challenge: String,
    },
    Unsubscribe,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct ApplicationPushResponse {
    pub ok: bool,
    pub vapid: String,
    pub error: Option<String>,
}

/// Supported activity attachments. Detection is based on content, never a client filename.
pub fn llm_document_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"%PDF-") {
        Some("application/pdf")
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        Some("image/webp")
    } else {
        None
    }
}

/// Upper bound for a task's local provider request material and attachments.
pub const MAX_LLM_REQUEST_BYTES: usize = 16 * 1024 * 1024;
