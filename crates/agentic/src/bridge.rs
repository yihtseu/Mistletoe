use crate::{
    Domains, Error, REQUEST_TTL_MS, Result, SERVICE, artifact,
    config::{self, BridgeConfig},
    domains::DomainsAction,
    wire,
};
use identity::{Identity, mcp_envelope as envelope};
use journal::journal::{Command, Response, SignedCommand, TrustHistory, TrustedCommand, now_ms};
use protocol::{
    McpAudience, McpClaims,
    research::{ArtifactId, ArtifactKind, ResearchArtifact, attribution},
};
use rmcp::{
    ErrorData as McpError, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
        ServerConfig, Tool,
    },
    service::{RequestContext, RoleServer, ServiceExt},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

mod consensus;

pub struct Bridge {
    pub config: BridgeConfig,
    key: Identity,
    http: reqwest::Client,
    trust: tokio::sync::Mutex<identity::trust::TrustState>,
}
impl Bridge {
    pub(crate) async fn trust_at(
        &self,
        checkpoint: &protocol::TrustCheckpoint,
    ) -> Result<tokio::sync::MutexGuard<'_, identity::trust::TrustState>> {
        let trust = self.trust.lock().await;
        if trust.checkpoint() != checkpoint {
            return Err(Error::Conflict);
        }
        Ok(trust)
    }

    pub(crate) fn signer(&self) -> identity::PeerId {
        self.key.peer_id()
    }

    pub fn new(config: BridgeConfig) -> Result<Self> {
        let trust = config.manifest.trust()?;
        config::endpoint(&config.endpoint)?;
        let voters = match &config.pinned_voters {
            Some(voters) => {
                state::governance::validate_consensus_members(voters)?;
                voters
            }
            None => &config.manifest.consensus().peers()?,
        };
        if !voters.values().any(|peer| peer.peer == config.node_peer) {
            return Err(Error::Denied);
        }
        Ok(Self {
            key: Identity::load(&config.key_file)?,
            http: config::http_client()?,
            config,
            trust: tokio::sync::Mutex::new(trust),
        })
    }
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = protocol::mcp_request(json!(uuid::Uuid::new_v4().to_string()), method, params);
        let tool = if method == "tools/call" {
            body["params"]["name"].as_str().ok_or(Error::Denied)?
        } else {
            method
        };
        let commitment = mcp::request_commitment(&body).map_err(Error::protocol)?;
        let now = now_ms()?;
        let signed = envelope::sign_with_namespace(
            McpClaims {
                signer: self.key.peer_id().to_string(),
                public_key: multibase::Base::Base64Pad.encode(self.key.public_key().to_bytes()),
                aud: McpAudience {
                    gateway: self.config.node_peer.clone(),
                    peer: self.config.node_peer.clone(),
                    service: SERVICE.into(),
                    tool: tool.into(),
                },
                iat_ms: now,
                exp_ms: now + REQUEST_TTL_MS,
                nonce: uuid::Uuid::new_v4().to_string(),
                digest: envelope::request_digest(&commitment).map_err(Error::protocol)?,
            },
            &self.key,
            &self.config.manifest.genesis.namespace,
        )
        .map_err(Error::protocol)?;
        let mut request = self
            .http
            .post(&self.config.endpoint)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", protocol::MCP_PROTOCOL_VERSION)
            .header("Mcp-Method", method)
            .header(
                protocol::MCP_ENVELOPE_HEADER,
                envelope::encode_header(&signed).map_err(Error::protocol)?,
            );
        if method == "tools/call" {
            request = request.header("Mcp-Name", tool);
        }
        let timeout_ms = if method == "tools/call" && tool == "task_execute" {
            protocol::agentic::MAX_TASK_TTL_MS + REQUEST_TTL_MS
        } else {
            3 * REQUEST_TTL_MS
        };
        let request = request.timeout(std::time::Duration::from_millis(timeout_ms));
        let response = request.json(&body).send().await.map_err(Error::protocol)?;
        wire::response(response, &body["id"])
            .await
            .map_err(|error| {
                Error::protocol(format!("{tool} on {}: {error}", self.config.node_peer))
            })
    }
    pub async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "completion" => {
                let crate::contributions::Lookup { task } =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                protocol::validate_digest(&task.0)?;
                let challenge = uuid::Uuid::new_v4().to_string();
                let report = self
                    .remote_call(
                        "contribution_report",
                        json!({"challenge":challenge,"task":task}),
                    )
                    .await?;
                crate::contributions::verify_completion(
                    &report,
                    &self.config.node_peer,
                    &self.config.manifest.application_pin()?,
                    &challenge,
                    &task,
                )?;
                Ok(report)
            }
            "contributions" if arguments == json!({}) => {
                let challenge = uuid::Uuid::new_v4().to_string();
                let report = self
                    .remote_call("contribution_report", json!({"challenge":challenge}))
                    .await?;
                crate::contributions::verify(
                    &report,
                    &self.config.node_peer,
                    &self.config.manifest.application_pin()?,
                    &challenge,
                )?;
                Ok(report)
            }
            "contributions" => Err(Error::Denied),
            "consensus_status" if arguments == json!({}) => self.consensus_status().await,
            "consensus_status" => Err(Error::Denied),
            "consensus_set_members" => {
                self.set_consensus_members(
                    serde_json::from_value(arguments).map_err(Error::protocol)?,
                )
                .await
            }
            _ => self.remote_call(name, arguments).await,
        }
    }
    async fn remote_call(&self, name: &str, arguments: Value) -> Result<Value> {
        let result = self
            .rpc("tools/call", json!({"name":name,"arguments":arguments}))
            .await?;
        if result["isError"] == true {
            if name == "application_submit"
                && result["_meta"]["mistletoe/error"] == json!(protocol::ClientErrorCode::Conflict)
            {
                return Err(Error::Conflict);
            }
            return Err(Error::protocol(result));
        }
        result
            .get("structuredContent")
            .cloned()
            .ok_or(Error::Denied)
    }
    pub async fn snapshot(&self) -> Result<(Response<Domains>, TrustHistory)> {
        let value = self.call("application_snapshot", json!({})).await?;
        let response: Response<Domains> =
            serde_json::from_value(value["snapshot"].clone()).map_err(Error::protocol)?;
        response.verify(&self.config.manifest.application_pin()?)?;
        if response.error.is_some() {
            return Err(Error::Denied);
        }
        let history: TrustHistory =
            serde_json::from_value(value["history"].clone()).map_err(Error::protocol)?;
        let mut trust = self.trust.lock().await;
        let known = trust.checkpoint().clone();
        let mut replay = identity::trust::TrustState::new_with_namespace(
            &history.genesis,
            &self.config.manifest.genesis_pin,
            self.config.manifest.genesis.namespace.clone(),
        )?;
        for record in &history.records {
            replay.apply(record)?;
            if replay.checkpoint().sequence == known.sequence && replay.checkpoint() != &known {
                return Err(Error::Denied);
            }
        }
        if replay.checkpoint().sequence < known.sequence {
            return Err(Error::Denied);
        }
        *trust = replay;
        Ok((response, history))
    }

    // Keep only the verified projection. No full history crosses the wire
    // when the bridge and voter already agree on the signed identity head.
    pub(crate) async fn current(&self) -> Result<(Response<Domains>, protocol::TrustCheckpoint)> {
        let mut trust = self.trust.lock().await;
        loop {
            let from = trust.checkpoint().clone();
            let mut page = self.remote_call("application_delta", json!(from)).await?;
            if let Some(records) = page.get_mut("records") {
                let records: Vec<protocol::TrustRecord> =
                    serde_json::from_value(records.take()).map_err(Error::protocol)?;
                if records.is_empty() || records.len() > protocol::MAX_TRUST_PAGE {
                    return Err(Error::Denied);
                }
                for record in records {
                    trust.apply(&record)?;
                }
                continue;
            }
            if page["checkpoint"] != json!(from) {
                return Err(Error::Denied);
            }
            let response: Response<Domains> =
                serde_json::from_value(page["snapshot"].take()).map_err(Error::protocol)?;
            response.verify(&self.config.manifest.application_pin()?)?;
            if response.error.is_some() {
                return Err(Error::Denied);
            }
            return Ok((response, from));
        }
    }
    pub async fn apply(&self, action: impl Into<DomainsAction>) -> Result<Value> {
        let (response, checkpoint) = self.current().await?;
        let state = response.state.as_ref().ok_or(Error::Denied)?;
        let mut action = action.into();
        let upload = crate::arguments::compact(
            &mut action,
            &state.domain.agentic,
            &self.key.peer_id().to_string(),
            &self.config.node_peer,
        )?;
        let committed = self
            .submit(
                response,
                checkpoint,
                state::governance::Action::Domain(action),
            )
            .await?;
        if let Some(upload) = upload {
            self.call("task_arguments_put", upload).await.map_err(|error|
                Error::protocol(format!("task committed but argument upload failed; retry the same submission: {error}")))?;
        }
        Ok(committed)
    }
    pub(crate) async fn submit(
        &self,
        response: Response<Domains>,
        checkpoint: protocol::TrustCheckpoint,
        action: state::governance::Action<Domains>,
    ) -> Result<Value> {
        let proof = response.proof.ok_or(Error::Denied)?;
        let state = response.state.ok_or(Error::Denied)?;
        let command = SignedCommand::sign_with_namespace(
            &self.key,
            TrustedCommand {
                genesis: proof.genesis_hash,
                previous: proof.head.ok_or(Error::Denied)?,
                identity: checkpoint,
                command: Command {
                    revision: state.revision,
                    expires_ms: now_ms()? + REQUEST_TTL_MS,
                    action,
                },
            },
            &self.config.manifest.genesis.namespace,
        )?;
        let arguments = journal::mcp::submit_arguments(&command)?;
        self.remote_call("application_submit", arguments).await
    }
    pub async fn register_artifact(&self, input: RegisterArtifactInput) -> Result<Value> {
        let content_digest = artifact::bundle_digest(&input.bundle)?;
        let author_commitment = match (input.nonce_file, input.author_commitment) {
            (Some(path), None) => {
                let (_, history) = self.snapshot().await?;
                let trust = self.config.manifest.verify_history(&history)?;
                let signer = self.key.peer_id().to_string();
                let member = trust.member_for_device(&signer).ok_or(Error::Denied)?;
                let nonce = match std::fs::symlink_metadata(&path) {
                    Ok(_) => config::secret(&path)?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        artifact::create_nonce(&path)?
                    }
                    Err(error) => return Err(error.into()),
                };
                attribution::validate_nonce(&nonce)?;
                attribution::commitment(member, &nonce, &input.id, &content_digest)
            }
            (None, Some(commitment)) => commitment,
            _ => {
                return Err(Error::protocol(
                    "provide exactly one of nonce_file or author_commitment",
                ));
            }
        };
        let research = ResearchArtifact {
            artifact_id: ArtifactId(input.id),
            content_digest,
            kind: input.kind,
            dependencies: input.dependencies.into_iter().map(ArtifactId).collect(),
            author_commitment,
        };
        research.validate()?;
        let result = self
            .apply(DomainsAction::Research(state::research::Action::Register {
                artifact: research.clone(),
            }))
            .await?;
        Ok(json!({"artifact": research, "result": result}))
    }
    pub async fn claim_authorship(&self, input: ClaimAuthorshipInput) -> Result<Value> {
        let nonce = config::secret(&input.nonce_file)?;
        let result = self
            .apply(DomainsAction::Research(
                state::research::Action::ClaimAuthorship {
                    artifact: ArtifactId(input.artifact.clone()),
                    nonce,
                },
            ))
            .await?;
        Ok(json!({"artifact": input.artifact, "result": result}))
    }
    pub async fn export_receipt_bundle(&self, artifact_id: &str) -> Result<Value> {
        let (snapshot, history) = self.snapshot().await?;
        let trust = self.config.manifest.verify_history(&history)?;
        let state = snapshot.state.as_ref().ok_or(Error::NotFound)?;
        let id = ArtifactId(artifact_id.into());
        let record = state
            .domain
            .research
            .artifacts
            .get(&id)
            .ok_or(Error::NotFound)?;
        Ok(json!({
            "schema": "mistletoe.receipt-bundle/v2",
            "namespace": self.config.manifest.genesis.namespace,
            "genesis_pin": self.config.manifest.genesis_pin,
            "binding": self.config.manifest.binding(),
            "trust_checkpoint": trust.checkpoint(),
            "revision": state.revision,
            "snapshot_proof": snapshot.proof,
            "artifact_id": artifact_id,
            "record": record,
        }))
    }
    pub fn mcp_tools() -> Result<Vec<Tool>> {
        let mut schema = protocol::agentic::action_schema()?;
        schema["type"] = json!("object");
        let mut register = serde_json::to_value(schemars::schema_for!(RegisterArtifactInput))
            .map_err(Error::protocol)?;
        register["oneOf"] = json!([
            {"required": ["nonce_file"]},
            {"required": ["author_commitment"]}
        ]);
        Ok(vec![
            mcp_tool(
                "worker_heartbeat",
                "Replace or withdraw this device's capacity advertisement on the configured voter",
                crate::directory::heartbeat_schema()?,
            ),
            mcp_tool(
                "worker_list",
                "List available workers known to this voter, optionally filtered by tool",
                crate::directory::list_schema()?,
            ),
            mcp_tool(
                "node_capacity",
                "Read the node's current resource capacity and adaptive function decisions",
                json!({"type":"object","additionalProperties":false}),
            ),
            mcp_tool(
                "consensus_status",
                "Read the authorized voter roster, effective Raft voters and convergence status",
                json!({"type":"object","additionalProperties":false}),
            ),
            mcp_tool(
                "consensus_set_members",
                "Admin only. Replace the complete voter roster at a reviewed revision. Check consensus_status until converged.",
                serde_json::to_value(schemars::schema_for!(consensus::Change))
                    .map_err(Error::protocol)?,
            ),
            mcp_tool(
                "identity_member",
                "Look up a device at the last verified identity head",
                crate::membership::schema()?,
            ),
            mcp_tool(
                "agent_page",
                "Read a node-reported page of tasks or capabilities. Continue using next_after and revision.",
                crate::page::schema()?,
            ),
            mcp_tool(
                "agent_state",
                "Read the permissioned chain and verified identity history",
                json!({"type":"object","additionalProperties":false}),
            ),
            mcp_tool(
                "completion",
                "Verify voter-signed completion evidence for a task without exporting its output",
                json!({"type":"object","properties":{"task":{"type":"string"}},"required":["task"],"additionalProperties":false}),
            ),
            mcp_tool(
                "contributions",
                "Verify signed per-device execution and verification outcomes at a committed revision",
                json!({"type":"object","additionalProperties":false}),
            ),
            mcp_tool(
                "agent_apply",
                "Sign and submit a federation action with the local key",
                schema,
            ),
            mcp_tool(
                "agent_execute",
                "Request the node to execute an approved task or publish its saved receipt",
                json!({"type":"object","properties":{"task":{"type":"string"}},"required":["task"],"additionalProperties":false}),
            ),
            mcp_tool(
                "research_register_artifact",
                "Hash a local research bundle, prepare or attach an author commitment, and register the artifact in the DAG",
                register,
            ),
            mcp_tool(
                "research_claim_authorship",
                "Reveal a local author nonce to claim authorship of a registered artifact",
                serde_json::to_value(schemars::schema_for!(ClaimAuthorshipInput))
                    .map_err(Error::protocol)?,
            ),
            mcp_tool(
                "research_export_receipt_bundle",
                "Export an offline-verifiable JSON bundle containing an artifact, its signed verification receipts, and the verified snapshot proof",
                serde_json::to_value(schemars::schema_for!(ExportReceiptBundleInput))
                    .map_err(Error::protocol)?,
            ),
            mcp_tool(
                "identity_append",
                "Publish a signed identity record on this voter",
                json!({"type":"object"}),
            ),
            mcp_tool(
                "identity_sync",
                "Synchronize signed identity history from a configured voter",
                json!({"type":"object","properties":{"peer":{"type":"string"}},"required":["peer"],"additionalProperties":false}),
            ),
            mcp_tool(
                "identity_status",
                "Inspect local identity history using this node's own key",
                json!({"type":"object","additionalProperties":false}),
            ),
            mcp_tool(
                "identity_confirm",
                "Confirm the reviewed identity checkpoint using this node's own key",
                json!({"type":"object"}),
            ),
        ])
    }
    pub(crate) async fn dispatch_tool(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "identity_member" => {
                let lookup: crate::membership::Lookup =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                let checkpoint = self.trust.lock().await.checkpoint().clone();
                Ok(
                    json!({"member":self.member_at(&lookup.device,&checkpoint).await?,"checkpoint":checkpoint}),
                )
            }
            "worker_heartbeat"
            | "worker_list"
            | "agent_page"
            | "node_capacity"
            | "consensus_status"
            | "consensus_set_members" => self.call(name, arguments).await,
            "agent_state" if arguments == json!({}) => {
                let (snapshot, history) = self.snapshot().await?;
                Ok(json!({"snapshot": snapshot, "history": history}))
            }
            "completion" | "contributions" => self.call(name, arguments).await,
            "agent_apply" => {
                self.apply(
                    serde_json::from_value::<DomainsAction>(arguments).map_err(Error::protocol)?,
                )
                .await
            }
            "agent_execute" => self.call("task_execute", arguments).await,
            "research_register_artifact" => {
                let input: RegisterArtifactInput =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                self.register_artifact(input).await
            }
            "research_claim_authorship" => {
                let input: ClaimAuthorshipInput =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                self.claim_authorship(input).await
            }
            "research_export_receipt_bundle" => {
                let input: ExportReceiptBundleInput =
                    serde_json::from_value(arguments).map_err(Error::protocol)?;
                self.export_receipt_bundle(&input.artifact).await
            }
            "identity_append" | "identity_sync" | "identity_status" | "identity_confirm" => {
                self.call(name, arguments).await
            }
            _ => Err(Error::NotFound),
        }
    }
    pub async fn serve_io<R, W>(self, read: R, write: W) -> Result<()>
    where
        R: AsyncRead + Send + Unpin + 'static,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        let server = BridgeServer::new(self)?;
        let running = server.serve((read, write)).await.map_err(Error::protocol)?;
        running.waiting().await.map_err(Error::protocol)?;
        Ok(())
    }
    pub async fn stdio(self) -> Result<()> {
        self.serve_io(tokio::io::stdin(), tokio::io::stdout()).await
    }
}

fn artifact_kind(value: &str) -> Result<ArtifactKind> {
    serde_json::from_value(Value::String(value.into())).map_err(Error::protocol)
}

#[derive(Debug, Deserialize, schemars::JsonSchema, clap::Args)]
#[serde(deny_unknown_fields)]
pub struct RegisterArtifactInput {
    #[arg(long)]
    pub bundle: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long, value_parser = artifact_kind)]
    pub kind: ArtifactKind,
    #[serde(default)]
    #[arg(long = "dependency")]
    pub dependencies: Vec<String>,
    #[schemars(with = "PathBuf", default)]
    #[arg(
        long,
        required_unless_present = "author_commitment",
        conflicts_with = "author_commitment"
    )]
    pub nonce_file: Option<PathBuf>,
    #[schemars(with = "String", default)]
    #[arg(long)]
    pub author_commitment: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema, clap::Args)]
#[serde(deny_unknown_fields)]
pub struct ClaimAuthorshipInput {
    #[arg(long)]
    pub artifact: String,
    #[arg(long)]
    pub nonce_file: PathBuf,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExportReceiptBundleInput {
    artifact: String,
}

fn mcp_tool(name: &'static str, description: &'static str, input_schema: Value) -> Tool {
    let schema = match input_schema {
        Value::Object(map) => map,
        _ => JsonObject::new(),
    };
    Tool::new_with_raw(name, Some(description.into()), Arc::new(schema))
}

#[derive(Clone)]
struct BridgeServer {
    bridge: Arc<Bridge>,
    config: ServerConfig,
    tools: Vec<Tool>,
}

impl BridgeServer {
    fn new(bridge: Bridge) -> Result<Self> {
        let config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_protocol_version(ProtocolVersion::V_2025_06_18)
            .with_server_info(Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ));
        Ok(Self {
            bridge: Arc::new(bridge),
            config,
            tools: Bridge::mcp_tools()?,
        })
    }
}

impl ServerHandler for BridgeServer {
    fn get_info(&self) -> ServerConfig {
        self.config.clone()
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = std::result::Result<ListToolsResult, McpError>> + Send + '_
    {
        std::future::ready(Ok(ListToolsResult::with_all_items(self.tools.clone())))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|tool| tool.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> std::result::Result<CallToolResponse, McpError> {
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        Ok(
            match self
                .bridge
                .dispatch_tool(request.name.as_ref(), arguments)
                .await
            {
                Ok(value) => CallToolResult::structured(value).into(),
                Err(error) => {
                    CallToolResult::error(vec![ContentBlock::text(error.to_string())]).into()
                }
            },
        )
    }
}
