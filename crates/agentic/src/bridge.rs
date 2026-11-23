use crate::{
    Domains, Error, REQUEST_TTL_MS, Result, SERVICE,
    config::{self, BridgeConfig},
    domains::DomainsAction,
    wire,
};
use identity::{Identity, mcp_envelope as envelope};
use journal::journal::{
    Command, Request, Response, SignedCommand, TrustHistory, TrustedCommand, now_ms,
};
use protocol::{McpAudience, McpClaims};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};

pub struct Bridge {
    pub config: BridgeConfig,
    key: Identity,
    http: reqwest::Client,
    checkpoint: tokio::sync::Mutex<Option<protocol::TrustCheckpoint>>,
}
impl Bridge {
    pub fn new(config: BridgeConfig) -> Result<Self> {
        let checkpoint = config.manifest.trust()?.checkpoint().clone();
        config::endpoint(&config.endpoint)?;
        if !config
            .manifest
            .consensus()
            .peers()?
            .values()
            .any(|peer| peer.peer == config.node_peer)
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            key: Identity::load(&config.key_file)?,
            http: config::http_client(crate::EXECUTION_LEASE_MS + REQUEST_TTL_MS)?,
            config,
            checkpoint: tokio::sync::Mutex::new(Some(checkpoint)),
        })
    }
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let body = protocol::mcp_request(
            json!(uuid::Uuid::new_v4().to_string()),
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
            method,
            params,
        );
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
                public_key: multibase::Base::Base64Pad
                    .encode(self.key.public_key().encode_protobuf()),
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
        let response = request.json(&body).send().await.map_err(Error::protocol)?;
        wire::response(response, &body["id"])
            .await
            .map_err(|error| {
                Error::protocol(format!("{tool} on {}: {error}", self.config.node_peer))
            })
    }
    pub async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        let result = self
            .rpc("tools/call", json!({"name":name,"arguments":arguments}))
            .await?;
        if result["isError"] == true {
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
        let trust = self.config.manifest.verify_history(&history)?;
        let mut checkpoint = self.checkpoint.lock().await;
        if checkpoint.as_ref().is_some_and(|known| {
            known.sequence > trust.checkpoint().sequence
                || (known.sequence == trust.checkpoint().sequence && known != trust.checkpoint())
        }) {
            return Err(Error::Denied);
        }
        if let Some(known) = checkpoint.as_ref() {
            let mut replay = identity::trust::TrustState::new_with_namespace(
                &history.genesis,
                &self.config.manifest.genesis_pin,
                self.config.manifest.genesis.namespace.clone(),
            )?;
            for record in history.records.iter().take(known.sequence as usize) {
                replay.apply(record)?;
            }
            if replay.checkpoint() != known {
                return Err(Error::Denied);
            }
        }
        *checkpoint = Some(trust.checkpoint().clone());
        Ok((response, history))
    }
    pub async fn apply(&self, action: impl Into<DomainsAction>) -> Result<Value> {
        let (response, history) = self.snapshot().await?;
        let trust = self.config.manifest.verify_history(&history)?;
        let proof = response.proof.ok_or(Error::Denied)?;
        let state = response.state.ok_or(Error::Denied)?;
        let command = SignedCommand::sign_with_namespace(
            &self.key,
            TrustedCommand {
                genesis: proof.genesis_hash,
                previous: proof.head.ok_or(Error::Denied)?,
                identity: trust.checkpoint().clone(),
                command: Command {
                    revision: state.revision,
                    expires_ms: now_ms()? + REQUEST_TTL_MS,
                    action: state::governance::Action::<Domains>::Domain(action.into()),
                },
            },
            &self.config.manifest.genesis.namespace,
        )?;
        let (tool, arguments) = journal::mcp::request_tool(&Request::Execute { command, history })?;
        self.call(tool, arguments).await
    }
    pub fn tools() -> Result<Value> {
        let mut schema = protocol::agentic::action_schema()?;
        schema["type"] = json!("object");
        Ok(json!({"tools":[
            protocol::mcp_tool("agent_state", "Read the permissioned chain and verified identity history", json!({"type":"object","additionalProperties":false})),
            protocol::mcp_tool("agent_apply", "Sign and submit an on-chain action with the local key", schema),
            protocol::mcp_tool("agent_execute", "Request the node to execute an approved task or publish its saved receipt", json!({"type":"object","properties":{"task":{"type":"string"}},"required":["task"],"additionalProperties":false})),
            protocol::mcp_tool("identity_append", "Publish a signed identity record on this voter", json!({"type":"object"})),
            protocol::mcp_tool("identity_sync", "Synchronize signed identity history from a configured voter", json!({"type":"object","properties":{"peer":{"type":"string"}},"required":["peer"],"additionalProperties":false})),
            protocol::mcp_tool("identity_status", "Inspect local identity history using this node's own key", json!({"type":"object","additionalProperties":false})),
            protocol::mcp_tool("identity_confirm", "Confirm the reviewed identity checkpoint using this node's own key", json!({"type":"object"}))
        ]}))
    }
    pub async fn handle(&self, request: Value) -> Value {
        if let Some(error) = protocol::mcp_version_error(&request) {
            return error;
        }
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let result = async {
            match protocol::mcp_request_method(&request)? {
                "server/discover" => Ok(protocol::mcp_discover(
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION"),
                )),
                "ping" => Ok(json!({})),
                "tools/list" => Self::tools(),
                "tools/call" => {
                    let (name, arguments) = protocol::mcp_tool_call(&request)?;
                    let value = match name {
                        "agent_state" if arguments == json!({}) => {
                            let (snapshot, history) = self.snapshot().await?;
                            json!({"snapshot":snapshot,"history":history})
                        }
                        "agent_apply" => {
                            self.apply(
                                serde_json::from_value::<DomainsAction>(arguments)
                                    .map_err(Error::protocol)?,
                            )
                            .await?
                        }
                        "agent_execute" => self.call("task_execute", arguments).await?,
                        "identity_append" | "identity_sync" | "identity_status"
                        | "identity_confirm" => self.call(name, arguments).await?,
                        _ => return Err(Error::NotFound),
                    };
                    Ok(protocol::mcp_tool_result(value))
                }
                _ => Err(Error::NotFound),
            }
        }
        .await;
        match result {
            Ok(value) => protocol::mcp_success(id, value),
            Err(error) => protocol::mcp_failure(id, -32000, &error.to_string()),
        }
    }
    pub async fn stdio(self) -> Result<()> {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut writer = tokio::io::stdout();
        while let Some(bytes) = wire::line(&mut reader).await? {
            let request: Value = match serde_json::from_slice(&bytes) {
                Ok(value) => value,
                Err(error) => {
                    let response = protocol::mcp_failure(Value::Null, -32700, &error.to_string());
                    writer.write_all(format!("{response}\n").as_bytes()).await?;
                    writer.flush().await?;
                    continue;
                }
            };
            if request.get("id").is_none() {
                continue;
            }
            let response = self.handle(request).await;
            writer.write_all(format!("{response}\n").as_bytes()).await?;
            writer.flush().await?;
        }
        Ok(())
    }
}
