//! Optional relay adapter. Service catalogs and request mappings belong to the host.
use crate::{Config, Error, Result, Verified, Verifier};
use protocol::{McpEnvelope, OpsDelegation, OpsOp, OpsRequest, OpsResponse};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct OperationsTarget {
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
pub enum Route {
    Local,
    Operations(OperationsTarget),
    Journal(JournalTarget),
}

/// Host-owned mapping between signed calls and typed service requests.
pub trait ToolMapping: Send + Sync {
    fn ops_request(&self, tool: &str, arguments: Value) -> protocol::Result<OpsOp>;
    fn journal_tool(&self, request: &client::journal::Request)
    -> protocol::Result<(String, Value)>;
}

pub struct Gateway {
    verifier: Arc<Verifier<Route>>,
    node: Arc<node::Node>,
    mapping: Arc<dyn ToolMapping>,
}

impl Gateway {
    /// The host supplies request mappings; principals carry their own audience policies.
    pub fn new(
        config: Config<Route>,
        node: Arc<node::Node>,
        mapping: Arc<dyn ToolMapping>,
    ) -> Result<Self> {
        if config.relay_peer != node.peer_id().to_string() || &config.namespace != node.namespace()
        {
            return Err(Error::BadRequest);
        }
        Ok(Self {
            verifier: Arc::new(Verifier::new(config)?),
            node,
            mapping,
        })
    }

    pub fn verifier(&self) -> &Arc<Verifier<Route>> {
        &self.verifier
    }
    pub fn config(&self) -> &Config<Route> {
        self.verifier.config()
    }
    pub fn node(&self) -> &node::Node {
        &self.node
    }
    pub fn verify<'a>(
        &self,
        headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
        body: &[u8],
    ) -> Result<Verified<Route>> {
        self.verifier.verify(headers, body)
    }

    pub async fn forward_ops(
        &self,
        verified: &Verified<Route>,
        request: OpsRequest,
    ) -> Result<OpsResponse> {
        let Route::Operations(target) = &verified.target.route else {
            return Err(Error::Forbidden);
        };
        let request = verified.ops_request(request, self.mapping.as_ref())?;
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
        verified: &Verified<Route>,
        request: client::journal::Request,
    ) -> Result<client::journal::Response<D>> {
        let exchange = verified.journal_exchange(request, self.mapping.as_ref())?;
        self.send_journal(verified, exchange.request, exchange.delegation)
            .await
    }

    /// Read the anchor needed to prepare identity history for a verified journal call.
    /// This uses the relay's own read permission and does not reuse the caller nonce.
    pub async fn journal_snapshot<D: client::journal::Domain>(
        &self,
        verified: &Verified<Route>,
    ) -> Result<client::journal::Response<D>> {
        self.send_journal(verified, client::journal::Request::Snapshot, None)
            .await
    }

    async fn send_journal<D: client::journal::Domain>(
        &self,
        verified: &Verified<Route>,
        request: client::journal::Request,
        delegation: Option<McpEnvelope>,
    ) -> Result<client::journal::Response<D>> {
        let Route::Journal(target) = &verified.target.route else {
            return Err(Error::Forbidden);
        };
        self.check_target(
            verified,
            &target.peer,
            &self.config().namespace.governance_protocol(),
        )?;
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
    fn check_target(&self, verified: &Verified<Route>, peer: &str, service: &str) -> Result<()> {
        if verified.target.peer != peer || verified.target.service != service {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

impl Verified<Route> {
    /// Build delegation from the verified call, preserving argument presence.
    pub fn ops_delegation(&self, tool: &str, arguments: Option<Value>) -> Result<OpsDelegation> {
        Ok(OpsDelegation {
            envelope: self.envelope.clone(),
            tool: tool.into(),
            arguments: self.signed_arguments(tool, arguments)?,
        })
    }

    pub fn ops_request(
        &self,
        mut request: OpsRequest,
        mapping: &dyn ToolMapping,
    ) -> Result<OpsRequest> {
        let Route::Operations(target) = &self.target.route else {
            return Err(Error::Forbidden);
        };
        if self.target.peer != target.peer || self.target.service != target.service {
            return Err(Error::Forbidden);
        }
        let op = mapping.ops_request(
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

    pub fn journal_exchange(
        &self,
        request: client::journal::Request,
        mapping: &dyn ToolMapping,
    ) -> Result<client::journal::Exchange> {
        let Route::Journal(target) = &self.target.route else {
            return Err(Error::Forbidden);
        };
        if self.target.peer != target.peer {
            return Err(Error::Forbidden);
        }
        let (tool, arguments) = mapping.journal_tool(&request)?;
        self.signed_arguments(&tool, Some(arguments))?;
        Ok(client::journal::Exchange {
            genesis_hash: target.genesis_hash.clone(),
            delegation: Some(self.envelope.clone()),
            request,
        })
    }
}
