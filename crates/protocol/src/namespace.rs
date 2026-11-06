//! Runtime wire namespace. Defaults preserve the original protocol and signing bytes.
use crate::*;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Namespace {
    pub organization: String,
    pub version: u32,
}
impl Default for Namespace {
    fn default() -> Self {
        Self {
            organization: "jlucraft".into(),
            version: 1,
        }
    }
}
impl Namespace {
    pub fn new(organization: impl Into<String>, version: u32) -> Result<Self> {
        let namespace = Self {
            organization: organization.into(),
            version,
        };
        namespace.validate()?;
        Ok(namespace)
    }
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }
    pub fn validate(&self) -> Result<()> {
        if self.organization.is_empty()
            || self.organization.len() > 64
            || self.version == 0
            || !self
                .organization
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::protocol("invalid protocol namespace"));
        }
        Ok(())
    }
    pub fn directory_protocol(&self) -> String {
        format!("/{}/union/directory/{}", self.organization, self.version)
    }
    pub fn governance_protocol(&self) -> String {
        format!("/{}/union/application/{}", self.organization, self.version)
    }
    pub fn events_protocol(&self) -> String {
        format!(
            "/{}/union/application-events/{}",
            self.organization, self.version
        )
    }
    pub fn raft_protocol(&self) -> String {
        format!("/{}/union/raft/{}", self.organization, self.version)
    }
    pub fn session_protocol(&self) -> String {
        format!("/{}/union/session/{}", self.organization, self.version)
    }
    pub fn documents_protocol(&self) -> String {
        format!("/{}/union/documents/{}", self.organization, self.version)
    }
    pub fn trust_protocol(&self) -> String {
        format!("/{}/union/trust/{}", self.organization, self.version)
    }
    pub fn kad_protocol(&self) -> String {
        format!("/{}/union/kad/{}", self.organization, self.version)
    }
    pub fn node_protocol(&self) -> String {
        format!("/{}/union/{}", self.organization, self.version)
    }
    pub fn notifications_protocol(&self) -> String {
        format!("/{}/notifications/{}", self.organization, self.version)
    }
    pub fn mcp_envelope_header(&self) -> String {
        format!("x-{}-envelope", self.organization.to_ascii_lowercase())
    }
    pub fn mcp_service_name(&self) -> String {
        format!("{}-control", self.organization)
    }
    pub fn ops_protocol(&self) -> String {
        format!("{}/federated-ops/{}", self.organization, self.version)
    }
    pub fn protocol_key(&self, protocol: &str) -> String {
        format!("{}/protocol/{protocol}", self.organization)
    }
    pub fn service_key(&self, service: &str) -> String {
        format!("{}/service/{service}", self.organization)
    }
    pub fn mcp_envelope_domain(&self) -> Vec<u8> {
        format!("{}/mcp/envelope/{}\0", self.organization, self.version).into_bytes()
    }
    pub fn governance_trusted_domain(&self) -> Vec<u8> {
        format!(
            "{}/governance/trusted/{}\0",
            self.organization, self.version
        )
        .into_bytes()
    }
    pub fn trust_signing_domain(&self) -> Vec<u8> {
        format!("{}/union/trust/{}\0", self.organization, self.version).into_bytes()
    }

    /// Keep default protocol constants usable by existing callers with a configured node.
    /// Unrelated extension protocols are passed through unchanged.
    pub fn resolve_protocol(&self, protocol: &str) -> String {
        match protocol {
            DIRECTORY_PROTOCOL => self.directory_protocol(),
            GOVERNANCE_PROTOCOL => self.governance_protocol(),
            EVENTS_PROTOCOL => self.events_protocol(),
            RAFT_PROTOCOL => self.raft_protocol(),
            OPS_PROTOCOL => self.ops_protocol(),
            SESSION_PROTOCOL => self.session_protocol(),
            DOCUMENT_PROTOCOL => self.documents_protocol(),
            TRUST_PROTOCOL => self.trust_protocol(),
            KAD_PROTOCOL => self.kad_protocol(),
            NODE_PROTOCOL => self.node_protocol(),
            APPLICATION_PUSH_PROTOCOL => self.notifications_protocol(),
            other => other.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_namespace_preserves_every_wire_byte() {
        let n = Namespace::default();
        assert_eq!(n.mcp_service_name(), "jlucraft-control");
        assert_eq!(n.mcp_envelope_header(), MCP_ENVELOPE_HEADER);
        assert_eq!(
            n.directory_protocol().as_bytes(),
            DIRECTORY_PROTOCOL.as_bytes()
        );
        assert_eq!(
            n.governance_protocol().as_bytes(),
            GOVERNANCE_PROTOCOL.as_bytes()
        );
        assert_eq!(n.events_protocol().as_bytes(), EVENTS_PROTOCOL.as_bytes());
        assert_eq!(n.raft_protocol().as_bytes(), RAFT_PROTOCOL.as_bytes());
        assert_eq!(n.ops_protocol().as_bytes(), OPS_PROTOCOL.as_bytes());
        assert_eq!(n.session_protocol().as_bytes(), SESSION_PROTOCOL.as_bytes());
        assert_eq!(
            n.documents_protocol().as_bytes(),
            DOCUMENT_PROTOCOL.as_bytes()
        );
        assert_eq!(n.trust_protocol().as_bytes(), TRUST_PROTOCOL.as_bytes());
        assert_eq!(n.kad_protocol().as_bytes(), KAD_PROTOCOL.as_bytes());
        assert_eq!(n.node_protocol().as_bytes(), NODE_PROTOCOL.as_bytes());
        assert_eq!(
            n.notifications_protocol().as_bytes(),
            APPLICATION_PUSH_PROTOCOL.as_bytes()
        );
        assert_eq!(n.protocol_key("p").as_bytes(), b"jlucraft/protocol/p");
        assert_eq!(n.service_key("s").as_bytes(), b"jlucraft/service/s");
        assert_eq!(n.mcp_envelope_domain(), MCP_ENVELOPE_DOMAIN);
        assert_eq!(n.governance_trusted_domain(), GOVERNANCE_TRUSTED_DOMAIN);
        assert_eq!(n.trust_signing_domain(), TRUST_SIGNING_DOMAIN);
    }
    #[test]
    fn custom_namespace_changes_protocols_keys_and_domains() {
        let n = Namespace::new("acme", 7).unwrap();
        assert_eq!(n.node_protocol(), "/acme/union/7");
        assert_eq!(n.kad_protocol(), "/acme/union/kad/7");
        assert_eq!(n.protocol_key("p"), "acme/protocol/p");
        assert_eq!(n.service_key("s"), "acme/service/s");
        assert_eq!(n.mcp_envelope_domain(), b"acme/mcp/envelope/7\0");
        assert_eq!(
            n.governance_trusted_domain(),
            b"acme/governance/trusted/7\0"
        );
        assert_eq!(n.trust_signing_domain(), b"acme/union/trust/7\0");
        assert_eq!(
            n.resolve_protocol(GOVERNANCE_PROTOCOL),
            n.governance_protocol()
        );
        assert_eq!(n.resolve_protocol("/extension/1"), "/extension/1");
        for organization in ["", "a/b", "a\0", "a b"] {
            assert!(Namespace::new(organization, 1).is_err());
        }
        assert!(Namespace::new("acme", 0).is_err());
    }
}
