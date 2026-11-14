//! Federation identity with independent wire and signing versions.
use crate::*;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Namespace {
    pub organization: String,
    #[serde(alias = "version")]
    pub wire_version: u32,
    #[serde(default = "initial_signing_version")]
    pub signing_version: u32,
}
const MAX_ORGANIZATION_BYTES: usize = 64;
const fn initial_signing_version() -> u32 {
    1
}
pub(crate) const fn valid_organization(o: &str) -> bool {
    let bytes = o.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ORGANIZATION_BYTES {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'-' {
            return false;
        }
        i += 1;
    }
    true
}
impl Namespace {
    /// Returns the compile-time default organization namespace selected by
    /// `FEDERATED_CORE_ORGANIZATION` (default: `jlucraft`), with wire and signing versions 1.
    pub fn builtin() -> Self {
        Self {
            organization: DEFAULT_ORGANIZATION.into(),
            wire_version: 1,
            signing_version: initial_signing_version(),
        }
    }
    pub fn new(organization: impl Into<String>, wire_version: u32) -> Result<Self> {
        let namespace = Self {
            organization: organization.into(),
            wire_version,
            signing_version: initial_signing_version(),
        };
        namespace.validate()?;
        Ok(namespace)
    }
    pub fn validate(&self) -> Result<()> {
        if !valid_organization(&self.organization)
            || self.wire_version == 0
            || self.signing_version == 0
        {
            return Err(Error::protocol(
                "invalid protocol namespace: organization must contain 1-64 lowercase ASCII letters, digits, or hyphens; versions must be positive",
            ));
        }
        Ok(())
    }
    /// A transport upgrade does not change the identity's signature domains.
    pub fn same_signing_domain(&self, other: &Self) -> bool {
        self.organization == other.organization && self.signing_version == other.signing_version
    }
    pub fn directory_protocol(&self) -> String {
        format!(
            "/{}/federated-core/directory/{}",
            self.organization, self.wire_version
        )
    }
    pub fn governance_protocol(&self) -> String {
        format!(
            "/{}/federated-core/application/{}",
            self.organization, self.wire_version
        )
    }
    pub fn events_protocol(&self) -> String {
        format!(
            "/{}/federated-core/application-events/{}",
            self.organization, self.wire_version
        )
    }
    pub fn raft_protocol(&self) -> String {
        format!(
            "/{}/federated-core/raft/{}",
            self.organization, self.wire_version
        )
    }
    pub fn session_protocol(&self) -> String {
        format!(
            "/{}/federated-core/session/{}",
            self.organization, self.wire_version
        )
    }
    pub fn documents_protocol(&self) -> String {
        format!(
            "/{}/federated-core/documents/{}",
            self.organization, self.wire_version
        )
    }
    pub fn trust_protocol(&self) -> String {
        format!(
            "/{}/federated-core/trust/{}",
            self.organization, self.wire_version
        )
    }
    pub fn kad_protocol(&self) -> String {
        format!(
            "/{}/federated-core/kad/{}",
            self.organization, self.wire_version
        )
    }
    pub fn node_protocol(&self) -> String {
        format!(
            "/{}/federated-core/{}",
            self.organization, self.wire_version
        )
    }
    pub fn notifications_protocol(&self) -> String {
        format!("/{}/notifications/{}", self.organization, self.wire_version)
    }
    pub fn mcp_envelope_header(&self) -> String {
        format!("x-{}-envelope", self.organization)
    }
    pub fn mcp_service_name(&self) -> String {
        format!("{}-control", self.organization)
    }
    pub fn ops_protocol(&self) -> String {
        format!("{}/federated-ops/{}", self.organization, self.wire_version)
    }
    pub fn protocol_key(&self, protocol: &str) -> String {
        self.discovery_key("protocol", protocol)
    }
    pub fn service_key(&self, service: &str) -> String {
        self.discovery_key("service", service)
    }
    fn discovery_key(&self, kind: &str, value: &str) -> String {
        if self.wire_version == 1 {
            format!("{}/{kind}/{value}", self.organization)
        } else {
            format!(
                "{}/wire/{}/{kind}/{value}",
                self.organization, self.wire_version
            )
        }
    }
    pub fn mcp_envelope_domain(&self) -> Vec<u8> {
        format!(
            "{}/mcp/envelope/{}\0",
            self.organization, self.signing_version
        )
        .into_bytes()
    }
    pub fn governance_trusted_domain(&self) -> Vec<u8> {
        format!(
            "{}/governance/trusted/{}\0",
            self.organization, self.signing_version
        )
        .into_bytes()
    }
    pub fn trust_signing_domain(&self) -> Vec<u8> {
        format!(
            "{}/federated-core/trust/{}\0",
            self.organization, self.signing_version
        )
        .into_bytes()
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
    fn builtin_namespace_matches_default_constants() {
        let n = Namespace::builtin();
        assert_eq!(
            n.mcp_service_name(),
            format!("{DEFAULT_ORGANIZATION}-control")
        );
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
        assert_eq!(
            n.protocol_key("p").as_bytes(),
            format!("{DEFAULT_ORGANIZATION}/protocol/p").as_bytes()
        );
        assert_eq!(
            n.service_key("s").as_bytes(),
            format!("{DEFAULT_ORGANIZATION}/service/s").as_bytes()
        );
        assert_eq!(n.mcp_envelope_domain(), MCP_ENVELOPE_DOMAIN);
        assert_eq!(n.governance_trusted_domain(), GOVERNANCE_TRUSTED_DOMAIN);
        assert_eq!(n.trust_signing_domain(), TRUST_SIGNING_DOMAIN);
    }
    #[test]
    fn jlucraft_namespace_golden_bytes() {
        let n = Namespace::new("jlucraft", 1).unwrap();
        assert_eq!(
            n.kad_protocol().as_bytes(),
            b"/jlucraft/federated-core/kad/1"
        );
        assert_eq!(n.node_protocol().as_bytes(), b"/jlucraft/federated-core/1");
        assert_eq!(
            n.directory_protocol().as_bytes(),
            b"/jlucraft/federated-core/directory/1"
        );
        assert_eq!(
            n.governance_protocol().as_bytes(),
            b"/jlucraft/federated-core/application/1"
        );
        assert_eq!(
            n.events_protocol().as_bytes(),
            b"/jlucraft/federated-core/application-events/1"
        );
        assert_eq!(
            n.raft_protocol().as_bytes(),
            b"/jlucraft/federated-core/raft/1"
        );
        assert_eq!(n.ops_protocol().as_bytes(), b"jlucraft/federated-ops/1");
        assert_eq!(
            n.session_protocol().as_bytes(),
            b"/jlucraft/federated-core/session/1"
        );
        assert_eq!(
            n.documents_protocol().as_bytes(),
            b"/jlucraft/federated-core/documents/1"
        );
        assert_eq!(
            n.trust_protocol().as_bytes(),
            b"/jlucraft/federated-core/trust/1"
        );
        assert_eq!(
            n.notifications_protocol().as_bytes(),
            b"/jlucraft/notifications/1"
        );
        assert_eq!(n.mcp_envelope_header().as_bytes(), b"x-jlucraft-envelope");
        assert_eq!(n.mcp_service_name().as_bytes(), b"jlucraft-control");
        assert_eq!(n.mcp_envelope_domain(), b"jlucraft/mcp/envelope/1\0");
        assert_eq!(
            n.governance_trusted_domain(),
            b"jlucraft/governance/trusted/1\0"
        );
        assert_eq!(
            n.trust_signing_domain(),
            b"jlucraft/federated-core/trust/1\0"
        );
        assert_eq!(n.protocol_key("p").as_bytes(), b"jlucraft/protocol/p");
        assert_eq!(n.service_key("s").as_bytes(), b"jlucraft/service/s");
    }
    #[test]
    fn default_organization_is_jlucraft_without_override() {
        if option_env!("FEDERATED_CORE_ORGANIZATION").is_none() {
            assert_eq!(DEFAULT_ORGANIZATION, "jlucraft");
        }
    }
    #[test]
    fn custom_namespace_changes_protocols_keys_and_domains() {
        let n = Namespace::new("acme", 7).unwrap();
        assert_eq!(n.node_protocol(), "/acme/federated-core/7");
        assert_eq!(n.kad_protocol(), "/acme/federated-core/kad/7");
        assert_eq!(n.protocol_key("p"), "acme/wire/7/protocol/p");
        assert_eq!(n.service_key("s"), "acme/wire/7/service/s");
        assert_eq!(n.mcp_envelope_domain(), b"acme/mcp/envelope/1\0");
        assert_eq!(
            n.governance_trusted_domain(),
            b"acme/governance/trusted/1\0"
        );
        assert_eq!(n.trust_signing_domain(), b"acme/federated-core/trust/1\0");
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

    #[test]
    fn wire_version_changes_protocols_and_kad_keys_but_not_signing_domains() {
        let first = Namespace::builtin();
        let next = Namespace::new(DEFAULT_ORGANIZATION, 2).unwrap();
        for protocol in [
            DIRECTORY_PROTOCOL,
            GOVERNANCE_PROTOCOL,
            EVENTS_PROTOCOL,
            RAFT_PROTOCOL,
            OPS_PROTOCOL,
            SESSION_PROTOCOL,
            DOCUMENT_PROTOCOL,
            TRUST_PROTOCOL,
            KAD_PROTOCOL,
            NODE_PROTOCOL,
            APPLICATION_PUSH_PROTOCOL,
        ] {
            assert_ne!(
                first.resolve_protocol(protocol),
                next.resolve_protocol(protocol)
            );
        }
        assert_ne!(first.protocol_key("p"), next.protocol_key("p"));
        assert_ne!(first.service_key("s"), next.service_key("s"));
        assert_eq!(first.mcp_envelope_domain(), next.mcp_envelope_domain());
        assert_eq!(
            first.governance_trusted_domain(),
            next.governance_trusted_domain()
        );
        assert_eq!(first.trust_signing_domain(), next.trust_signing_domain());
        let mut new_signing = next.clone();
        new_signing.signing_version = 2;
        assert_eq!(next.node_protocol(), new_signing.node_protocol());
        assert_eq!(next.protocol_key("p"), new_signing.protocol_key("p"));
        assert_eq!(next.service_key("s"), new_signing.service_key("s"));
        assert_ne!(
            next.mcp_envelope_domain(),
            new_signing.mcp_envelope_domain()
        );
        assert_ne!(
            next.governance_trusted_domain(),
            new_signing.governance_trusted_domain()
        );
        assert_ne!(
            next.trust_signing_domain(),
            new_signing.trust_signing_domain()
        );
    }

    #[test]
    fn namespace_validation_rejects_ambiguous_headers_and_invalid_versions() {
        for organization in [
            "",
            "ACME",
            "acMe",
            "ac_me",
            "ac.me",
            "a/b",
            "a\0",
            "a b",
            "吉林",
            &"a".repeat(MAX_ORGANIZATION_BYTES + 1),
        ] {
            assert!(Namespace::new(organization, 1).is_err(), "{organization:?}");
        }
        for organization in ["a", "acme-01", &"a".repeat(MAX_ORGANIZATION_BYTES)] {
            Namespace::new(organization, 1).unwrap();
        }
        let mut namespace = Namespace::builtin();
        namespace.wire_version = 0;
        assert!(namespace.validate().is_err());
        namespace.wire_version = 1;
        namespace.signing_version = 0;
        assert!(namespace.validate().is_err());
    }

    #[test]
    fn namespace_config_requires_identity_and_defaults_only_signing_version() {
        let legacy: Namespace =
            serde_json::from_str(r#"{"organization":"jlucraft","version":1}"#).unwrap();
        assert_eq!(legacy, Namespace::new("jlucraft", 1).unwrap());
        assert_eq!(
            serde_json::to_value(&legacy).unwrap(),
            serde_json::json!({
                "organization":"jlucraft", "wire_version":1, "signing_version":1
            })
        );
        for missing in [
            r#"{}"#,
            r#"{"organization":"jlucraft"}"#,
            r#"{"wire_version":1}"#,
        ] {
            assert!(serde_json::from_str::<Namespace>(missing).is_err());
        }
    }
}
