use super::*;
use identity::Identity;
use protocol::{McpAudience, McpClaims, OpsOp};
use serde_json::json;

const MAX_BODY_BYTES: usize = 8 * 1024;
struct Fixture {
    verifier: Verifier,
    signer: Identity,
    now: u64,
}
impl Fixture {
    fn new(capacity: usize) -> Self {
        let signer = Identity::generate();
        let config = Config {
            namespace: Namespace::jlucraft(),
            relay_peer: Identity::generate().peer_id().to_string(),
            principals: vec![Principal {
                peer: signer.peer_id().to_string(),
                operations: vec!["ops".into()],
            }],
            max_envelope_bytes: envelope::MAX_HEADER_BYTES,
            max_body_bytes: MAX_BODY_BYTES,
            replay_capacity: capacity,
        };
        let policy = DefaultAudience {
            local_tools: vec!["initialize".into(), "identity_public".into()],
            governance_tools: vec!["application_snapshot".into(), "application_submit".into()],
            journal: Some(JournalTarget {
                peer: Identity::generate().peer_id().to_string(),
                address: "/ip4/127.0.0.1/udp/40000/quic-v1".into(),
                genesis_hash: "a".repeat(64),
            }),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Self {
            verifier: Verifier::new(config, vec![Arc::new(policy)]).unwrap(),
            signer,
            now,
        }
    }
    fn body(tool: &str, arguments: Option<Value>) -> Value {
        let mut body = json!({"method":"tools/call", "params":{"name":tool}});
        if let Some(arguments) = arguments {
            body["params"]["arguments"] = arguments;
        }
        body
    }
    fn sign(&self, body: &Value) -> McpEnvelope {
        let method = body["method"].as_str().unwrap();
        let tool = if method == "tools/call" {
            body["params"]["name"].as_str().unwrap()
        } else {
            method
        };
        let (peer, service) = match self.verifier.audiences[0].expected(tool) {
            AudienceTarget::Local => (self.verifier.config.relay_peer.clone(), "gateway".into()),
            AudienceTarget::Journal(target) => (
                target.peer,
                self.verifier.config.namespace.governance_protocol(),
            ),
            AudienceTarget::Operations(target) => (target.peer, target.service),
            AudienceTarget::Denied => panic!("test requested an unconfigured tool"),
        };
        let public_key = protocol::base64_pad::serialize(
            &self.signer.public_key().encode_protobuf(),
            serde_json::value::Serializer,
        )
        .unwrap();
        envelope::sign_with_namespace(
            McpClaims {
                signer: self.signer.peer_id().to_string(),
                public_key: public_key.as_str().unwrap().into(),
                aud: McpAudience {
                    gateway: self.verifier.config.relay_peer.clone(),
                    peer,
                    service,
                    tool: tool.into(),
                },
                iat_ms: self.now,
                exp_ms: self.now + envelope::MAX_LIFETIME_MS,
                nonce: node::ServiceId::new().to_string(),
                digest: envelope::request_digest(&request_commitment(body).unwrap()).unwrap(),
            },
            &self.signer,
            &self.verifier.config.namespace,
        )
        .unwrap()
    }
    fn verify(&self, signed: McpEnvelope, body: &Value) -> Result<Verified> {
        self.verifier
            .verify_at(signed, &serde_json::to_vec(body).unwrap(), self.now)
    }
}
#[test]
fn missing_and_malformed_headers_keep_bad_request_status() {
    let f = Fixture::new(4);
    for headers in [
        vec![],
        vec![("X-JLUCraft-Envelope", b"invalid=".as_slice())],
    ] {
        assert_eq!(
            f.verifier.verify(headers, b"{}").unwrap_err().status_code(),
            400
        );
    }
    let body = Fixture::body("identity_public", Some(json!({})));
    let header = envelope::encode_header(&f.sign(&body)).unwrap();
    let verified = f
        .verifier
        .verify(
            [("x-jlucraft-envelope", header.as_bytes())],
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
    assert_eq!(verified.principal, 0);
    assert_eq!(verified.tool, "identity_public");
}
#[test]
fn invalid_signature_is_unauthorized() {
    let f = Fixture::new(4);
    let body = Fixture::body("identity_public", Some(json!({})));
    let mut signed = f.sign(&body);
    signed.claims.nonce.push('x');
    assert!(matches!(
        f.verify(signed, &body),
        Err(Error::Unauthorized(envelope::Error::Signature))
    ));
}
#[test]
fn expired_envelope_is_unauthorized() {
    let f = Fixture::new(4);
    let body = Fixture::body("identity_public", Some(json!({})));
    let signed = f.sign(&body);
    let expired = signed.claims.exp_ms + envelope::REPLAY_RETENTION_MS + 1;
    assert_eq!(
        f.verifier
            .verify_at(signed, &serde_json::to_vec(&body).unwrap(), expired)
            .unwrap_err()
            .status_code(),
        401
    );
}
#[test]
fn replay_is_unauthorized_and_cache_full_is_unavailable() {
    let f = Fixture::new(1);
    let body = Fixture::body("identity_public", Some(json!({})));
    let signed = f.sign(&body);
    f.verify(signed.clone(), &body).unwrap();
    assert_eq!(
        f.verify(f.sign(&body), &body).unwrap_err().status_code(),
        503
    );
    assert!(matches!(
        f.verify(signed, &body),
        Err(Error::Unauthorized(envelope::Error::Replay))
    ));
    assert_eq!(
        Error::from(envelope::Error::CacheUnavailable).status_code(),
        503
    );
}
#[test]
fn wrong_audience_is_forbidden_without_consuming_nonce() {
    let f = Fixture::new(4);
    let body = Fixture::body("application_snapshot", Some(json!({})));
    let signed = f.sign(&body);
    for field in ["gateway", "peer", "service", "tool"] {
        let mut claims = signed.claims.clone();
        match field {
            "gateway" => claims.aud.gateway = "wrong".into(),
            "peer" => claims.aud.peer = "wrong".into(),
            "service" => claims.aud.service = "wrong".into(),
            _ => claims.aud.tool = "wrong".into(),
        }
        assert_eq!(
            f.verify(
                envelope::sign_with_namespace(claims, &f.signer, &protocol::Namespace::jlucraft())
                    .unwrap(),
                &body
            )
            .unwrap_err()
            .status_code(),
            403
        );
    }
    f.verify(signed, &body).unwrap();
}
#[test]
fn default_audience_resolves_local_and_governance_tools() {
    let mut f = Fixture::new(4);
    f.verifier.config.namespace = Namespace::new("acme", 2).unwrap();
    for (tool, service) in [
        ("identity_public", "gateway"),
        ("application_snapshot", "/acme/union/application/2"),
    ] {
        let body = Fixture::body(tool, Some(json!({})));
        let signed = f.sign(&body);
        assert_eq!(signed.claims.aud.service, service);
        f.verify(signed, &body).unwrap();
    }
    let mut body = Fixture::body("identity_public", Some(json!({})));
    let signed = f.sign(&body);
    body["params"]["name"] = "unknown".into();
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
}
struct OpsAudience(OperationsTarget);
impl Audience for OpsAudience {
    fn expected(&self, tool: &str) -> AudienceTarget {
        if tool == "ops_capabilities" {
            AudienceTarget::Operations(self.0.clone())
        } else {
            AudienceTarget::Denied
        }
    }
}
#[test]
fn custom_audience_and_ops_forwarding_preserve_signed_request_structure() {
    let mut f = Fixture::new(4);
    f.verifier.audiences[0] = Arc::new(OpsAudience(OperationsTarget {
        name: "ops".into(),
        peer: Identity::generate().peer_id().to_string(),
        address: "/ip4/127.0.0.1/udp/40000/quic-v1".into(),
        service: node::ServiceId::new().to_string(),
    }));
    let mut digests = Vec::new();
    for arguments in [None, Some(json!({}))] {
        let mut body = Fixture::body("ops_capabilities", arguments.clone());
        body["params"]["_meta"] = json!({"progressToken":1});
        let signed = f.sign(&body);
        let verified = f.verify(signed.clone(), &body).unwrap();
        digests.push(verified.digest.clone());
        let request = verified
            .ops_request(OpsRequest {
                op: OpsOp::Capabilities {},
                delegation: None,
            })
            .unwrap();
        assert_eq!(request.op, OpsOp::Capabilities {});
        let delegation = request.delegation.unwrap();
        assert_eq!(delegation.envelope, signed);
        assert_eq!(delegation.tool, "ops_capabilities");
        assert_eq!(delegation.arguments, arguments);
        assert!(
            verified
                .ops_request(OpsRequest {
                    op: OpsOp::ListInstances {},
                    delegation: None
                })
                .is_err()
        );
        assert!(
            verified
                .ops_delegation("ops_status", Some(json!({})))
                .is_err()
        );
    }
    assert_ne!(digests[0], digests[1]);
    let body = Fixture::body("ops_capabilities", Some(json!({})));
    let signed = f.sign(&body);
    f.verifier.config.principals[0].operations.clear();
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
}
#[test]
fn configured_header_and_body_limits_return_payload_too_large() {
    let f = Fixture::new(4);
    let header = vec![b'a'; envelope::MAX_HEADER_BYTES + 1];
    assert_eq!(
        f.verifier
            .verify([("X-JLUCraft-Envelope", header.as_slice())], b"{}")
            .unwrap_err()
            .status_code(),
        413
    );
    let body = Fixture::body("identity_public", Some(json!({})));
    assert_eq!(
        f.verifier
            .verify_at(f.sign(&body), &vec![b' '; MAX_BODY_BYTES + 1], f.now)
            .unwrap_err()
            .status_code(),
        413
    );
}
#[test]
fn commitment_preserves_nested_metadata_and_argument_presence() {
    let body =
        json!({"method":"initialize", "params":{"_meta":{"progressToken":1},"capabilities":{}}});
    assert_eq!(
        request_commitment(&body).unwrap(),
        envelope::canonical_request("initialize", Some(&json!({"capabilities":{}})))
    );
    let mut body = Fixture::body("identity_public", Some(json!({"_meta":{"signed":true}})));
    body["params"]["_meta"] = json!({"progressToken":1});
    assert_eq!(
        request_commitment(&body).unwrap(),
        envelope::canonical_request("identity_public", Some(&json!({"_meta":{"signed":true}})))
    );
}

#[test]
fn journal_forwarding_preserves_pin_envelope_command_and_history() {
    use client::journal::{Request, SignedCommand, TrustHistory};
    let f = Fixture::new(4);
    let snapshot = Fixture::body("application_snapshot", Some(json!({})));
    let signed = f.sign(&snapshot);
    let verified = f.verify(signed.clone(), &snapshot).unwrap();
    let exchange = verified.journal_exchange(Request::Snapshot).unwrap();
    assert_eq!(exchange.genesis_hash, "a".repeat(64));
    assert_eq!(exchange.delegation.unwrap(), signed);
    assert!(matches!(exchange.request, Request::Snapshot));
    let history = TrustHistory {
        genesis: protocol::TrustGenesis {
            namespace: protocol::Namespace::jlucraft(),
            founders: vec![],
            quorum: 0,
        },
        records: vec![],
    };
    let request = Request::Execute {
        command: SignedCommand {
            payload: vec![1],
            public_key: vec![2],
            signature: vec![3],
        },
        history,
    };
    let (_, arguments) = client::journal::mcp::request_tool(&request).unwrap();
    let body = Fixture::body("application_submit", Some(arguments));
    let signed = f.sign(&body);
    let verified = f.verify(signed.clone(), &body).unwrap();
    assert!(verified.journal_exchange(Request::Snapshot).is_err());
    let original = serde_json::to_value(&request).unwrap();
    let exchange = verified.journal_exchange(request).unwrap();
    assert_eq!(exchange.genesis_hash, "a".repeat(64));
    assert_eq!(exchange.delegation.unwrap(), signed);
    assert_eq!(serde_json::to_value(exchange.request).unwrap(), original);
}

#[test]
fn rpc_methods_and_tool_names_remain_separate() {
    let f = Fixture::new(4);
    let body = Fixture::body("initialize", Some(json!({})));
    let signed = f.sign(&body);
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
    let body = json!({"method":"identity_public", "params":{}});
    let signed = f.sign(&body);
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
}
