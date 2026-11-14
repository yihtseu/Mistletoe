use super::*;
use identity::Identity;
use protocol::{McpAudience, McpClaims};
use serde_json::json;

const MAX_BODY_BYTES: usize = 8 * 1024;
#[derive(Debug)]
struct TestAudience<T> {
    target: AudienceTarget<T>,
    tools: Vec<String>,
}
impl<T: Clone + std::fmt::Debug + Send + Sync> Audience<T> for TestAudience<T> {
    fn expected(&self, tool: &str) -> Option<AudienceTarget<T>> {
        self.tools
            .iter()
            .any(|name| name == tool)
            .then(|| self.target.clone())
    }
}
struct Fixture<T = ()> {
    verifier: Verifier<T>,
    signer: Identity,
    now: u64,
}
impl Fixture {
    fn new(capacity: usize) -> Self {
        Self::with_audience(
            capacity,
            Arc::new(TestAudience {
                target: AudienceTarget {
                    peer: Identity::generate().peer_id().to_string(),
                    service: "host-defined-service".into(),
                    route: (),
                },
                tools: [
                    "server/discover",
                    "tools/list",
                    "ping",
                    "inspect",
                    "snapshot",
                    "submit",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            }),
        )
    }
}
impl<T> Fixture<T> {
    fn with_audience(capacity: usize, audience: Arc<dyn Audience<T>>) -> Self {
        let signer = Identity::generate();
        let config = Config {
            namespace: Namespace::builtin(),
            relay_peer: Identity::generate().peer_id().to_string(),
            principals: vec![Principal {
                peer: signer.peer_id().to_string(),
                audience,
            }],
            max_envelope_bytes: envelope::MAX_HEADER_BYTES,
            max_body_bytes: MAX_BODY_BYTES,
            replay_capacity: capacity,
            allowed_drift_ms: identity::mcp_envelope::REPLAY_RETENTION_MS,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Self {
            verifier: Verifier::new(config).unwrap(),
            signer,
            now,
        }
    }
    fn body(tool: &str, arguments: Option<Value>) -> Value {
        let mut body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call", "params":{"name":tool,"_meta":protocol::mcp_metadata("fixture","0.2.0")}});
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
        let target = self
            .verifier
            .config
            .principals
            .iter()
            .find(|principal| principal.peer == self.signer.peer_id().to_string())
            .unwrap()
            .audience
            .expected(tool)
            .unwrap();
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
                    peer: target.peer,
                    service: target.service,
                    tool: tool.into(),
                },
                iat_ms: self.now,
                exp_ms: self.now + envelope::MAX_LIFETIME_MS,
                nonce: Identity::generate().peer_id().to_string(),
                digest: envelope::request_digest(&request_commitment(body).unwrap()).unwrap(),
            },
            &self.signer,
            &self.verifier.config.namespace,
        )
        .unwrap()
    }
    fn verify(&self, signed: McpEnvelope, body: &Value) -> Result<Verified<T>> {
        self.verifier
            .verify_at(signed, &serde_json::to_vec(body).unwrap(), self.now)
    }
}
#[test]
fn missing_and_malformed_headers_keep_bad_request_status() {
    let f = Fixture::new(4);
    for headers in [
        vec![],
        vec![(
            protocol::MCP_ENVELOPE_HEADER.to_ascii_uppercase().as_str(),
            b"invalid=".as_slice(),
        )],
    ] {
        assert_eq!(
            f.verifier.verify(headers, b"{}").unwrap_err().status_code(),
            400
        );
    }
    let body = Fixture::<()>::body("inspect", Some(json!({})));
    let header = envelope::encode_header(&f.sign(&body)).unwrap();
    let verified = f
        .verifier
        .verify(
            [(protocol::MCP_ENVELOPE_HEADER, header.as_bytes())],
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
    assert_eq!(verified.principal, 0);
    assert_eq!(verified.tool, "inspect");
}
#[test]
fn invalid_signature_is_unauthorized() {
    let f = Fixture::new(4);
    let body = Fixture::<()>::body("inspect", Some(json!({})));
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
    let body = Fixture::<()>::body("inspect", Some(json!({})));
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
    let body = Fixture::<()>::body("inspect", Some(json!({})));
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
    let body = Fixture::<()>::body("snapshot", Some(json!({})));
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
                envelope::sign_with_namespace(claims, &f.signer, &protocol::Namespace::builtin())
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
fn principal_policy_owns_service_conventions() {
    let mut f = Fixture::new(4);
    f.verifier.config.namespace = Namespace::new("acme", 2).unwrap();
    for tool in ["inspect", "snapshot"] {
        let body = Fixture::<()>::body(tool, Some(json!({})));
        let signed = f.sign(&body);
        assert_eq!(signed.claims.aud.service, "host-defined-service");
        f.verify(signed, &body).unwrap();
    }
    let mut body = Fixture::<()>::body("inspect", Some(json!({})));
    let signed = f.sign(&body);
    body["params"]["name"] = "unknown".into();
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
}
#[test]
fn configured_header_and_body_limits_return_payload_too_large() {
    let f = Fixture::new(4);
    let header = vec![b'a'; envelope::MAX_HEADER_BYTES + 1];
    assert_eq!(
        f.verifier
            .verify(
                [(
                    protocol::MCP_ENVELOPE_HEADER.to_ascii_uppercase().as_str(),
                    header.as_slice()
                )],
                b"{}"
            )
            .unwrap_err()
            .status_code(),
        413
    );
    let body = Fixture::<()>::body("inspect", Some(json!({})));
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
    let body = json!({"method":"server/discover", "params":{"_meta":{"progressToken":1}}});
    assert_eq!(
        request_commitment(&body).unwrap(),
        envelope::canonical_request("server/discover", Some(&json!({})))
    );
    let mut body = Fixture::<()>::body("inspect", Some(json!({"_meta":{"signed":true}})));
    body["params"]["_meta"]["progressToken"] = json!(1);
    assert_eq!(
        request_commitment(&body).unwrap(),
        envelope::canonical_request("inspect", Some(&json!({"_meta":{"signed":true}})))
    );
}

#[test]
fn rpc_methods_and_tool_names_remain_separate() {
    let f = Fixture::new(4);
    let body = Fixture::<()>::body("server/discover", Some(json!({})));
    let signed = f.sign(&body);
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
    let body = json!({"method":"inspect", "params":{}});
    let signed = f.sign(&body);
    assert_eq!(f.verify(signed, &body).unwrap_err().status_code(), 403);
}

#[test]
fn principal_policies_follow_peers_after_reordering() {
    let mut first = Fixture::new(4);
    let mut second = Fixture::with_audience(
        4,
        Arc::new(TestAudience {
            target: AudienceTarget {
                peer: Identity::generate().peer_id().to_string(),
                service: "second-service".into(),
                route: (),
            },
            tools: vec!["inspect".into()],
        }),
    );
    first
        .verifier
        .config
        .principals
        .insert(0, second.verifier.config.principals[0].clone());
    let body = Fixture::<()>::body("inspect", Some(json!({})));
    let signed = first.sign(&body);
    let verified = first.verify(signed, &body).unwrap();
    assert_eq!(verified.principal, 1);
    assert_eq!(verified.target().service, "host-defined-service");
    second.verifier.config.relay_peer = first.verifier.config.relay_peer.clone();
    let verified = first.verify(second.sign(&body), &body).unwrap();
    assert_eq!(verified.principal, 0);
    assert_eq!(verified.target().service, "second-service");
}

#[cfg(feature = "forwarding")]
#[path = "forwarding_tests.rs"]
mod forwarding_tests;

#[test]
fn host_clock_tolerance_is_explicit_and_bounded_by_replay_retention() {
    let mut f = Fixture::new(4);
    let body = Fixture::<()>::body("inspect", Some(json!({})));
    let signed = f.sign(&body);
    let now = signed.claims.exp_ms + 1;
    f.verifier.config.allowed_drift_ms = 0;
    assert!(matches!(
        f.verifier
            .verify_at(signed.clone(), &serde_json::to_vec(&body).unwrap(), now),
        Err(Error::Unauthorized(envelope::Error::Time("expired")))
    ));
    f.verifier.config.allowed_drift_ms = 1;
    f.verifier
        .verify_at(signed, &serde_json::to_vec(&body).unwrap(), now)
        .unwrap();
    let mut config = f.verifier.config.clone();
    config.allowed_drift_ms = envelope::REPLAY_RETENTION_MS + 1;
    assert!(matches!(Verifier::new(config), Err(Error::BadRequest)));
}

#[test]
fn response_body_parses_json_with_bounds_and_id_matching() {
    let id = json!("req-1");
    let ok = br#"{"jsonrpc":"2.0","id":"req-1","result":{"value":1}}"#.as_slice();
    let mut body = ResponseBody::new("application/json; charset=utf-8", 1024, &id).unwrap();
    assert_eq!(body.feed(&ok[..10]).unwrap(), None);
    assert_eq!(body.feed(&ok[10..]).unwrap(), None);
    assert_eq!(body.finish().unwrap(), json!({"value":1}));

    let mut body = ResponseBody::new("application/json", 8, &id).unwrap();
    assert!(matches!(body.feed(ok), Err(Error::TooLarge)));

    let error = br#"{"jsonrpc":"2.0","id":"req-1","error":{"code":-1,"message":"boom"}}"#;
    let mut body = ResponseBody::new("application/json", 1024, &id).unwrap();
    body.feed(error).unwrap();
    assert!(body.finish().is_err());

    let mismatched = br#"{"jsonrpc":"2.0","id":"other","result":{}}"#;
    let mut body = ResponseBody::new("application/json", 1024, &id).unwrap();
    body.feed(mismatched).unwrap();
    assert!(matches!(body.finish(), Err(Error::Forbidden)));
}

#[test]
fn response_body_streams_events_across_chunk_boundaries() {
    let id = json!("req-2");
    let message = json!({"jsonrpc":"2.0","id":"req-2","result":{"done":true}});
    let stream = format!("event: message\ndata: {message}\n\n");
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert_eq!(body.feed(&stream.as_bytes()[..7]).unwrap(), None);
    assert_eq!(
        body.feed(&stream.as_bytes()[7..]).unwrap(),
        Some(json!({"done":true}))
    );

    // A trailing event without a blank-line boundary resolves at end of stream.
    let stream = format!("event: message\ndata: {message}\n");
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert_eq!(body.feed(stream.as_bytes()).unwrap(), None);
    assert_eq!(body.finish().unwrap(), json!({"done":true}));

    // Notifications may precede the response; malformed events are rejected.
    let notification = json!({"jsonrpc":"2.0","method":"notifications/progress"});
    let stream = format!("data: {notification}\n\ndata: {message}\n\n");
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert_eq!(
        body.feed(stream.as_bytes()).unwrap(),
        Some(json!({"done":true}))
    );
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert!(matches!(body.feed(b"data: {}\n\n"), Err(Error::Forbidden)));

    // Multi-line data joins with newlines; a stream without a response fails at the end.
    let stream = "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":\"req-2\",\"result\":{}}\n\n";
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert_eq!(body.feed(stream.as_bytes()).unwrap(), Some(json!({})));
    let mut body = ResponseBody::new("text/event-stream", 1024, &id).unwrap();
    assert_eq!(body.feed(b"event: message\n").unwrap(), None);
    assert!(body.finish().is_err());

    assert!(ResponseBody::new("text/plain", 1024, &id).is_err());
}
