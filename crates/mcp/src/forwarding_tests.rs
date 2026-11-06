use super::*;
use crate::forwarding::{JournalTarget, OperationsTarget, Route, ToolMapping};
use protocol::{OpsOp, OpsRequest};

struct HostMapping;
impl ToolMapping for HostMapping {
    fn ops_request(&self, tool: &str, arguments: Value) -> protocol::Result<OpsOp> {
        if tool == "inspect_machine" && arguments == json!({}) {
            Ok(OpsOp::Capabilities {})
        } else {
            Err(protocol::Error::Denied)
        }
    }
    fn journal_tool(
        &self,
        request: &client::journal::Request,
    ) -> protocol::Result<(String, Value)> {
        let (tool, arguments) = client::journal::mcp::request_tool(request)?;
        Ok((
            match tool {
                "application_snapshot" => "read_records",
                "application_submit" => "write_record",
                _ => return Err(protocol::Error::Denied),
            }
            .into(),
            arguments,
        ))
    }
}

#[test]
fn injected_ops_mapping_preserves_signed_request_and_argument_presence() {
    let target = OperationsTarget {
        name: "host-endpoint".into(),
        peer: Identity::generate().peer_id().to_string(),
        address: "/ip4/127.0.0.1/udp/40000/quic-v1".into(),
        service: node::ServiceId::new().to_string(),
    };
    let f = Fixture::with_audience(
        4,
        Arc::new(TestAudience {
            target: AudienceTarget {
                peer: target.peer.clone(),
                service: target.service.clone(),
                route: Route::Operations(target),
            },
            tools: vec!["inspect_machine".into()],
        }),
    );
    let mut digests = Vec::new();
    for arguments in [None, Some(json!({}))] {
        let mut body = Fixture::<()>::body("inspect_machine", arguments.clone());
        body["params"]["_meta"] = json!({"progressToken":1});
        let signed = f.sign(&body);
        let verified = f.verify(signed.clone(), &body).unwrap();
        digests.push(verified.digest.clone());
        let request = verified
            .ops_request(
                OpsRequest {
                    op: OpsOp::Capabilities {},
                    delegation: None,
                },
                &HostMapping,
            )
            .unwrap();
        assert_eq!(request.op, OpsOp::Capabilities {});
        let delegation = request.delegation.unwrap();
        assert_eq!(delegation.envelope, signed);
        assert_eq!(delegation.tool, "inspect_machine");
        assert_eq!(delegation.arguments, arguments);
        assert!(
            verified
                .ops_request(
                    OpsRequest {
                        op: OpsOp::ListInstances {},
                        delegation: None
                    },
                    &HostMapping
                )
                .is_err()
        );
        assert!(
            verified
                .signed_arguments("other_tool", Some(json!({})))
                .is_err()
        );
    }
    assert_ne!(digests[0], digests[1]);
}

#[test]
fn injected_journal_mapping_preserves_pin_envelope_command_and_history() {
    use client::journal::{Request, SignedCommand, TrustHistory};
    let target = JournalTarget {
        peer: Identity::generate().peer_id().to_string(),
        address: "/ip4/127.0.0.1/udp/40000/quic-v1".into(),
        genesis_hash: "a".repeat(64),
    };
    let f = Fixture::with_audience(
        4,
        Arc::new(TestAudience {
            target: AudienceTarget {
                peer: target.peer.clone(),
                service: Namespace::jlucraft().governance_protocol(),
                route: Route::Journal(target),
            },
            tools: vec!["read_records".into(), "write_record".into()],
        }),
    );
    let body = Fixture::<()>::body("read_records", Some(json!({})));
    let signed = f.sign(&body);
    let verified = f.verify(signed.clone(), &body).unwrap();
    let exchange = verified
        .journal_exchange(Request::Snapshot, &HostMapping)
        .unwrap();
    assert_eq!(exchange.genesis_hash, "a".repeat(64));
    assert_eq!(exchange.delegation.unwrap(), signed);
    assert!(matches!(exchange.request, Request::Snapshot));
    let request = Request::Execute {
        command: SignedCommand {
            payload: vec![1],
            public_key: vec![2],
            signature: vec![3],
        },
        history: TrustHistory {
            genesis: protocol::TrustGenesis {
                namespace: Namespace::jlucraft(),
                founders: vec![],
                quorum: 0,
            },
            records: vec![],
        },
    };
    let (_, arguments) = HostMapping.journal_tool(&request).unwrap();
    let body = Fixture::<()>::body("write_record", Some(arguments));
    let signed = f.sign(&body);
    let verified = f.verify(signed.clone(), &body).unwrap();
    assert!(
        verified
            .journal_exchange(Request::Snapshot, &HostMapping)
            .is_err()
    );
    let original = serde_json::to_value(&request).unwrap();
    let exchange = verified.journal_exchange(request, &HostMapping).unwrap();
    assert_eq!(exchange.genesis_hash, "a".repeat(64));
    assert_eq!(exchange.delegation.unwrap(), signed);
    assert_eq!(serde_json::to_value(exchange.request).unwrap(), original);
}
