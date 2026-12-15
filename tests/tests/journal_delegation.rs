use tests::support;

use authority::{
    Error,
    journal::{
        Acceptance, Command, Exchange, Journal, Request, Response, SignedCommand, TrustedCommand,
    },
};
use identity::{
    Identity,
    mcp_envelope::{self as mcp, ReplayCache},
};
use multibase::Base;
use protocol::{ClientErrorCode, GOVERNANCE_PROTOCOL, McpAudience, McpClaims, TrustAction};
use serde_json::json;
use state::{EmptyDomain, governance::Action};
use std::time::Duration;

const NOW: u64 = 1_700_000_000_000;

struct Fixture {
    admin: Identity,
    user: Identity,
    relay: Identity,
    ids: support::Identities,
    dir: tempfile::TempDir,
}
impl Fixture {
    fn new(relay_permission: bool) -> Self {
        let admin = Identity::generate();
        let user = Identity::generate();
        let relay = Identity::generate();
        let mut ids = support::Identities::new(
            &[
                (&admin, "admin", "club"),
                (&user, "user", "club"),
                (&relay, "relay", "club"),
            ],
            "admin",
        );
        let root = ids.root("club");
        ids.append(
            TrustAction::RevokePermission {
                id: "permission-relay".into(),
            },
            &[&root],
        );
        if relay_permission {
            ids.append(
                TrustAction::GrantPermission {
                    id: "relay".into(),
                    member: "relay".into(),
                    service: ids.binding.service.clone(),
                    permission: "mcp_relay".into(),
                },
                &[&root],
            );
        }
        ids.log.mark_current().unwrap();
        Self {
            admin,
            user,
            relay,
            ids,
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn journal(&self, name: &str) -> Journal<EmptyDomain> {
        Journal::open_with_namespace(
            self.dir.path().join(name),
            self.ids.genesis(),
            protocol::Namespace::builtin(),
        )
        .unwrap()
    }
    fn command(&self, journal: &Journal<EmptyDomain>, key: &Identity, name: &str) -> Request {
        Request::Execute {
            command: SignedCommand::sign_with_namespace(
                key,
                TrustedCommand {
                    genesis: journal.genesis_hash().into(),
                    previous: journal.head().unwrap(),
                    identity: self.ids.log.state().checkpoint().clone(),
                    command: Command {
                        revision: journal.state().revision,
                        expires_ms: NOW + 60_000,
                        action: Action::<EmptyDomain>::AnchorDigest {
                            id: name.into(),
                            digest: "a".repeat(64),
                        },
                    },
                },
                &protocol::Namespace::builtin(),
            )
            .unwrap(),
            history: self
                .ids
                .log
                .history_since(journal.identity_checkpoint())
                .unwrap(),
        }
    }
    fn exchange(
        &self,
        journal: &Journal<EmptyDomain>,
        request: Request,
        key: &Identity,
        nonce: &str,
    ) -> Exchange {
        let (tool, args) = journal::mcp::request_tool(&request).unwrap();
        let claims = McpClaims {
            signer: key.peer_id().to_string(),
            public_key: Base::Base64Pad.encode(key.public_key().to_bytes()),
            aud: McpAudience {
                gateway: self.relay.peer_id().to_string(),
                peer: self.admin.peer_id().to_string(),
                service: GOVERNANCE_PROTOCOL.into(),
                tool: tool.into(),
            },
            iat_ms: NOW,
            exp_ms: NOW + 60_000,
            nonce: nonce.into(),
            digest: mcp::request_digest(&mcp::canonical_request(tool, Some(&args))).unwrap(),
        };
        Exchange {
            genesis_hash: journal.genesis_hash().into(),
            request,
            delegation: Some(
                mcp::sign_with_namespace(claims, key, &protocol::Namespace::builtin()).unwrap(),
            ),
        }
    }
    fn run(
        &self,
        journal: &mut Journal<EmptyDomain>,
        exchange: Exchange,
        peer: &Identity,
        cache: &ReplayCache,
    ) -> authority::Result<Response<EmptyDomain>> {
        let view = self.ids.log.view(Duration::from_secs(60)).unwrap();
        Acceptance {
            peer: peer.peer_id(),
            local_peer: self.admin.peer_id(),
            identity: &view,
            protocol: GOVERNANCE_PROTOCOL,
            replay_cache: cache,
        }
        .respond(journal, exchange, NOW)
    }
    fn resign(&self, exchange: &mut Exchange) {
        let claims = exchange.delegation.as_ref().unwrap().claims.clone();
        exchange.delegation = Some(
            mcp::sign_with_namespace(claims, &self.admin, &protocol::Namespace::builtin()).unwrap(),
        );
    }
}
fn copy(exchange: &Exchange) -> Exchange {
    serde_json::from_value(serde_json::to_value(exchange).unwrap()).unwrap()
}
fn code(result: authority::Result<Response<EmptyDomain>>) -> ClientErrorCode {
    match result {
        Err(error) => error.failure().code,
        Ok(_) => panic!("expected rejection"),
    }
}

#[test]
fn delegation_legacy_exchange_and_actor_binding() {
    let f = Fixture::new(false);
    let mut journal = f.journal("legacy");
    let request = f.command(&journal, &f.admin, "legacy");
    let old = json!({"genesis_hash":journal.genesis_hash(), "operation":"snapshot"});
    let decoded: Exchange = serde_json::from_value(old.clone()).unwrap();
    assert!(decoded.delegation.is_none());
    assert_eq!(serde_json::to_value(decoded).unwrap(), old);
    let exchange = Exchange {
        genesis_hash: journal.genesis_hash().into(),
        request,
        delegation: None,
    };
    let cache = ReplayCache::default();
    assert_eq!(
        code(f.run(&mut journal, copy(&exchange), &f.user, &cache)),
        ClientErrorCode::AccessDenied
    );
    assert!(
        f.run(&mut journal, exchange, &f.admin, &cache)
            .unwrap()
            .error
            .is_none()
    );
    assert_eq!(journal.state().revision, 1);
    let genesis = Exchange {
        genesis_hash: String::new(),
        request: Request::Genesis,
        delegation: None,
    };
    assert!(
        f.run(&mut journal, genesis, &f.user, &cache)
            .unwrap()
            .genesis
            .is_some()
    );
}

#[test]
fn delegation_executes_as_signer_and_preserves_signed_history() {
    let f = Fixture::new(true);
    let mut direct = f.journal("direct");
    let mut delegated = f.journal("delegated");
    let request = f.command(&delegated, &f.admin, "report");
    let exchange = f.exchange(&delegated, request.clone(), &f.admin, "execute");
    let legacy = Exchange {
        genesis_hash: direct.genesis_hash().into(),
        request,
        delegation: None,
    };
    let cache = ReplayCache::default();
    assert!(
        f.run(&mut delegated, exchange, &f.relay, &cache)
            .unwrap()
            .error
            .is_none()
    );
    f.run(&mut direct, legacy, &f.admin, &cache).unwrap();
    assert_eq!(direct.state(), delegated.state());
    assert_eq!(direct.head().unwrap(), delegated.head().unwrap());
    let bytes = std::fs::read(f.dir.path().join("direct")).unwrap();
    assert_eq!(
        bytes,
        std::fs::read(f.dir.path().join("delegated")).unwrap()
    );
    let entries: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(entries[0].as_object().unwrap().len(), 6);
    assert!(entries[0]["command"]["payload"].is_array());
    assert!(entries[0].get("delegation").is_none());
    let expected = delegated.state().clone();
    drop(delegated);
    assert_eq!(f.journal("delegated").state(), &expected);
}

#[test]
fn delegation_requires_mcp_relay_before_envelope_checks() {
    let f = Fixture::new(false);
    let mut journal = f.journal("business");
    let mut exchange = f.exchange(&journal, Request::Snapshot, &f.admin, "relay");
    exchange.delegation.as_mut().unwrap().signature = "malformed".into();
    assert_eq!(
        code(f.run(&mut journal, exchange, &f.relay, &ReplayCache::default())),
        ClientErrorCode::AccessDenied
    );
    assert_eq!(journal.state().revision, 0);
}

#[test]
fn delegation_rejects_each_audience_and_leaves_nonce_available() {
    let f = Fixture::new(true);
    let mut journal = f.journal("business");
    let original = f.exchange(&journal, Request::Snapshot, &f.admin, "audience");
    let cache = ReplayCache::default();
    for field in ["gateway", "peer", "service", "tool"] {
        let mut value = serde_json::to_value(&original).unwrap();
        value["delegation"]["claims"]["aud"][field] = json!("wrong");
        let mut changed = serde_json::from_value(value).unwrap();
        f.resign(&mut changed);
        assert_eq!(
            code(f.run(&mut journal, changed, &f.relay, &cache)),
            ClientErrorCode::AccessDenied,
            "{field}"
        );
    }
    f.run(&mut journal, original, &f.relay, &cache).unwrap();
}

#[test]
fn delegation_maps_digest_format_signature_time_replay_and_capacity() {
    let f = Fixture::new(true);
    let mut journal = f.journal("business");
    let original = f.exchange(&journal, Request::Snapshot, &f.admin, "errors");
    let cache = ReplayCache::default();
    for (kind, expected) in [
        ("digest", ClientErrorCode::InvalidRequest),
        ("format", ClientErrorCode::InvalidRequest),
        ("signature", ClientErrorCode::AccessDenied),
        ("expired", ClientErrorCode::AccessDenied),
        ("future", ClientErrorCode::AccessDenied),
        ("signer", ClientErrorCode::AccessDenied),
    ] {
        let mut changed = copy(&original);
        let envelope = changed.delegation.as_mut().unwrap();
        match kind {
            "digest" => envelope.claims.digest = "0".repeat(64),
            "format" => envelope.signature = "bad".into(),
            "signature" => {
                envelope.signature =
                    Base::Base64Pad.encode([0; protocol::ML_DSA_65_SIGNATURE_BYTES])
            }
            "expired" => {
                envelope.claims.iat_ms = NOW - 60_001;
                envelope.claims.exp_ms = NOW - 1;
            }
            "future" => {
                envelope.claims.iat_ms = NOW + 1;
                envelope.claims.exp_ms = NOW + 60_001;
            }
            "signer" => envelope.claims.signer = f.user.peer_id().to_string(),
            _ => unreachable!(),
        }
        if matches!(kind, "digest" | "expired" | "future") {
            f.resign(&mut changed);
        }
        assert_eq!(
            code(f.run(&mut journal, changed, &f.relay, &cache)),
            expected,
            "{kind}"
        );
    }
    assert_eq!(
        code(f.run(
            &mut journal,
            copy(&original),
            &f.relay,
            &ReplayCache::new(0)
        )),
        ClientErrorCode::Capacity
    );
    f.run(&mut journal, copy(&original), &f.relay, &cache)
        .unwrap();
    let replay = f.run(&mut journal, original, &f.relay, &cache);
    assert!(matches!(replay, Err(Error::Conflict)));
    assert_eq!(
        Response::<EmptyDomain>::rejected(Error::Conflict).error_code,
        Some(ClientErrorCode::Conflict)
    );
}

#[test]
fn delegation_rejects_command_signer_mismatch_after_claiming_nonce() {
    let f = Fixture::new(true);
    let mut journal = f.journal("business");
    let request = f.command(&journal, &f.user, "wrong-signer");
    let exchange = f.exchange(&journal, request, &f.admin, "mismatch");
    let cache = ReplayCache::default();
    assert_eq!(
        code(f.run(&mut journal, copy(&exchange), &f.relay, &cache)),
        ClientErrorCode::AccessDenied
    );
    assert_eq!(
        code(f.run(&mut journal, exchange, &f.relay, &cache)),
        ClientErrorCode::Conflict
    );
    assert_eq!(journal.state().revision, 0);
}

#[test]
fn delegation_changed_head_requires_resigning() {
    let f = Fixture::new(true);
    let mut journal = f.journal("business");
    let first = f.command(&journal, &f.admin, "first");
    let stale = f.command(&journal, &f.admin, "second");
    let exchange = f.exchange(&journal, first, &f.admin, "first");
    let stale = f.exchange(&journal, stale, &f.admin, "stale");
    let cache = ReplayCache::default();
    f.run(&mut journal, exchange, &f.relay, &cache).unwrap();
    assert!(matches!(
        f.run(&mut journal, stale, &f.relay, &cache),
        Err(Error::Conflict)
    ));
    let fresh = f.command(&journal, &f.admin, "second");
    let exchange = f.exchange(&journal, fresh, &f.admin, "fresh");
    f.run(&mut journal, exchange, &f.relay, &cache).unwrap();
    assert_eq!(journal.state().revision, 2);
}

#[test]
fn delegation_snapshot_uses_signer_and_genesis_is_denied() {
    let f = Fixture::new(true);
    let mut journal = f.journal("business");
    let cache = ReplayCache::default();
    let direct = Exchange {
        genesis_hash: journal.genesis_hash().into(),
        request: Request::Snapshot,
        delegation: None,
    };
    assert_eq!(
        code(f.run(&mut journal, direct, &f.relay, &cache)),
        ClientErrorCode::AccessDenied
    );
    let exchange = f.exchange(&journal, Request::Snapshot, &f.admin, "snapshot");
    f.run(&mut journal, copy(&exchange), &f.relay, &cache)
        .unwrap();
    let denied = f.exchange(&journal, Request::Snapshot, &f.relay, "unprivileged");
    assert_eq!(
        code(f.run(&mut journal, denied, &f.relay, &cache)),
        ClientErrorCode::AccessDenied
    );
    let mut genesis = exchange;
    genesis.request = Request::Genesis;
    genesis.genesis_hash.clear();
    assert_eq!(
        code(f.run(&mut journal, genesis, &f.relay, &cache)),
        ClientErrorCode::AccessDenied
    );
}

#[test]
fn delegation_checks_genesis_before_relay_and_preserves_identity_checkpoint() {
    let f = Fixture::new(false);
    let mut journal = f.journal("business");
    let mut exchange = f.exchange(&journal, Request::Snapshot, &f.admin, "genesis");
    exchange.genesis_hash = "0".repeat(64);
    assert_eq!(
        code(f.run(&mut journal, exchange, &f.relay, &ReplayCache::default())),
        ClientErrorCode::InvalidRequest
    );
    let f = Fixture::new(true);
    let mut journal = f.journal("checkpoint");
    let Request::Execute { command, history } = f.command(&journal, &f.admin, "checkpoint") else {
        unreachable!()
    };
    let (_, mut bound) = command
        .verify_with_namespace::<EmptyDomain>(&protocol::Namespace::builtin())
        .unwrap();
    bound.identity.head = "0".repeat(64);
    let request = Request::Execute {
        command: SignedCommand::sign_with_namespace(
            &f.admin,
            bound,
            &protocol::Namespace::builtin(),
        )
        .unwrap(),
        history,
    };
    let exchange = f.exchange(&journal, request, &f.admin, "checkpoint");
    assert_eq!(
        code(f.run(&mut journal, exchange, &f.relay, &ReplayCache::default())),
        ClientErrorCode::AccessDenied
    );
    assert_eq!(journal.state().revision, 0);
}

#[test]
fn delegation_tool_mapping_is_strict_and_uses_base64_pad() {
    let f = Fixture::new(true);
    let journal = f.journal("business");
    let request = f.command(&journal, &f.admin, "mapping");
    let (tool, args) = journal::mcp::request_tool(&request).unwrap();
    let Request::Execute { command, history } = &request else {
        unreachable!()
    };
    assert_eq!(
        args,
        json!({"command": {
            "payload": Base::Base64Pad.encode(&command.payload),
            "public_key": Base::Base64Pad.encode(&command.public_key),
            "signature": Base::Base64Pad.encode(&command.signature),
        }})
    );
    let mapped = journal::mcp::tool_request(tool, args.clone(), Some(history.clone())).unwrap();
    assert_eq!(
        serde_json::to_value(mapped).unwrap(),
        serde_json::to_value(&request).unwrap()
    );
    assert!(matches!(
        journal::mcp::tool_request("application_snapshot", json!({}), None).unwrap(),
        Request::Snapshot
    ));
    for (tool, mut args) in [
        ("application_execute", args.clone()),
        ("application_submit", json!({})),
        ("application_snapshot", json!({"extra":1})),
        ("application_submit", args.clone()),
    ] {
        if tool == "application_submit" && args.get("command").is_some() {
            args["command"]["extra"] = json!(true);
        }
        assert!(matches!(
            journal::mcp::tool_request(tool, args, Some(history.clone())),
            Err(Error::Protocol(_))
        ));
    }
    for field in ["payload", "public_key", "signature"] {
        let mut changed = args.clone();
        changed["command"][field] = json!([1, 2, 3]);
        assert!(journal::mcp::tool_request(tool, changed, Some(history.clone())).is_err());
        let mut changed = args.clone();
        changed["command"][field] = json!("AQ");
        assert!(journal::mcp::tool_request(tool, changed, Some(history.clone())).is_err());
    }
    assert!(journal::mcp::tool_request(tool, args, None).is_err());
}

#[cfg(feature = "consensus")]
#[tokio::test]
async fn delegation_consensus_preflight_preserves_history_and_reports_head_conflict() {
    use journal::consensus::{Replicated, Store};
    use openraft::storage::RaftStateMachine;
    let f = Fixture::new(true);
    let journal = f.journal("business");
    let mut store = Store::open_with_namespace(
        &f.dir.path().join("raft"),
        f.ids.genesis::<EmptyDomain>(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    let request = f.command(&journal, &f.admin, "report");
    let exchange = f.exchange(&journal, request, &f.admin, "consensus");
    let view = f.ids.log.view(Duration::from_secs(60)).unwrap();
    let cache = ReplayCache::default();
    let acceptance = Acceptance {
        peer: f.relay.peer_id(),
        local_peer: f.admin.peer_id(),
        identity: &view,
        protocol: GOVERNANCE_PROTOCOL,
        replay_cache: &cache,
    };
    assert_eq!(
        acceptance
            .actor(&exchange, journal.genesis_hash(), &f.ids.binding, NOW)
            .unwrap(),
        f.admin.peer_id()
    );
    let Request::Execute { command, history } = exchange.request else {
        unreachable!()
    };
    let replicated = Replicated {
        cluster: journal.genesis_hash().into(),
        command,
        identity: history,
        time_ms: NOW,
    };
    store.preflight(&replicated).await.unwrap();
    let result = store
        .apply([openraft::Entry {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: openraft::EntryPayload::Normal(replicated.clone()),
        }])
        .await
        .unwrap();
    assert!(result[0].error.is_none());
    assert!(matches!(
        store.preflight(&replicated).await,
        Err(Error::Conflict)
    ));
    assert_eq!(store.state().await.revision, 1);
    let expected = store.state().await;
    drop(store);
    let reopened = Store::<EmptyDomain>::open_with_namespace(
        &f.dir.path().join("raft"),
        f.ids.genesis(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    assert_eq!(reopened.state().await, expected);
}

#[cfg(feature = "consensus")]
#[tokio::test]
async fn delegation_consensus_execute_accepts_signer_and_rejects_replay_and_changed_head() {
    use authority::consensus::{Cluster, Peer};
    use node::{Node, NodeConfig};
    use std::{collections::BTreeMap, sync::Arc};
    let f = Fixture::new(true);
    let node = Arc::new(
        Node::start(
            f.admin.clone(),
            NodeConfig {
                listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
                hole_punching: false,
                ..NodeConfig::new(protocol::Namespace::builtin())
            },
        )
        .await
        .unwrap(),
    );
    let peers = BTreeMap::from([(
        1,
        Peer {
            peer: f.admin.peer_id().to_string(),
            addresses: node
                .addresses()
                .iter()
                .map(|a| format!("{a}/p2p/{}", node.peer_id()))
                .collect(),
        },
    )]);
    let genesis = Cluster::genesis(f.ids.genesis::<EmptyDomain>(), &peers).unwrap();
    let journal = Journal::open_with_namespace(
        f.dir.path().join("business"),
        genesis.clone(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    let view = f.ids.log.view(Duration::from_secs(60)).unwrap();
    let cluster = Cluster::start(
        1,
        node.clone(),
        &f.dir.path().join("raft"),
        genesis,
        peers,
        (Arc::new(tokio::sync::Mutex::new(f.ids.log)), view),
    )
    .await
    .unwrap();
    cluster.initialize().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while cluster.raft.metrics().borrow().current_leader != Some(1) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let now = authority::journal::now_ms().unwrap();
    let command = |id: &str| {
        SignedCommand::sign_with_namespace(
            &f.admin,
            TrustedCommand {
                genesis: journal.genesis_hash().into(),
                previous: journal.head().unwrap(),
                identity: cluster.identity.1.state().unwrap().checkpoint().clone(),
                command: Command {
                    revision: 0,
                    expires_ms: now + 60_000,
                    action: Action::<EmptyDomain>::AnchorDigest {
                        id: id.into(),
                        digest: "a".repeat(64),
                    },
                },
            },
            &protocol::Namespace::builtin(),
        )
        .unwrap()
    };
    let delegated = |id: &str| {
        let request = Request::Execute {
            command: command(id),
            history: cluster
                .identity
                .0
                .try_lock()
                .unwrap()
                .history_since(None)
                .unwrap(),
        };
        let (tool, arguments) = journal::mcp::request_tool(&request).unwrap();
        Exchange {
            genesis_hash: journal.genesis_hash().into(),
            request,
            delegation: Some(
                mcp::sign_with_namespace(
                    McpClaims {
                        signer: f.admin.peer_id().to_string(),
                        public_key: Base::Base64Pad.encode(f.admin.public_key().to_bytes()),
                        aud: McpAudience {
                            peer: node.peer_id().to_string(),
                            gateway: f.relay.peer_id().to_string(),
                            service: GOVERNANCE_PROTOCOL.into(),
                            tool: tool.into(),
                        },
                        iat_ms: now,
                        exp_ms: now + 60_000,
                        nonce: id.into(),
                        digest: mcp::request_digest(&mcp::canonical_request(
                            tool,
                            Some(&arguments),
                        ))
                        .unwrap(),
                    },
                    &f.admin,
                    &protocol::Namespace::builtin(),
                )
                .unwrap(),
            ),
        }
    };
    let first = delegated("first");
    let stale = delegated("stale");
    let applied = cluster
        .execute(f.relay.peer_id(), copy(&first), GOVERNANCE_PROTOCOL)
        .await
        .unwrap();
    assert!(applied.error.is_none());
    assert!(matches!(
        cluster
            .execute(f.relay.peer_id(), first, GOVERNANCE_PROTOCOL)
            .await,
        Err(Error::Conflict)
    ));
    assert!(matches!(
        cluster
            .execute(f.relay.peer_id(), stale, GOVERNANCE_PROTOCOL)
            .await,
        Err(Error::Conflict)
    ));
    assert_eq!(
        cluster
            .response(f.admin.peer_id())
            .await
            .unwrap()
            .state
            .unwrap()
            .revision,
        1
    );
    cluster.shutdown().await.unwrap();
    drop(cluster);
    match Arc::try_unwrap(node) {
        Ok(node) => node.shutdown().await.unwrap(),
        Err(_) => panic!("node still referenced"),
    };
}
