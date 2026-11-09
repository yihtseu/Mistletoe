#[path = "../support/mod.rs"]
mod support;

use authority::journal::{Command, Journal, SignedCommand, TrustedCommand};
use identity::{Identity, mcp_envelope as mcp, trust};
use multibase::Base;
use node::{AccessPolicy, Node, NodeConfig, Service, ServiceId};
use protocol::{McpAudience, McpClaims, Namespace};
use state::{EmptyDomain, governance::Action};
use std::time::Duration;

#[test]
fn genesis_namespace_is_covered_by_digest_and_is_the_only_identity_pin() {
    let root = Identity::generate();
    let genesis = protocol::TrustGenesis {
        namespace: Namespace::jlucraft(),
        founders: vec![protocol::TrustFounder {
            member: "chair".into(),
            club: "club".into(),
            public_key: root.public_key().encode_protobuf(),
        }],
        quorum: 1,
    };
    let pin = trust::TrustState::genesis_digest(&genesis).unwrap();
    assert_eq!(
        pin,
        protocol::digest(&serde_json::to_vec(&genesis).unwrap())
    );
    let state = trust::TrustState::new(&genesis, &pin).unwrap();
    let record = state.draft(protocol::TrustAction::RevokePermission {
        id: "unused".into(),
    });
    assert_eq!(record.federation, genesis.namespace.organization);
    for namespace in [
        Namespace::new("other", 1).unwrap(),
        Namespace::new(protocol::DEFAULT_ORGANIZATION, 2).unwrap(),
        Namespace {
            signing_version: 2,
            ..Namespace::jlucraft()
        },
    ] {
        let mut other = genesis.clone();
        other.namespace = namespace.clone();
        let other_pin = trust::TrustState::genesis_digest(&other).unwrap();
        assert_ne!(pin, other_pin);
        assert_eq!(
            trust::TrustState::new(&other, &other_pin)
                .unwrap()
                .checkpoint()
                .genesis,
            other_pin
        );
        assert!(trust::TrustState::new(&other, &pin).is_err());
        let replay = trust::TrustState::new_with_namespace(&genesis, &pin, namespace.clone());
        if namespace.same_signing_domain(&genesis.namespace) {
            assert_eq!(replay.unwrap().checkpoint(), state.checkpoint());
        } else {
            assert!(replay.is_err());
        }
    }
}

#[test]
fn wire_upgrade_preserves_all_three_signed_payloads() {
    let first = Namespace::jlucraft();
    let next = Namespace::new(protocol::DEFAULT_ORGANIZATION, 2).unwrap();
    let key = Identity::generate();
    let ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let genesis = ids.log.genesis().clone();
    let checkpoint = ids.log.state().checkpoint().clone();
    let mut original = authority::trust::TrustLog::open_with_namespace(
        &path,
        &genesis,
        &checkpoint.genesis,
        first.clone(),
    )
    .unwrap();
    for record in ids.log.history_since(None).unwrap().records {
        original.append(record).unwrap();
    }
    drop(original);
    let upgraded = authority::trust::TrustLog::open_with_namespace(
        &path,
        &genesis,
        &checkpoint.genesis,
        next.clone(),
    )
    .unwrap();
    assert_eq!(upgraded.state().checkpoint(), &checkpoint);
    assert_eq!(upgraded.state().namespace(), &next);
    let mut record = ids
        .log
        .state()
        .draft(protocol::TrustAction::RevokePermission {
            id: "unused".into(),
        });
    trust::sign_with_namespace(&mut record, &key, &first).unwrap();
    trust::verify_signatures_with_namespace(&record, &next).unwrap();
    let mut resigned = record.clone();
    resigned.signatures.clear();
    trust::sign_with_namespace(&mut resigned, &key, &next).unwrap();
    assert_eq!(record, resigned);

    let command = TrustedCommand {
        genesis: "a".repeat(64),
        previous: "b".repeat(64),
        identity: ids.log.state().checkpoint().clone(),
        command: Command {
            revision: 0,
            expires_ms: 60_000,
            action: Action::<EmptyDomain>::AnchorDigest {
                id: "document".into(),
                digest: "c".repeat(64),
            },
        },
    };
    let signed = SignedCommand::sign_with_namespace(&key, command.clone(), &first).unwrap();
    signed.verify_with_namespace::<EmptyDomain>(&next).unwrap();
    let resigned = SignedCommand::sign_with_namespace(&key, command, &next).unwrap();
    assert_eq!(signed.signature, resigned.signature);
    assert_eq!(signed.payload, resigned.payload);

    let request = mcp::canonical_request("ping", None);
    let claims = McpClaims {
        signer: key.peer_id().to_string(),
        public_key: Base::Base64Pad.encode(key.public_key().encode_protobuf()),
        aud: McpAudience {
            gateway: "relay".into(),
            peer: "host".into(),
            service: "gateway".into(),
            tool: "ping".into(),
        },
        iat_ms: 1,
        exp_ms: 60_000,
        nonce: "wire-upgrade".into(),
        digest: mcp::request_digest(&request).unwrap(),
    };
    let signed = mcp::sign_with_namespace(claims.clone(), &key, &first).unwrap();
    let resigned = mcp::sign_with_namespace(claims, &key, &next).unwrap();
    assert_eq!(signed, resigned);
    let cache = mcp::ReplayCache::default();
    mcp::verify_with_namespace(
        &signed,
        1,
        &mcp::Expected {
            gateway: "relay",
            peer: "host",
            service: "gateway",
            tool: "ping",
            allowed_drift_ms: 0,
            request: &request,
            replay_cache: &cache,
        },
        &next,
    )
    .unwrap();
}

#[test]
fn custom_namespace_signatures_reject_cross_namespace_and_replay_durable_history() {
    let namespace = Namespace::new(
        if protocol::DEFAULT_ORGANIZATION == "acme" {
            "other"
        } else {
            "acme"
        },
        2,
    )
    .unwrap();
    let admin = Identity::generate();
    let ids = support::Identities::new_with_namespace(
        &[(&admin, "admin", "club")],
        "admin",
        namespace.clone(),
    );
    let mut record = ids
        .log
        .state()
        .draft(protocol::TrustAction::RevokePermission {
            id: "unused".into(),
        });
    trust::sign_with_namespace(&mut record, &ids.root("club"), &namespace).unwrap();
    assert!(
        trust::verify_signatures_with_namespace(&record, &protocol::Namespace::jlucraft()).is_err()
    );
    assert!(trust::verify_signatures_with_namespace(&record, &namespace).is_ok());
    // Identity state derives its namespace from the pinned genesis.
    let roots = ids.log.genesis();
    let pin = ids.log.state().checkpoint().genesis.clone();
    assert_eq!(
        serde_json::to_vec(&trust::TrustState::new(roots, &pin).unwrap()).unwrap(),
        serde_json::to_vec(
            &trust::TrustState::new_with_namespace(roots, &pin, namespace.clone()).unwrap()
        )
        .unwrap(),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let genesis = ids.genesis::<EmptyDomain>();
    let mut journal =
        Journal::open_with_namespace(&path, genesis.clone(), namespace.clone()).unwrap();
    let command = SignedCommand::sign_with_namespace(
        &admin,
        TrustedCommand {
            genesis: journal.genesis_hash().into(),
            previous: journal.head().unwrap(),
            identity: ids.log.state().checkpoint().clone(),
            command: Command {
                revision: 0,
                expires_ms: 60_000,
                action: Action::<EmptyDomain>::AnchorDigest {
                    id: "document".into(),
                    digest: "a".repeat(64),
                },
            },
        },
        &namespace,
    )
    .unwrap();
    assert!(
        command
            .verify_with_namespace::<EmptyDomain>(&protocol::Namespace::jlucraft())
            .is_err()
    );
    assert!(
        command
            .verify_with_namespace::<EmptyDomain>(
                &Namespace::new(&namespace.organization, 3).unwrap()
            )
            .is_ok()
    );
    command
        .verify_with_namespace::<EmptyDomain>(&namespace)
        .unwrap();
    journal
        .execute(
            command,
            ids.log.history_since(None).unwrap(),
            ids.log.state(),
            1,
        )
        .unwrap();
    let head = journal.head().unwrap();
    drop(journal);
    assert!(
        Journal::open_with_namespace(&path, genesis.clone(), protocol::Namespace::jlucraft())
            .is_err()
    );
    let reopened = Journal::open_with_namespace(
        &path,
        genesis,
        Namespace::new(&namespace.organization, 3).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.state().revision, 1);
    assert_eq!(reopened.head().unwrap(), head);
}

#[test]
fn custom_namespace_envelopes_reject_cross_namespace_before_consuming_nonce() {
    let namespace = Namespace::new(
        if protocol::DEFAULT_ORGANIZATION == "acme" {
            "other"
        } else {
            "acme"
        },
        2,
    )
    .unwrap();
    let key = Identity::generate();
    let request = mcp::canonical_request("ping", None);
    let claims = McpClaims {
        signer: key.peer_id().to_string(),
        public_key: Base::Base64Pad.encode(key.public_key().encode_protobuf()),
        aud: McpAudience {
            gateway: "relay".into(),
            peer: "host".into(),
            service: "gateway".into(),
            tool: "ping".into(),
        },
        iat_ms: 1,
        exp_ms: 60_000,
        nonce: "namespace-nonce".into(),
        digest: mcp::request_digest(&request).unwrap(),
    };
    let default =
        mcp::sign_with_namespace(claims.clone(), &key, &protocol::Namespace::jlucraft()).unwrap();
    let signed = mcp::sign_with_namespace(claims, &key, &namespace).unwrap();
    assert_ne!(default.signature, signed.signature);
    let cache = mcp::ReplayCache::default();
    let expected = mcp::Expected {
        gateway: "relay",
        peer: "host",
        service: "gateway",
        tool: "ping",
        allowed_drift_ms: 0,
        request: &request,
        replay_cache: &cache,
    };
    assert!(matches!(
        mcp::verify_with_namespace(&signed, 1, &expected, &protocol::Namespace::jlucraft()),
        Err(mcp::Error::Signature)
    ));
    assert!(matches!(
        mcp::verify_with_namespace(&default, 1, &expected, &namespace),
        Err(mcp::Error::Signature)
    ));
    mcp::verify_with_namespace(&signed, 1, &expected, &namespace).unwrap();
    assert!(matches!(
        mcp::verify_with_namespace(&signed, 1, &expected, &namespace),
        Err(mcp::Error::Replay)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_namespace_nodes_discover_only_their_own_services()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(45), async {
        let namespace = Namespace::new("acme", 2)?;
        let host = Node::start(
            Identity::generate(),
            NodeConfig {
                namespace: namespace.clone(),
                discovery_server: true,
                ..NodeConfig::new(namespace.clone())
            },
        )
        .await?;
        let client = Node::start(
            Identity::generate(),
            NodeConfig {
                namespace,
                bootstrap: host.addresses(),
                ..NodeConfig::new(protocol::Namespace::jlucraft())
            },
        )
        .await?;
        let foreign = Node::start(
            Identity::generate(),
            NodeConfig {
                namespace: Namespace::new("other", 2)?,
                bootstrap: host.addresses(),
                ..NodeConfig::new(Namespace::new("other", 2)?)
            },
        )
        .await?;
        client.dial(host.addresses()[0].clone()).await?;
        foreign.dial(host.addresses()[0].clone()).await?;
        let id = ServiceId::new();
        host.publish(Service {
            id,
            name: "ops".into(),
            protocol: host.namespace().ops_protocol(),
            metadata: vec![],
            access: AccessPolicy::Deny,
        })
        .await?;
        let services = client.list_services(host.peer_id()).await?;
        assert_eq!(services[0].protocol, "acme/federated-ops/2");
        assert!(client.discover(id).await?.contains(&host.peer_id()));
        assert!(
            client
                .discover_protocol(&client.namespace().ops_protocol())
                .await?
                .contains(&host.peer_id())
        );
        assert!(foreign.list_services(host.peer_id()).await.is_err());
        assert!(host.list_services(foreign.peer_id()).await.is_err());
        assert!(foreign.discover(id).await.unwrap_or_default().is_empty());
        assert!(
            foreign
                .discover_protocol(&host.namespace().ops_protocol())
                .await
                .unwrap_or_default()
                .is_empty()
        );
        assert!(foreign.peers().await?.is_empty());
        client.shutdown().await?;
        foreign.shutdown().await?;
        host.shutdown().await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await?
}

#[cfg(feature = "consensus")]
#[tokio::test]
async fn custom_namespace_consensus_store_replays_signed_commands_and_snapshots() {
    use journal::consensus::{Replicated, Store};
    use openraft::{RaftSnapshotBuilder, storage::RaftStateMachine};
    let namespace = Namespace::new("acme", 2).unwrap();
    let admin = Identity::generate();
    let ids = support::Identities::new_with_namespace(
        &[(&admin, "admin", "club")],
        "admin",
        namespace.clone(),
    );
    let genesis = ids.genesis::<EmptyDomain>();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raft");
    let mut store = Store::open_with_namespace(&path, genesis.clone(), namespace.clone()).unwrap();
    let cluster = store.cluster_id().await;
    let command = SignedCommand::sign_with_namespace(
        &admin,
        TrustedCommand {
            genesis: cluster.clone(),
            previous: cluster.clone(),
            identity: ids.log.state().checkpoint().clone(),
            command: Command {
                revision: 0,
                expires_ms: 60_000,
                action: Action::<EmptyDomain>::AnchorDigest {
                    id: "report".into(),
                    digest: "a".repeat(64),
                },
            },
        },
        &namespace,
    )
    .unwrap();
    let applied = store
        .apply([openraft::Entry {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: openraft::EntryPayload::Normal(Replicated {
                cluster,
                command,
                time_ms: 1,
                identity: ids.log.history_since(None).unwrap(),
            }),
        }])
        .await
        .unwrap();
    assert!(applied[0].error.is_none());
    let snapshot = store.build_snapshot().await.unwrap();
    let mut target = Store::open_with_namespace(
        &dir.path().join("target"),
        genesis.clone(),
        namespace.clone(),
    )
    .unwrap();
    target
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(target.state().await.revision, 1);
    drop(store);
    assert!(
        Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::jlucraft()).is_err()
    );
    let reopened = Store::open_with_namespace(&path, genesis, namespace).unwrap();
    assert_eq!(reopened.state().await.revision, 1);
}
