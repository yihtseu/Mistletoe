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
fn custom_namespace_signatures_reject_cross_namespace_and_replay_durable_history() {
    let namespace = Namespace::new("acme", 2).unwrap();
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
    assert!(trust::verify_signatures(&record).is_err());
    assert!(trust::verify_signatures_with_namespace(&record, &namespace).is_ok());
    // Namespace is runtime context; serialized identity state and genesis stay unchanged.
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
    assert!(command.verify::<EmptyDomain>().is_err());
    assert!(
        command
            .verify_with_namespace::<EmptyDomain>(&Namespace::new("acme", 3).unwrap())
            .is_err()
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
    assert!(Journal::open(&path, genesis.clone()).is_err());
    let reopened = Journal::open_with_namespace(&path, genesis, namespace).unwrap();
    assert_eq!(reopened.state().revision, 1);
    assert_eq!(reopened.head().unwrap(), head);
}

#[test]
fn custom_namespace_envelopes_reject_cross_namespace_before_consuming_nonce() {
    let namespace = Namespace::new("acme", 2).unwrap();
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
    let default = mcp::sign(claims.clone(), &key).unwrap();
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
        mcp::verify(&signed, 1, &expected),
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
                ..Default::default()
            },
        )
        .await?;
        let client = Node::start(
            Identity::generate(),
            NodeConfig {
                namespace,
                bootstrap: host.addresses(),
                ..Default::default()
            },
        )
        .await?;
        let foreign = Node::start(
            Identity::generate(),
            NodeConfig {
                namespace: Namespace::new("other", 2)?,
                bootstrap: host.addresses(),
                ..Default::default()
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
    assert!(Store::open(&path, genesis.clone()).is_err());
    let reopened = Store::open_with_namespace(&path, genesis, namespace).unwrap();
    assert_eq!(reopened.state().await.revision, 1);
}
