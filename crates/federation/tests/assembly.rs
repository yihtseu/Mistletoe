use federation::{Config, EmptyDomain, Federation, Identity, Services, Storage};
use identity::trust;
use journal::journal::{Command, Request, SignedCommand, TrustHistory, TrustedCommand, now_ms};
use node::{AccessPolicy, NodeConfig, Service, ServiceId};
use protocol::{Namespace, TrustAction, TrustFounder, TrustGenesis, TrustRequest};
use state::governance::Action;
use std::{path::Path, time::Duration};

const NETWORK_DEADLINE: Duration = Duration::from_secs(45);

fn genesis(root: &Identity) -> TrustGenesis {
    TrustGenesis {
        namespace: protocol::Namespace::jlucraft(),
        founders: vec![TrustFounder {
            member: "founder".into(),
            club: "organization".into(),
            public_key: root.public_key().encode_protobuf(),
        }],
        quorum: 1,
    }
}

fn storage(dir: &Path, name: &str) -> Storage {
    Storage {
        trust: dir.join(format!("{name}.jsonl")),
        journal: dir.join(format!("{name}.json")),
    }
}

fn config(root: &Identity, identity: Identity, dir: &Path, name: &str) -> Config {
    let mut config = Config::new(identity, genesis(root), storage(dir, name)).unwrap();
    config.network = NodeConfig {
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        discovery_server: true,
        ..NodeConfig::new(protocol::Namespace::jlucraft())
    };
    config
}

#[tokio::test]
async fn empty_domain_federations_sync_trust_accept_governance_and_emit_events() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let root = Identity::generate();
        let member = Identity::generate();
        let dir = tempfile::tempdir().unwrap();
        let host: Federation = Federation::start(config(&root, root.clone(), dir.path(), "host"))
            .await
            .unwrap();
        let mut second = config(&root, member.clone(), dir.path(), "member");
        second.network.bootstrap = host.node().addresses();
        let client: Federation = Federation::start(second).await.unwrap();
        assert_ne!(host.node().addresses()[0], client.node().addresses()[0]);
        client
            .node()
            .dial(host.node().addresses()[0].clone())
            .await
            .unwrap();
        // An authenticated directory exchange proves both nodes are connected.
        client
            .node()
            .directory(host.node().peer_id())
            .await
            .unwrap();
        host.node()
            .directory(client.node().peer_id())
            .await
            .unwrap();

        let mut state = host.trust_view().state().unwrap().as_ref().clone();
        let actions = [
            TrustAction::ConfirmMember {
                member: "operator".into(),
                club: "organization".into(),
                device: Some(member.peer_id().to_string()),
                evidence: "manual".into(),
                verifier: None,
            },
            TrustAction::RegisterService {
                service: "governance".into(),
                audience: host.node().peer_id().to_string(),
                club: "organization".into(),
            },
            TrustAction::GrantPermission {
                id: "operator-admin".into(),
                member: "operator".into(),
                service: "governance".into(),
                permission: "admin".into(),
            },
        ];
        let mut records = Vec::new();
        for action in actions {
            let mut record = state.draft(action);
            trust::sign_with_namespace(&mut record, &root, &protocol::Namespace::jlucraft())
                .unwrap();
            if records.is_empty() {
                trust::sign_with_namespace(&mut record, &member, &protocol::Namespace::jlucraft())
                    .unwrap();
            }
            state.apply(&record).unwrap();
            let response = authority::trust::request(
                client.node(),
                host.node().peer_id(),
                TrustRequest::Append {
                    record: record.clone(),
                },
            )
            .await
            .unwrap();
            assert_eq!(response.error, None);
            records.push(record);
        }
        client.synchronize(host.node().peer_id()).await.unwrap();
        assert_eq!(
            client.trust_view().state().unwrap().checkpoint(),
            state.checkpoint()
        );
        assert_eq!(
            host.trust_view().state().unwrap().checkpoint(),
            state.checkpoint()
        );

        let mut events = authority::events::subscribe(
            client.node(),
            host.node().peer_id(),
            0,
            protocol::EVENTS_PROTOCOL,
        )
        .await
        .unwrap();
        assert_eq!(
            authority::events::next(&mut events).await.unwrap().revision,
            0
        );
        let (pin, command) = {
            let journal = host.journal();
            let journal = journal.lock().await;
            let pin = journal.genesis_hash().to_owned();
            let command = SignedCommand::sign_with_namespace(
                &member,
                TrustedCommand {
                    genesis: pin.clone(),
                    previous: journal.head().unwrap(),
                    identity: state.checkpoint().clone(),
                    command: Command {
                        revision: 0,
                        expires_ms: now_ms().unwrap() + 60_000,
                        action: Action::<EmptyDomain>::AnchorDigest {
                            id: "report".into(),
                            digest: "a".repeat(64),
                        },
                    },
                },
                &protocol::Namespace::jlucraft(),
            )
            .unwrap();
            (pin, command)
        };
        let response = authority::journal::request::<EmptyDomain>(
            client.node(),
            host.node().peer_id(),
            &pin,
            Request::Execute {
                command,
                history: TrustHistory {
                    genesis: genesis(&root),
                    records,
                },
            },
            protocol::GOVERNANCE_PROTOCOL,
        )
        .await
        .unwrap();
        assert_eq!(response.error, None);
        let committed = response.state.unwrap();
        assert_eq!(committed.revision, 1);
        assert_eq!(committed.digest_anchors["report"].digest, "a".repeat(64));
        loop {
            if authority::events::next(&mut events).await.unwrap().revision == 1 {
                break;
            }
        }
        let view = host.trust_view().clone();
        client.shutdown().await.unwrap();
        client.join().await.unwrap();
        host.shutdown().await.unwrap();
        host.join().await.unwrap();
        assert!(view.state().is_err());

        // Both journals release their file locks; committed governance replays.
        let reopened: Federation =
            Federation::start(config(&root, root.clone(), dir.path(), "host"))
                .await
                .unwrap();
        assert_eq!(reopened.journal().lock().await.state().revision, 1);
        reopened.shutdown().await.unwrap();
        reopened.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn custom_namespace_federations_cannot_see_each_other() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let root = Identity::generate();
        let dir = tempfile::tempdir().unwrap();
        let mut acme = config(&root, root.clone(), dir.path(), "acme");
        acme.namespace = Namespace::new("acme", 1).unwrap();
        acme.genesis.namespace = acme.namespace.clone();
        acme.binding.genesis = trust::TrustState::genesis_digest(&acme.genesis).unwrap();
        // The assembly namespace overrides conflicting transport input.
        let acme: Federation = Federation::start(acme).await.unwrap();
        let mut other = config(&root, Identity::generate(), dir.path(), "other");
        other.namespace = Namespace::new("other", 1).unwrap();
        other.genesis.namespace = other.namespace.clone();
        other.binding.genesis = trust::TrustState::genesis_digest(&other.genesis).unwrap();
        other.network.namespace = Namespace::new("acme", 1).unwrap();
        other.network.bootstrap = acme.node().addresses();
        let other: Federation = Federation::start(other).await.unwrap();
        other
            .node()
            .dial(acme.node().addresses()[0].clone())
            .await
            .unwrap();
        assert_eq!(acme.node().namespace(), &Namespace::new("acme", 1).unwrap());
        assert_eq!(
            other.node().namespace(),
            &Namespace::new("other", 1).unwrap()
        );
        let id = ServiceId::new();
        acme.publish_service(Service {
            id,
            name: "business".into(),
            protocol: protocol::GOVERNANCE_PROTOCOL.into(),
            metadata: vec![],
            access: AccessPolicy::Public,
        })
        .await
        .unwrap();
        assert!(other.node().directory(acme.node().peer_id()).await.is_err());
        assert!(acme.node().directory(other.node().peer_id()).await.is_err());
        assert!(
            other
                .node()
                .discover(id)
                .await
                .unwrap_or_default()
                .is_empty()
        );
        assert!(
            authority::trust::request(other.node(), acme.node().peer_id(), TrustRequest::Genesis)
                .await
                .is_err()
        );
        assert!(
            authority::trust::request(acme.node(), other.node().peer_id(), TrustRequest::Genesis)
                .await
                .is_err()
        );
        assert!(
            other
                .node()
                .open_protocol(acme.node().peer_id(), protocol::GOVERNANCE_PROTOCOL)
                .await
                .is_err()
        );
        assert!(
            acme.node()
                .open_protocol(other.node().peer_id(), protocol::EVENTS_PROTOCOL)
                .await
                .is_err()
        );
        acme.shutdown().await.unwrap();
        other.shutdown().await.unwrap();
        acme.join().await.unwrap();
        other.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn config_requires_valid_genesis_and_both_storage_paths() {
    let root = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    let invalid = TrustGenesis {
        founders: Vec::new(),
        ..genesis(&root)
    };
    let error = Config::<EmptyDomain>::new(root.clone(), invalid, storage(dir.path(), "invalid"))
        .err()
        .unwrap();
    assert!(error.to_string().contains("genesis"), "{error}");
    for field in ["trust", "journal"] {
        let mut files = storage(dir.path(), "missing");
        if field == "trust" {
            files.trust.clear();
        } else {
            files.journal.clear();
        }
        let error = Config::<EmptyDomain>::new(root.clone(), genesis(&root), files)
            .err()
            .unwrap();
        assert!(
            error.to_string().contains(&format!("storage.{field}")),
            "{error}"
        );
    }
    let mut config = config(&root, root.clone(), dir.path(), "valid");
    config.storage.journal = config.storage.trust.clone();
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("different files")
    );
    config.storage = storage(dir.path(), "valid");
    config.storage.journal = config.storage.trust.with_extension("trust-checkpoint");
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("different files")
    );
    config.storage = storage(dir.path(), "valid");
    config.storage.trust = dir.path().join("missing-directory").join("identity");
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("storage.trust parent directory")
    );
    config.storage = storage(dir.path(), "valid");
    config.binding.genesis = "0".repeat(64);
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("binding")
    );
}

#[tokio::test]
async fn start_revalidates_config_before_creating_storage_or_network() {
    let root = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&root, root.clone(), dir.path(), "invalid-start");
    config.genesis.founders.clear();
    let error = Federation::start(config).await.err().unwrap();
    assert!(error.to_string().contains("genesis"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn disabled_services_and_business_access_follow_configuration() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let root = Identity::generate();
        let dir = tempfile::tempdir().unwrap();
        let mut host_config = config(&root, root.clone(), dir.path(), "host");
        host_config.services = Services {
            identity: false,
            governance: false,
            events: false,
        };
        host_config.access = AccessPolicy::Deny;
        let mut host: Federation = Federation::start(host_config).await.unwrap();
        let mut client_config = config(&root, Identity::generate(), dir.path(), "client");
        client_config.access = AccessPolicy::Public;
        let mut client: Federation = Federation::start(client_config).await.unwrap();
        client
            .node()
            .dial(host.node().addresses()[0].clone())
            .await
            .unwrap();
        for protocol in [
            protocol::TRUST_PROTOCOL,
            protocol::GOVERNANCE_PROTOCOL,
            protocol::EVENTS_PROTOCOL,
        ] {
            assert!(
                client
                    .node()
                    .open_protocol(host.node().peer_id(), protocol)
                    .await
                    .is_err()
            );
        }
        let id = ServiceId::new();
        host.publish_service(Service {
            id,
            name: "hook".into(),
            protocol: "/example/hook/1".into(),
            metadata: vec![],
            access: AccessPolicy::Public,
        })
        .await
        .unwrap();
        assert_eq!(
            client
                .node()
                .list_services(host.node().peer_id())
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            client
                .node()
                .open_service(host.node().peer_id(), id)
                .await
                .is_err()
        );
        let _incoming = host.take_incoming().unwrap();
        assert!(host.take_incoming().is_err());
        let id = ServiceId::new();
        client
            .publish_service(Service {
                id,
                name: "public-hook".into(),
                protocol: "/example/hook/1".into(),
                metadata: vec![],
                access: AccessPolicy::Deny,
            })
            .await
            .unwrap();
        let mut incoming = client.take_incoming().unwrap();
        let _stream = host
            .node()
            .open_service(client.node().peer_id(), id)
            .await
            .unwrap();
        assert_eq!(incoming.recv().await.unwrap().peer, host.node().peer_id());
        host.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
        host.join().await.unwrap();
        client.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn federation_dependencies_contain_only_platform_libraries() {
    let manifest = include_str!("../Cargo.toml");
    let dependencies = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .split("[dev-dependencies]")
        .next()
        .unwrap();
    let permitted = [
        "protocol",
        "identity",
        "state",
        "journal",
        "node",
        "authority",
        "events",
        "tokio",
        "anyhow",
        "serde",
    ];
    for line in dependencies.lines().filter(|line| line.contains('=')) {
        let name = line.split('=').next().unwrap().trim();
        assert!(
            permitted.contains(&name),
            "unexpected federation dependency: {name}"
        );
    }
}
