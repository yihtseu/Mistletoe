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
            let journal = host.journal().unwrap();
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
        client.shutdown().await;
        client.join().await.unwrap();
        host.shutdown().await;
        host.join().await.unwrap();
        assert!(view.state().is_err());

        // Both journals release their file locks; committed governance replays.
        let reopened: Federation =
            Federation::start(config(&root, root.clone(), dir.path(), "host"))
                .await
                .unwrap();
        assert_eq!(reopened.journal().unwrap().lock().await.state().revision, 1);
        reopened.shutdown().await;
        reopened.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_drains_idle_streams_is_idempotent_and_storage_reopens() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let root = Identity::generate();
        let dir = tempfile::tempdir().unwrap();
        let host: Federation = Federation::start(config(&root, root.clone(), dir.path(), "host"))
            .await
            .unwrap();
        let client: Federation =
            Federation::start(config(&root, Identity::generate(), dir.path(), "client"))
                .await
                .unwrap();
        client
            .node()
            .dial(host.node().addresses()[0].clone())
            .await
            .unwrap();
        let peer = host.node().peer_id();
        let checkpoint = host.trust_view().state().unwrap().checkpoint().clone();
        // Each enabled service has a handler blocked waiting for its first frame.
        let mut streams = Vec::new();
        for protocol in [
            protocol::TRUST_PROTOCOL,
            protocol::GOVERNANCE_PROTOCOL,
            protocol::EVENTS_PROTOCOL,
        ] {
            streams.push(client.node().open_protocol(peer, protocol).await.unwrap());
        }
        let requests_during_shutdown = async {
            while host.trust_view().state().is_ok() {
                tokio::task::yield_now().await;
            }
            assert!(matches!(
                host.refresh().await,
                Err(protocol::Error::Stopped)
            ));
            assert!(matches!(
                host.synchronize(peer).await,
                Err(protocol::Error::Stopped)
            ));
            assert!(matches!(
                host.authority().state(root.peer_id()).await,
                Err(protocol::Error::AuthorityUnavailable)
            ));
            let reply =
                authority::trust::request(client.node(), peer, TrustRequest::Read { checkpoint })
                    .await;
            match reply {
                Ok(reply) => assert!(reply.error.is_some()),
                Err(error) => assert!(!error.to_string().is_empty()),
            }
        };
        tokio::join!(host.shutdown(), host.shutdown(), requests_during_shutdown);
        host.shutdown().await;
        for stream in &mut streams {
            assert!(
                protocol::read_frame::<protocol::JsonFrame>(stream)
                    .await
                    .is_err()
            );
        }
        for protocol in [
            protocol::TRUST_PROTOCOL,
            protocol::GOVERNANCE_PROTOCOL,
            protocol::EVENTS_PROTOCOL,
        ] {
            assert!(client.node().open_protocol(peer, protocol).await.is_err());
        }
        // No scheduler yield or retry separates join from reopening the same files.
        host.join().await.unwrap();
        let reopened: Federation =
            Federation::start(config(&root, root.clone(), dir.path(), "host"))
                .await
                .unwrap();
        reopened.shutdown().await;
        reopened.join().await.unwrap();
        client.shutdown().await;
        client.join().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn start_failure_releases_storage_and_listener() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let root = Identity::generate();
        let dir = tempfile::tempdir().unwrap();
        let socket = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let make_config = || {
            let mut cfg = config(&root, root.clone(), dir.path(), "failed-start");
            cfg.network.listen = vec![
                format!("/ip4/127.0.0.1/tcp/{}", address.port())
                    .parse()
                    .unwrap(),
            ];
            cfg
        };
        let journal = make_config().storage.journal;
        std::fs::write(&journal, b"invalid journal").unwrap();
        drop(socket);
        assert!(Federation::start(make_config()).await.is_err());
        // Authority creation failed after Node started; its listener must already be closed.
        let socket = std::net::TcpListener::bind(address).unwrap();
        std::fs::remove_file(journal).unwrap();
        drop(socket);
        let reopened: Federation = Federation::start(make_config()).await.unwrap();
        reopened.shutdown().await;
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
        acme.shutdown().await;
        other.shutdown().await;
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
        host.shutdown().await;
        client.shutdown().await;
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

#[tokio::test]
async fn federation_expiry_requires_explicit_refresh_and_failed_sync_invalidates_view() {
    let root = Identity::generate();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&root, root.clone(), dir.path(), "expiry");
    cfg.max_staleness = Duration::from_millis(200);
    let host: Federation = Federation::start(cfg).await.unwrap();
    let state = host.trust_view().state().unwrap();
    let checkpoint = state.checkpoint().clone();
    let mut builder = identity::trust::RecordBuilder::new(
        &state,
        TrustAction::RegisterService {
            service: "office".into(),
            audience: root.peer_id().to_string(),
            club: "organization".into(),
        },
    );
    builder.sign(&root).unwrap();
    let record = builder.finish().unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(matches!(
        host.trust_view().state(),
        Err(protocol::Error::AuthorityUnavailable)
    ));
    assert!(matches!(
        host.append_identity(record.clone()).await,
        Err(protocol::Error::AuthorityUnavailable)
    ));
    // Reading through the identity protocol must not renew an expired writer.
    let client: Federation = Federation::start(config(
        &root,
        Identity::generate(),
        dir.path(),
        "expiry-client",
    ))
    .await
    .unwrap();
    client
        .node()
        .dial(host.node().addresses()[0].clone())
        .await
        .unwrap();
    let response = authority::trust::request(
        client.node(),
        host.node().peer_id(),
        TrustRequest::Read { checkpoint },
    )
    .await
    .unwrap();
    assert!(response.error.is_some());
    assert!(matches!(
        host.trust_view().state(),
        Err(protocol::Error::AuthorityUnavailable)
    ));
    host.refresh().await.unwrap();
    host.append_identity(record).await.unwrap();
    assert!(
        host.synchronize(Identity::generate().peer_id())
            .await
            .is_err()
    );
    assert!(matches!(
        host.trust_view().state(),
        Err(protocol::Error::AuthorityUnavailable)
    ));
    client.shutdown().await;
    client.join().await.unwrap();
    host.shutdown().await;
    host.join().await.unwrap();
}

async fn consensus_leader(nodes: &[Federation]) -> usize {
    loop {
        if let Some(i) = nodes
            .iter()
            .position(|n| n.authority().effect_epoch().is_some())
        {
            let leader_id = nodes[i].cluster().unwrap().id;
            if nodes.iter().all(|n| {
                n.cluster().unwrap().raft.metrics().borrow().current_leader == Some(leader_id)
            }) && nodes[i]
                .cluster()
                .unwrap()
                .raft
                .ensure_linearizable()
                .await
                .is_ok()
            {
                return i;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn consensus_federations_replicate_governance_and_reopen_without_initializing() {
    tokio::time::timeout(NETWORK_DEADLINE, async {
        let keys: Vec<_> = (0..3).map(|_| Identity::generate()).collect();
        let sockets: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap())
            .collect();
        let addresses: Vec<_> = sockets
            .iter()
            .map(|s| format!("/ip4/127.0.0.1/tcp/{}", s.local_addr().unwrap().port()))
            .collect();
        let members: Vec<_> = keys
            .iter()
            .zip(&addresses)
            .map(|(k, a)| format!("{a}/p2p/{}", k.peer_id()))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let make_config = |i: usize| {
            let mut cfg = config(
                &keys[0],
                keys[i].clone(),
                dir.path(),
                &format!("replica-{i}"),
            );
            cfg.network.listen = vec![addresses[i].parse().unwrap()];
            cfg.binding.audience = keys[0].peer_id().to_string();
            cfg.consensus = Some(federation::ConsensusConfig {
                members: members.clone(),
            });
            cfg
        };
        drop(sockets);
        let mut nodes: Vec<Federation> = Vec::new();
        for i in 0..3 {
            nodes.push(Federation::start(make_config(i)).await.unwrap());
        }
        assert!(nodes.iter().all(|n| n.journal().is_none()));
        nodes[0].refresh().await.unwrap();
        for action in [
            TrustAction::RegisterService {
                service: "governance".into(),
                audience: keys[0].peer_id().to_string(),
                club: "organization".into(),
            },
            TrustAction::GrantPermission {
                id: "admin".into(),
                member: "founder".into(),
                service: "governance".into(),
                permission: "admin".into(),
            },
        ] {
            let state = nodes[0].trust_view().state().unwrap();
            let mut builder = identity::trust::RecordBuilder::new(&state, action);
            builder.sign(&keys[0]).unwrap();
            nodes[0]
                .append_identity(builder.finish().unwrap())
                .await
                .unwrap();
        }
        for node in &nodes[1..] {
            node.synchronize(nodes[0].node().peer_id()).await.unwrap();
        }
        nodes[0].cluster().unwrap().initialize().await.unwrap();
        let leader = consensus_leader(&nodes).await;
        let follower = (leader + 1) % nodes.len();
        nodes[follower]
            .authority()
            .apply(
                &keys[0],
                Action::<EmptyDomain>::AnchorDigest {
                    id: "replicated".into(),
                    digest: "a".repeat(64),
                },
            )
            .await
            .unwrap();
        loop {
            let mut complete = true;
            for node in &nodes {
                complete &= node.cluster().unwrap().store.state().await.revision == 1;
            }
            if complete {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for node in &nodes {
            node.shutdown().await;
        }
        for node in nodes {
            node.join().await.unwrap();
        }
        let mut reopened: Vec<Federation> = Vec::new();
        for i in 0..3 {
            let node = Federation::start(make_config(i)).await.unwrap();
            assert_eq!(node.cluster().unwrap().store.state().await.revision, 1);
            reopened.push(node);
        }
        // The persisted cluster elects a leader without another initialize call.
        let leader = consensus_leader(&reopened).await;
        let follower = (leader + 1) % reopened.len();
        reopened[follower]
            .authority()
            .apply(
                &keys[0],
                Action::<EmptyDomain>::AnchorDigest {
                    id: "after-restart".into(),
                    digest: "b".repeat(64),
                },
            )
            .await
            .unwrap();
        loop {
            let mut complete = true;
            for node in &reopened {
                let state = node.cluster().unwrap().store.state().await;
                complete &=
                    state.revision == 2 && state.digest_anchors.contains_key("after-restart");
            }
            if complete {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for node in &reopened {
            tokio::join!(node.shutdown(), node.shutdown());
        }
        for node in reopened {
            node.join().await.unwrap();
        }
    })
    .await
    .unwrap();
}
