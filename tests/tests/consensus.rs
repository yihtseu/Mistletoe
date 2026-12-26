#![cfg(feature = "consensus")]
use authority::journal::{Command, SignedCommand, TrustedCommand};
use journal::consensus::{Replicated, Store};
use openraft::{
    RaftSnapshotBuilder,
    storage::{RaftLogStorage, RaftStateMachine},
};
use state::{EmptyDomain, governance::Action};
use tests::support;

async fn anchor(
    store: &Store<EmptyDomain>,
    ids: &support::Identities,
    key: &identity::Identity,
) -> Replicated {
    let cluster = store.cluster_id().await;
    let response = store.response().await.unwrap();
    let proof = response.proof.unwrap();
    let revision = response.state.unwrap().revision;
    let command = SignedCommand::sign_with_namespace(
        key,
        TrustedCommand {
            genesis: cluster.clone(),
            previous: proof.head.unwrap(),
            identity: ids.log.state().checkpoint().clone(),
            command: Command {
                revision,
                expires_ms: 100,
                action: Action::<EmptyDomain>::AnchorDigest {
                    id: format!("report-{revision}"),
                    digest: "a".repeat(64),
                },
            },
        },
        &protocol::Namespace::builtin(),
    )
    .unwrap();
    Replicated {
        cluster,
        command,
        time_ms: revision + 1,
        identity: ids.log.history_since(proof.identity.as_ref()).unwrap(),
    }
}

#[tokio::test]
async fn snapshots_replay_complete_signed_history_and_reject_modified_state_or_missing_audit() {
    let key = identity::Identity::generate();
    let mut ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let genesis = ids.genesis::<EmptyDomain>();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("raft");
    let mut store =
        Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin()).unwrap();
    let request = anchor(&store, &ids, &key).await;
    let checkpoint = ids.log.state().checkpoint().clone();
    let delta = serde_json::to_value(&request.identity).unwrap();
    let result = store
        .apply([openraft::Entry {
            log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), 1),
            payload: openraft::EntryPayload::Normal(request),
        }])
        .await
        .unwrap();
    assert!(result[0].error.is_none());
    let snapshot = store.build_snapshot().await.unwrap();
    let mut replica = Store::open_with_namespace(
        &dir.path().join("replica"),
        genesis.clone(),
        protocol::Namespace::builtin(),
    )
    .unwrap();
    replica
        .install_snapshot(&snapshot.meta, snapshot.snapshot)
        .await
        .unwrap();
    assert_eq!(replica.state().await, store.state().await);
    let snapshot = store.build_snapshot().await.unwrap();
    let mut corrupt: serde_json::Value =
        serde_json::from_slice(snapshot.snapshot.get_ref()).unwrap();
    assert_eq!(
        corrupt["identity"],
        serde_json::to_value(&checkpoint).unwrap()
    );
    assert_eq!(corrupt["audit"]["records"][0]["identity"], delta);
    corrupt["state"]["revision"] = 99.into();
    assert!(
        replica
            .install_snapshot(
                &snapshot.meta,
                Box::new(std::io::Cursor::new(serde_json::to_vec(&corrupt).unwrap()))
            )
            .await
            .is_err()
    );
    let expected = store.state().await;
    drop(store);
    let reopened =
        Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin()).unwrap();
    assert_eq!(reopened.state().await, expected);
    // Neither installation nor restart may require resending the prefix.
    ids.service(&key, "other", "admin", "write");
    for target in [&replica, &reopened] {
        let proof = target.response().await.unwrap().proof.unwrap();
        assert_eq!(proof.identity.as_ref(), Some(&checkpoint));
        let next = anchor(target, &ids, &key).await;
        assert_eq!(next.identity.records.len(), 2);
        target.preflight(&next).await.unwrap();
    }
    drop(reopened);
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let segment = dir.path().join(format!(
        "raft.{}.audit",
        manifest["segments"][0].as_str().unwrap()
    ));
    let original = std::fs::read(&segment).unwrap();
    let archive: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(archive[0]["identity"], delta);
    std::fs::write(&segment, b"[]").unwrap();
    assert!(
        Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin()).is_err()
    );
    std::fs::write(&segment, original).unwrap();
    let snapshot_path = dir.path().join(format!(
        "raft.{}.snapshot",
        manifest["generation"].as_str().unwrap()
    ));
    let mut machine: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&snapshot_path).unwrap()).unwrap();
    assert_eq!(machine["audit"]["records"], serde_json::json!([]));
    assert_eq!(
        machine["identity"],
        serde_json::to_value(checkpoint).unwrap()
    );
    // Recompute the file checksum so only signed replay can reveal the lie.
    let mut forged = machine.clone();
    forged["identity"]["head"] = "0".repeat(64).into();
    let forged = serde_json::to_vec(&forged).unwrap();
    manifest["snapshot"][1] = protocol::digest(&forged).into();
    std::fs::write(&snapshot_path, forged).unwrap();
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(matches!(
        Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin()),
        Err(protocol::Error::Denied)
    ));

    machine.as_object_mut().unwrap().remove("audit");
    let bytes = serde_json::to_vec(&machine).unwrap();
    assert!(
        replica
            .install_snapshot(
                &snapshot.meta,
                Box::new(std::io::Cursor::new(bytes.clone()))
            )
            .await
            .is_err()
    );
    manifest["snapshot"][1] = protocol::digest(&bytes).into();
    std::fs::write(&snapshot_path, bytes).unwrap();
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(Store::open_with_namespace(&path, genesis, protocol::Namespace::builtin()).is_err());
}

#[test]
fn consensus_node_ids_cannot_be_rebound_or_reused_after_retirement() {
    use state::governance::ConsensusPeer;
    use std::collections::BTreeMap;
    let admin = identity::Identity::generate();
    let other = identity::Identity::generate();
    let ids = support::Identities::new(&[(&admin, "admin", "club")], "admin");
    let mut state = ids.genesis::<EmptyDomain>();
    let actor = admin.peer_id().to_string();
    let peer = |key: &identity::Identity| {
        let peer = key.peer_id().to_string();
        ConsensusPeer {
            addresses: vec![format!("/ip4/127.0.0.1/tcp/12345/p2p/{peer}")],
            peer,
        }
    };
    let apply = |state: &mut state::State<EmptyDomain>, id, key: &identity::Identity| {
        state.apply(
            &actor,
            state.revision,
            state.clock_ms + 1,
            Action::SetConsensusMembers {
                members: BTreeMap::from([(id, peer(key))]),
            },
            ids.log.state(),
        )
    };
    apply(&mut state, 1, &admin).unwrap();
    let before = state.clone();
    assert!(apply(&mut state, 1, &other).is_err());
    assert_eq!(state, before);
    apply(&mut state, 2, &other).unwrap();
    assert!(state.retired_consensus_ids.contains(&1));
    let before = state.clone();
    assert!(apply(&mut state, 1, &admin).is_err());
    assert_eq!(state, before);
}

#[tokio::test]
async fn checkpoint_replays_incremental_votes_and_repairs_only_torn_wal_tails() {
    let key = identity::Identity::generate();
    let ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let genesis = ids.genesis::<EmptyDomain>();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let open =
        || Store::open_with_namespace(&path, genesis.clone(), protocol::Namespace::builtin());
    let mut store = open().unwrap();
    let snapshot = store.build_snapshot().await.unwrap();
    let manifest = std::fs::read(&path).unwrap();
    let checkpoint: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
    let wal = dir.path().join(format!(
        "store.{}.wal",
        checkpoint["generation"].as_str().unwrap()
    ));
    assert_eq!(wal.metadata().unwrap().len(), 0);
    let vote = openraft::Vote::new(3, 1);
    store.save_vote(&vote).await.unwrap();
    let complete = std::fs::read(&wal).unwrap();
    assert!(complete.len() < 512);
    assert_eq!(std::fs::read(&path).unwrap(), manifest);
    let latest = openraft::Vote::new(4, 1);
    store.save_vote(&latest).await.unwrap();
    drop(store);
    let bytes = std::fs::read(&wal).unwrap();
    for len in [complete.len() + 2, complete.len() + 10, bytes.len() - 1] {
        std::fs::write(&wal, &bytes[..len]).unwrap();
        let mut store = open().unwrap();
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));
        assert_eq!(std::fs::read(&wal).unwrap(), complete);
        store.save_vote(&latest).await.unwrap();
        assert_eq!(std::fs::read(&wal).unwrap(), bytes);
    }
    let mut store = open().unwrap();
    assert_eq!(store.read_vote().await.unwrap(), Some(latest));
    let oversized = vec![0; journal::consensus::MAX_RAFT_SNAPSHOT + 1];
    let err = store
        .install_snapshot(&snapshot.meta, Box::new(std::io::Cursor::new(oversized)))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("snapshot too large"), "{err}");
    assert_eq!(
        store.get_current_snapshot().await.unwrap().unwrap().meta,
        snapshot.meta
    );
    assert_eq!(std::fs::read(&path).unwrap(), manifest);
    drop(store);
    let mut corrupt = bytes;
    corrupt[9] ^= 1;
    std::fs::write(&wal, corrupt).unwrap();
    assert!(open().is_err());
}

#[tokio::test]
async fn preflight_rejects_state_growth_beyond_machine_capacity_before_raft_append() {
    let key = identity::Identity::generate();
    let ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let mut genesis = ids.genesis::<EmptyDomain>();
    // The machine contains both the baseline and current state. Leave 512
    // bytes across them for metadata, too little for the first projection.
    let padding = (15 * 1024 * 1024) / 2 - serde_json::to_vec(&genesis).unwrap().len() - 256;
    genesis.core.digest_anchors.insert(
        "padding".into(),
        state::governance::DigestAnchor {
            digest: "a".repeat(64),
            actor: "a".repeat(padding),
            time_ms: 0,
        },
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let store = Store::open_with_namespace(&path, genesis, protocol::Namespace::builtin()).unwrap();
    let request = anchor(&store, &ids, &key).await;
    assert!(matches!(
        store.preflight(&request).await,
        Err(protocol::Error::Capacity)
    ));
    assert_eq!(store.state().await.revision, 0);
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let wal = dir.path().join(format!(
        "store.{}.wal",
        manifest["generation"].as_str().unwrap()
    ));
    assert_eq!(wal.metadata().unwrap().len(), 0);
}

#[tokio::test]
async fn signed_forward_reference_requires_a_verified_local_prefix() {
    use std::sync::Arc;
    use tokio::sync::Mutex;
    let key = identity::Identity::generate();
    let mut ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let genesis = ids.genesis::<EmptyDomain>();
    let namespace = protocol::Namespace::builtin();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let archive = dir.path().join("archive");
    let (manifest, pin) = ids.copy_log(&archive);
    let log = Arc::new(Mutex::new(
        journal::trust::TrustLog::open_with_namespace(&archive, &manifest, &pin, namespace.clone())
            .unwrap(),
    ));
    let open = || Store::open_with_log(&path, genesis.clone(), namespace.clone(), log.clone());
    let mut store = open().await.unwrap();
    let root = ids.root("club");
    let grant = |i| protocol::TrustAction::GrantPermission {
        id: format!("extra-{i}"),
        member: "admin".into(),
        service: "business".into(),
        permission: "read".into(),
    };
    for i in 0..protocol::MAX_TRUST_PAGE {
        ids.append(grant(i), &[&root]);
    }
    let mut request = anchor(&store, &ids, &key).await;
    request.identity = ids.log.consensus_delta(None).unwrap();
    assert!(request.identity.records.is_empty());
    assert!(matches!(
        store.preflight(&request).await,
        Err(protocol::Error::AuthorityUnavailable)
    ));
    assert_eq!(store.state().await.revision, 0);
    log.lock()
        .await
        .ensure_prefix(&ids.log.history_since(None).unwrap().records)
        .unwrap();
    let apply = |index, request| openraft::Entry {
        log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), index),
        payload: openraft::EntryPayload::Normal(request),
    };
    // A caller may hold the writer lock throughout the network request.
    // Neither preflight nor applying the entry can wait on that lock.
    let held = log.lock().await;
    tokio::time::timeout(std::time::Duration::from_secs(3), store.preflight(&request))
        .await
        .unwrap()
        .unwrap();
    drop(held);
    assert!(
        store.apply([apply(1, request)]).await.unwrap()[0]
            .error
            .is_none()
    );
    let snapshot = store.build_snapshot().await.unwrap();
    assert!(snapshot.snapshot.get_ref().len() < 128 * 1024);
    let mut missing = Store::open_with_namespace(
        &dir.path().join("missing"),
        genesis.clone(),
        namespace.clone(),
    )
    .unwrap();
    assert!(
        missing
            .install_snapshot(&snapshot.meta, snapshot.snapshot)
            .await
            .is_err()
    );
    assert_eq!(missing.state().await.revision, 0);
    // An unchanged head must not require any history in the next request.
    let second = anchor(&store, &ids, &key).await;
    assert!(second.identity.records.is_empty());
    assert!(
        store.apply([apply(2, second)]).await.unwrap()[0]
            .error
            .is_none()
    );
    let expected = store.state().await;
    drop(store);
    assert!(Store::open_with_namespace(&path, genesis.clone(), namespace.clone()).is_err());
    // Recovery must use the historical prefix even if the source has moved on.
    ids.append(
        protocol::TrustAction::RevokePermission {
            id: "permission-admin".into(),
        },
        &[&root],
    );
    log.lock()
        .await
        .ensure_prefix(&ids.log.history_since(None).unwrap().records)
        .unwrap();
    let reopened = open().await.unwrap();
    assert_eq!(reopened.state().await, expected);
    let mut revoked = anchor(&reopened, &ids, &key).await;
    revoked.identity = ids.log.consensus_delta(None).unwrap();
    assert!(matches!(
        reopened.preflight(&revoked).await,
        Err(protocol::Error::Denied)
    ));
    assert_eq!(reopened.state().await, expected);
}

#[tokio::test]
#[ignore = "short capacity benchmark with 300 locally signed identities"]
async fn compact_store_above_the_old_machine_limit() {
    use std::{sync::Arc, time::Instant};
    use tokio::sync::Mutex;
    let key = identity::Identity::generate();
    let mut ids = support::Identities::new(&[(&key, "admin", "club")], "admin");
    let root = ids.root("club");
    for i in 0..300 {
        let device = identity::Identity::generate();
        let member = device.peer_id().to_string();
        ids.append(
            protocol::TrustAction::ConfirmMember {
                member: member.clone(),
                club: "club".into(),
                device: Some(member.clone()),
                evidence: "manual".into(),
                verifier: None,
            },
            &[&root, &device],
        );
        ids.append(
            protocol::TrustAction::GrantPermission {
                id: format!("grant-{i}"),
                member,
                service: "business".into(),
                permission: "write".into(),
            },
            &[&root],
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let namespace = protocol::Namespace::builtin();
    let genesis = ids.genesis::<EmptyDomain>();
    let bytes = ids.log.log_bytes();
    assert!(bytes > 15 * 1024 * 1024);
    let log = Arc::new(Mutex::new(ids.log));
    let path = dir.path().join("raft");
    let open = || Store::open_with_log(&path, genesis.clone(), namespace.clone(), log.clone());
    let mut store = open().await.unwrap();
    let mut times = Vec::new();
    for revision in 0..6 {
        let proof = store.response().await.unwrap().proof.unwrap();
        let source = log.lock().await;
        let request = Replicated {
            cluster: proof.genesis_hash.clone(),
            command: SignedCommand::sign_with_namespace(
                &key,
                TrustedCommand {
                    genesis: proof.genesis_hash,
                    previous: proof.head.unwrap(),
                    identity: source.state().checkpoint().clone(),
                    command: Command {
                        revision,
                        expires_ms: 100,
                        action: Action::<EmptyDomain>::AnchorDigest {
                            id: format!("test-{revision}"),
                            digest: "b".repeat(64),
                        },
                    },
                },
                &namespace,
            )
            .unwrap(),
            time_ms: revision + 1,
            identity: source.consensus_delta(proof.identity.as_ref()).unwrap(),
        };
        drop(source);
        let size = serde_json::to_vec(&request).unwrap().len();
        assert!(size < 128 * 1024);
        let start = Instant::now();
        store.preflight(&request).await.unwrap();
        times.push(start.elapsed().as_micros());
        let result = store
            .apply([openraft::Entry {
                log_id: openraft::LogId::new(openraft::CommittedLeaderId::new(1, 1), revision + 1),
                payload: openraft::EntryPayload::Normal(request),
            }])
            .await
            .unwrap();
        assert!(result[0].error.is_none());
        println!("revision={revision} request_bytes={size}");
    }
    let snapshot = store.build_snapshot().await.unwrap();
    let size = snapshot.snapshot.get_ref().len();
    assert!(size < 1024 * 1024);
    let state = store.state().await;
    drop(store);
    let reopened = open().await.unwrap();
    assert_eq!(reopened.state().await, state);
    println!("log_bytes={bytes} snapshot_bytes={size} preflight_us={times:?}");
}
