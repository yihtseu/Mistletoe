use federation::{
    Config, ConsensusConfig, Federation, GenesisBuilder, Identity, Namespace, RecordBuilder,
    Storage,
};
use protocol::TrustAction;
use state::{
    EmptyDomain,
    governance::{Action, ConsensusPeer},
};
use std::{collections::BTreeMap, time::Duration};

type Members = BTreeMap<u64, ConsensusPeer>;

fn peer(replica: &Federation) -> ConsensusPeer {
    ConsensusPeer {
        peer: replica.node().peer_id().to_string(),
        addresses: replica
            .node()
            .addresses()
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

async fn ready(admin: &Identity, group: &[&Federation], desired: &Members) {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if group.iter().all(|f| {
                let c = f.cluster().unwrap();
                let metrics = c.raft.metrics().borrow().clone();
                let membership = metrics.membership_config.membership();
                c.voters() == *desired
                    && membership.get_joint_config().len() == 1
                    && membership.learner_ids().next().is_none()
                    && metrics
                        .current_leader
                        .is_some_and(|id| desired.contains_key(&id))
                    && metrics.last_applied >= *metrics.membership_config.log_id()
            }) && group[0].authority().state(admin.peer_id()).await.is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        for f in group {
            eprintln!("{}", *f.cluster().unwrap().raft.metrics().borrow());
        }
        panic!("voters did not converge to {desired:?}");
    });
}

async fn propose(node: &Federation, admin: &Identity, members: &Members) {
    node.authority()
        .apply(
            admin,
            Action::SetConsensusMembers {
                members: members.clone(),
            },
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grow_replace_founder_and_join_via_non_genesis_leader() {
    let dir = tempfile::tempdir().unwrap();
    let admin = Identity::generate();
    let (root, _) = GenesisBuilder::new(Namespace::new("livevoters", 1).unwrap(), 1)
        .founder(admin.peer_id(), "office", admin.public_key())
        .build()
        .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("/ip4/127.0.0.1/tcp/{port}");
    let genesis = ConsensusConfig {
        members: vec![format!("{addr}/p2p/{}", admin.peer_id())],
    };
    let seeds = genesis.peers().unwrap();
    let config = |id: u64, key: &Identity| {
        let mut cfg = Config::<EmptyDomain>::new(
            key.clone(),
            root.clone(),
            Storage {
                trust: dir.path().join(format!("trust-{id}")),
                journal: dir.path().join(format!("raft-{id}")),
            },
        )
        .unwrap();
        cfg.consensus = Some(genesis.clone());
        cfg.binding.audience = admin.peer_id().to_string();
        cfg.network.listen = vec![
            if id == 1 {
                addr.as_str()
            } else {
                "/ip4/127.0.0.1/tcp/0"
            }
            .parse()
            .unwrap(),
        ];
        cfg
    };
    let founder = Federation::start(config(1, &admin)).await.unwrap();
    for action in [
        TrustAction::RegisterService {
            service: "governance".into(),
            audience: admin.peer_id().to_string(),
            club: "office".into(),
        },
        TrustAction::GrantPermission {
            id: "admin".into(),
            member: admin.peer_id().to_string(),
            service: "governance".into(),
            permission: "admin".into(),
        },
    ] {
        let view = founder.trust_view().state().unwrap();
        let mut draft = RecordBuilder::new(&view, action);
        draft.sign(&admin).unwrap();
        founder
            .append_identity(draft.finish().unwrap())
            .await
            .unwrap();
    }
    founder.cluster().unwrap().initialize().await.unwrap();
    ready(&admin, &[&founder], &seeds).await;
    // Unreachable learners must not be promoted on a retry or prevent cancellation.
    let mut offline = seeds.clone();
    for id in [6, 7] {
        let peer = Identity::generate().peer_id().to_string();
        offline.insert(
            id,
            ConsensusPeer {
                addresses: vec![format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}")],
                peer,
            },
        );
    }
    propose(&founder, &admin, &offline).await;
    let cluster = founder.cluster().unwrap();
    cluster
        .raft
        .wait(Some(Duration::from_secs(10)))
        .metrics(
            |m| m.membership_config.membership().learner_ids().count() == 2,
            "offline learners",
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(cluster.voters(), seeds);
    propose(&founder, &admin, &seeds).await;
    ready(&admin, &[&founder], &seeds).await;
    let history = founder.local_identity_history().await.unwrap();
    let join = |id, seeds| {
        let cfg = config(id, &Identity::generate());
        let history = history.clone();
        async move {
            let node = Federation::start_joining(cfg, id, seeds).await.unwrap();
            assert!(node.cluster().unwrap().initialize().await.is_err());
            for record in history.records {
                node.append_identity(record).await.unwrap();
            }
            node
        }
    };
    assert!(
        Federation::start_joining(config(1, &Identity::generate()), 1, seeds.clone())
            .await
            .is_err()
    );
    let second = join(2, seeds.clone()).await;
    let third = join(3, seeds.clone()).await;
    let mut members = seeds.clone();
    members.extend([(2, peer(&second)), (3, peer(&third))]);
    propose(&founder, &admin, &members).await;
    ready(&admin, &[&founder, &second, &third], &members).await;
    let fourth = join(4, members.clone()).await;
    members.remove(&1);
    members.insert(4, peer(&fourth));
    propose(&founder, &admin, &members).await;
    ready(&admin, &[&second, &third, &fourth], &members).await;
    founder.shutdown().await;
    founder.join().await.unwrap();

    // The new replica has never seen any active voter in its genesis configuration.
    let fifth = join(5, members.clone()).await;
    members.remove(&4);
    members.insert(5, peer(&fifth));
    propose(&second, &admin, &members).await;
    ready(&admin, &[&second, &third, &fifth], &members).await;
    let single = BTreeMap::from([(2, peer(&second))]);
    propose(&fifth, &admin, &single).await;
    ready(&admin, &[&second], &single).await;
    second
        .authority()
        .apply(
            &admin,
            Action::AnchorDigest {
                id: "after".into(),
                digest: "a".repeat(64),
            },
        )
        .await
        .unwrap();
    let state = second.authority().stored_state().await;
    assert_eq!(state.revision, 7);
    assert_eq!(state.retired_consensus_ids, [1, 3, 4, 5, 6, 7].into());
    for node in [second, third, fourth, fifth] {
        node.shutdown().await;
        node.join().await.unwrap();
    }
}
